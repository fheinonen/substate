package ui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fheinonen/substate/v2/internal/blueprint"
	"github.com/fheinonen/substate/v2/internal/drift"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func TestMissionControlRealTimeSSEAndControls(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	pm := provider.NewMemoryManager()
	eng := tx.NewEngine(st, pm)

	srv := NewServer(eng)
	srv.PollInterval = 40 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Verify HTML index loads cleanly.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}

	// 2. Open live SSE stream BEFORE agent actions begin.
	sseCtx, cancelSSE := context.WithCancel(ctx)
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events?after_seq=0", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	defer sseResp.Body.Close()
	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	eventsCh := make(chan store.AuditEvent, 64)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				raw := strings.TrimPrefix(line, "data: ")
				var ev store.AuditEvent
				if err := json.Unmarshal([]byte(raw), &ev); err == nil {
					eventsCh <- ev
				}
			}
		}
	}()

	waitForEvent := func(kind string) store.AuditEvent {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev := <-eventsCh:
				// Verify NO sensitive plaintext ever leaks onto the SSE stream!
				raw, _ := json.Marshal(ev)
				if strings.Contains(string(raw), "SuperSecretDBPass99!") {
					t.Fatalf("LEAKED SENSITIVE PASSWORD IN SSE EVENT: %s", string(raw))
				}
				if ev.Kind == kind {
					return ev
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE event kind=%q", kind)
			}
		}
	}

	// 3. Configure policy requiring human approval for IRREVERSIBLE actions.
	if _, err := eng.SetPolicy(ctx, &store.AgentPolicy{
		PolicyID:             "pol-prod-guard",
		AgentPattern:         "agent-*",
		RequireApprovalTiers: []string{"IRREVERSIBLE"},
		Enabled:              true,
		UpdatedBy:            "sec-admin",
	}); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	waitForEvent("policy.updated")

	// 4. Agent creates a VPC + RDS DB (with sensitive password) and commits.
	b1, err := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "provision vpc and db"})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := eng.Patch(ctx, tx.PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.main",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{"cidr_block": "10.20.0.0/16", "tags": map[string]any{"Name": "main"}},
	}); err != nil {
		t.Fatalf("Patch vpc: %v", err)
	}
	if _, err := eng.Patch(ctx, tx.PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_db_instance.ledger",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_db_instance",
		Config: map[string]any{
			"identifier":          "ledger-db",
			"engine":              "postgres",
			"instance_class":      "db.t4g.micro",
			"password":            "SuperSecretDBPass99!",
			"publicly_accessible": false,
		},
	}); err != nil {
		t.Fatalf("Patch db: %v", err)
	}
	sim1, err := eng.Simulate(ctx, tx.SimulateReq{TxID: b1.Branch.TxID})
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	c1, err := eng.Commit(ctx, tx.CommitReq{TxID: b1.Branch.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "k-ui-seed"})
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	waitForEvent("tx.commit.done")

	// 5. Verify /api/snapshot never leaks the DB password!
	snap := fetchSnapshot(t, ts.URL)
	rawSnap, _ := json.Marshal(snap)
	if strings.Contains(string(rawSnap), "SuperSecretDBPass99!") {
		t.Fatalf("LEAKED SENSITIVE PASSWORD IN /api/snapshot!")
	}
	if snap.Counts["nodes_total"] != 2 {
		t.Fatalf("expected 2 nodes, got %d", snap.Counts["nodes_total"])
	}

	// 6. Agent attempts an IRREVERSIBLE DELETE on aws_db_instance.ledger -> blocked awaiting human approval!
	b2, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "delete ledger db"})
	_, _ = eng.Patch(ctx, tx.PatchReq{TxID: b2.Branch.TxID, Op: store.PatchDelete, NodeID: "aws_db_instance.ledger"})
	sim2, err := eng.Simulate(ctx, tx.SimulateReq{TxID: b2.Branch.TxID})
	if err != nil {
		t.Fatalf("Simulate delete: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: b2.Branch.TxID, PlanDigest: sim2.PlanDigest, IdempotencyKey: "k-del-1"}); err == nil {
		t.Fatalf("expected approval required error")
	}
	waitForEvent("tx.approval_required")

	// Snapshot should surface pending_approvals == 1!
	snap = fetchSnapshot(t, ts.URL)
	if snap.Counts["pending_approvals"] != 1 {
		t.Fatalf("expected pending_approvals=1, got %d", snap.Counts["pending_approvals"])
	}

	// Human approves via POST /api/tx/approve!
	postJSON(t, ts.URL+"/api/tx/approve", map[string]any{
		"tx_id":       b2.Branch.TxID,
		"plan_digest": sim2.PlanDigest,
		"approver":    "alice-sre",
		"reason":      "verified decommissioning",
	}, http.StatusOK)
	waitForEvent("tx.approve")

	// Now agent commit succeeds!
	c2, err := eng.Commit(ctx, tx.CommitReq{TxID: b2.Branch.TxID, PlanDigest: sim2.PlanDigest, IdempotencyKey: "k-del-2"})
	if err != nil {
		t.Fatalf("Commit after UI approval failed: %v", err)
	}
	waitForEvent("tx.commit.done")

	// 7. Human-in-the-loop Drift Triage via UI: out-of-band console tag on aws_vpc.main -> ADOPT via /api/drift/resolve!
	vNode, _ := st.GetNode(ctx, "aws_vpc.main")
	vpcID := vNode.LiveState["id"].(string)
	pm.SimulateOutOfBandDrift("aws", "aws_vpc", vpcID, func(obj map[string]any) {
		obj["tags"] = map[string]any{"Name": "main", "Incident": "INC-9001"}
	})
	dRes, err := drift.IngestEvent(ctx, eng, drift.IngestReq{
		NodeID:         "aws_vpc.main",
		ActorPrincipal: "arn:aws:iam::111122223333:user/oncall-bob",
		UserAgent:      "console.amazonaws.com",
		EventName:      "CreateTags",
	})
	if err != nil || len(dRes.Tickets) != 1 {
		t.Fatalf("IngestEvent failed: err=%v res=%+v", err, dRes)
	}
	waitForEvent("drift.detected")

	postJSON(t, ts.URL+"/api/drift/resolve", map[string]any{
		"ticket_id": dRes.Tickets[0].TicketID,
		"choice":    "adopt",
		"actor":     "alice-sre",
		"reason":    "keep incident tag",
	}, http.StatusOK)
	waitForEvent("drift.resolved")

	// 8. Emergency Freeze Agents kill-switch via POST /api/policy/freeze!
	postJSON(t, ts.URL+"/api/policy/freeze", map[string]any{
		"frozen": true,
		"actor":  "alice-sre",
	}, http.StatusOK)
	waitForEvent("policy.updated")

	snap = fetchSnapshot(t, ts.URL)
	if !snap.Frozen {
		t.Fatalf("expected snapshot.Frozen=true after freeze")
	}

	// Agent attempts a normal REVERSIBLE update -> MUST BE BLOCKED with POLICY_BLOCKED!
	b3, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-beta", Description: "routine tag update while frozen"})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: b3.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_vpc.main",
		Config: map[string]any{"tags": map[string]any{"Name": "blocked-while-frozen"}},
	})
	sim3, err := eng.Simulate(ctx, tx.SimulateReq{TxID: b3.Branch.TxID})
	if err != nil {
		t.Fatalf("Simulate while frozen: %v", err)
	}
	_, err = eng.Commit(ctx, tx.CommitReq{TxID: b3.Branch.TxID, PlanDigest: sim3.PlanDigest, IdempotencyKey: "k-frozen"})
	var ae *protocol.AgentError
	if !errors.As(err, &ae) || ae.Code != protocol.ErrPolicyBlocked {
		t.Fatalf("expected POLICY_BLOCKED while frozen, got %v", err)
	}

	// 9. Human 1-click Rollback via POST /api/tx/rollback STILL WORKS even while agents are frozen!
	// Roll back c2 (which deleted aws_db_instance.ledger), restoring the DB!
	postJSON(t, ts.URL+"/api/tx/rollback", map[string]any{
		"run_id": c2.RunID,
		"actor":  "alice-sre",
		"force":  false,
	}, http.StatusOK)
	waitForEvent("tx.rollback")
	restoredDB, _ := st.GetNode(ctx, "aws_db_instance.ledger")
	if restoredDB == nil {
		t.Fatalf("expected aws_db_instance.ledger restored after UI rollback of %s (seed=%s)", c2.RunID, c1.RunID)
	}

	// 10. Unfreeze restores normal agent commits!
	postJSON(t, ts.URL+"/api/policy/freeze", map[string]any{
		"frozen": false,
		"actor":  "alice-sre",
	}, http.StatusOK)
	waitForEvent("policy.updated")

	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: b3.Branch.TxID, PlanDigest: sim3.PlanDigest, IdempotencyKey: "k-unfrozen"}); err != nil {
		t.Fatalf("expected agent commit to succeed after unfreeze, got %v", err)
	}
	waitForEvent("tx.commit.done")

	// 11. Cross-process DB tailing test: append event directly to store (bypassing in-process subscriber channel).
	extEv := &store.AuditEvent{
		EventID:   "ev_crossproc_1",
		Timestamp: eng.Now(),
		Kind:      "tx.begin",
		Severity:  "info",
		Actor:     "remote-mcp-process",
		Summary:   "cross-process agent started transaction",
	}
	if err := st.AppendAuditEvent(ctx, extEv); err != nil {
		t.Fatalf("AppendAuditEvent: %v", err)
	}
	gotExt := waitForEvent("tx.begin")
	if gotExt.Actor != "remote-mcp-process" {
		t.Fatalf("expected cross-process event from remote-mcp-process, got %+v", gotExt)
	}
}

func TestMissionControlBlueprintUpgradeAndDestroy(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())

	inst, err := blueprint.Instantiate(ctx, eng, blueprint.InstantiateReq{
		AgentID: "platform-bot", BlueprintID: "private-vpc", Version: "v1",
		Params: map[string]any{"name": "ui-net", "cidr_prefix": "10.61", "subnet_count": 2, "account_id": "111122223333", "region": "eu-north-1"},
	})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	sim, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: inst.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: inst.TxID, PlanDigest: sim.PlanDigest, IdempotencyKey: "k-ui-bp-1"}); err != nil {
		t.Fatalf("commit: %v", err)
	}

	ts := httptest.NewServer(NewServer(eng).Handler())
	defer ts.Close()

	snap := fetchSnapshot(t, ts.URL)
	if snap.Counts["blueprint_instances"] != 1 || snap.Counts["outdated_blueprints"] != 1 {
		t.Fatalf("expected 1 outdated blueprint instance in snapshot, got counts=%+v", snap.Counts)
	}

	// Stage 1-click upgrade v1 -> v2 via UI API!
	upgResp := postJSON(t, ts.URL+"/api/blueprint/upgrade", map[string]any{
		"blueprint_id": "private-vpc",
		"from_version": "v1",
		"to_version":   "v2",
		"instances":    []string{"ui-net"},
		"actor":        "alice-sre",
	}, http.StatusOK)
	if upgResp["simulation"] == nil {
		t.Fatalf("expected simulated upgrade response, got %+v", upgResp)
	}

	// Stage 1-click destroy via UI API!
	desResp := postJSON(t, ts.URL+"/api/blueprint/destroy", map[string]any{
		"blueprint_id": "private-vpc",
		"instance":     "ui-net",
		"actor":        "alice-sre",
	}, http.StatusOK)
	if desResp["simulation"] == nil {
		t.Fatalf("expected simulated destroy response, got %+v", desResp)
	}
}

func fetchSnapshot(t *testing.T, baseURL string) SnapshotResponse {
	t.Helper()
	resp, err := http.Get(baseURL + "/api/snapshot")
	if err != nil {
		t.Fatalf("GET /api/snapshot: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/snapshot status=%d", resp.StatusCode)
	}
	var snap SnapshotResponse
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	return snap
}

func postJSON(t *testing.T, url string, body any, wantStatus int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST %s status=%d want=%d body=%+v", url, resp.StatusCode, wantStatus, out)
	}
	return out
}
