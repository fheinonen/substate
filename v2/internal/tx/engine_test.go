package tx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/risk"
	"github.com/fheinonen/substate/v2/internal/store"
)

func newTestEngine(t *testing.T) (*Engine, *provider.MemoryManager, *atomic.Int64) {
	t.Helper()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pm := provider.NewMemoryManager()
	var clock atomic.Int64
	clock.Store(10000)
	eng := NewEngine(st, pm)
	eng.Now = func() int64 { return clock.Load() }
	return eng, pm, &clock
}

func assertAgentErr(t *testing.T, err error, code protocol.ErrorCode) *protocol.AgentError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	var ae *protocol.AgentError
	if !errors.As(err, &ae) {
		t.Fatalf("expected AgentError(%s), got %T: %v", code, err, err)
	}
	if ae.Code != code {
		t.Fatalf("expected error code %s, got %s (%s)", code, ae.Code, ae.Message)
	}
	return ae
}

func TestSchemaIntrospectionAndValidatedPatch(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newTestEngine(t)

	types, err := eng.ListTypes(ctx, "aws")
	if err != nil || len(types) < 5 {
		t.Fatalf("list types failed: %v %v", types, err)
	}
	sc, err := eng.DescribeSchema(ctx, "aws", "aws_vpc")
	if err != nil || sc == nil || len(sc.Required) != 1 || sc.Required[0] != "cidr_block" {
		t.Fatalf("describe schema unexpected: %+v err=%v", sc, err)
	}

	beg, err := eng.Begin(ctx, BeginReq{AgentID: "agent-schema", Description: "test validation"})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	// Hallucinated attribute + read-only computed `id` + missing required `cidr_block` MUST fail before touching branch.
	_, err = eng.Patch(ctx, PatchReq{
		TxID:        beg.Branch.TxID,
		Op:          store.PatchUpsert,
		NodeID:      "aws_vpc.bad",
		ProviderKey: "aws",
		TypeName:    "aws_vpc",
		Config: map[string]any{
			"id":               "vpc-hallucinated",
			"nonexistent_flag": true,
		},
	})
	ae := assertAgentErr(t, err, protocol.ErrSchemaValidation)
	if ae.Retryable {
		t.Fatalf("schema validation error should not be retryable blindly")
	}

	// Valid patch succeeds.
	pr, err := eng.Patch(ctx, PatchReq{
		TxID:        beg.Branch.TxID,
		Op:          store.PatchUpsert,
		NodeID:      "aws_vpc.main",
		AccountID:   "111122223333",
		Region:      "eu-north-1",
		ProviderKey: "aws",
		TypeName:    "aws_vpc",
		Config:      map[string]any{"cidr_block": "10.0.0.0/16"},
	})
	if err != nil || pr.PatchSeq != 1 {
		t.Fatalf("valid patch failed: %+v err=%v", pr, err)
	}
}

func TestConcurrentCoWBranchesAndAdvisoryClaims(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newTestEngine(t)

	// Agent A claims aws_vpc.main before editing.
	claimsA, err := eng.ClaimSubgraph(ctx, ClaimReq{
		AgentID: "agent-a",
		Intent:  "adding subnet",
		NodeIDs: []string{"aws_vpc.main"},
		TTLSec:  300,
	})
	if err != nil || len(claimsA) != 1 {
		t.Fatalf("claim A failed: %+v err=%v", claimsA, err)
	}

	// Agent B attempting to claim the same node gets structured retryable ErrClaimConflict.
	_, err = eng.ClaimSubgraph(ctx, ClaimReq{
		AgentID: "agent-b",
		Intent:  "editing vpc tags",
		NodeIDs: []string{"aws_vpc.main"},
		TTLSec:  300,
	})
	ae := assertAgentErr(t, err, protocol.ErrClaimConflict)
	if !ae.Retryable || ae.RetryAfterSec <= 0 {
		t.Fatalf("expected retryable claim conflict with retry_after_sec, got %+v", ae)
	}

	// Two CoW branches speculate concurrently without mutating persisted state.
	tx1, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-a", Description: "branch 1"})
	tx2, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-b", Description: "branch 2"})

	_, err = eng.Patch(ctx, PatchReq{
		TxID: tx1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.main",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{"cidr_block": "10.10.0.0/16"},
	})
	if err != nil {
		t.Fatalf("patch tx1: %v", err)
	}
	_, err = eng.Patch(ctx, PatchReq{
		TxID: tx2.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.main",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{"cidr_block": "10.20.0.0/16"},
	})
	if err != nil {
		t.Fatalf("patch tx2: %v", err)
	}

	sim1, err := eng.Simulate(ctx, SimulateReq{TxID: tx1.Branch.TxID})
	if err != nil {
		t.Fatalf("sim1: %v", err)
	}
	sim2, err := eng.Simulate(ctx, SimulateReq{TxID: tx2.Branch.TxID})
	if err != nil {
		t.Fatalf("sim2: %v", err)
	}
	if sim1.PlanDigest == sim2.PlanDigest {
		t.Fatalf("distinct branches produced identical digest %s", sim1.PlanDigest)
	}
	if len(sim2.OtherAgentClaims) != 1 || sim2.OtherAgentClaims[0].AgentID != "agent-a" {
		t.Fatalf("expected sim2 to surface agent-a's active claim, got %+v", sim2.OtherAgentClaims)
	}

	// Persisted graph is still completely untouched!
	nodes, _ := eng.QueryNodes(ctx, store.NodeFilter{})
	if len(nodes) != 0 {
		t.Fatalf("expected 0 persisted nodes after speculative simulations, got %d", len(nodes))
	}
}

func TestScopedObserverAndDependencyConeRefresh(t *testing.T) {
	ctx := context.Background()
	eng, pm, clock := newTestEngine(t)

	// Commit VPC + Subnet.
	b1, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-net", Description: "create vpc and subnet"})
	_, err := eng.Patch(ctx, PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.main",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{"cidr_block": "10.0.0.0/16"},
	})
	if err != nil {
		t.Fatalf("patch vpc: %v", err)
	}
	_, err = eng.Patch(ctx, PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_subnet.app",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_subnet",
		Config: map[string]any{
			"vpc_id":     map[string]any{"$ref": "aws_vpc.main", "attr": "id"},
			"cidr_block": "10.0.1.0/24",
		},
	})
	if err != nil {
		t.Fatalf("patch subnet: %v", err)
	}
	sim1, err := eng.Simulate(ctx, SimulateReq{TxID: b1.Branch.TxID})
	if err != nil {
		t.Fatalf("sim1: %v", err)
	}
	if len(sim1.Waves) != 2 || sim1.Waves[0][0] != "aws_vpc.main" || sim1.Waves[1][0] != "aws_subnet.app" {
		t.Fatalf("expected 2 DAG waves [vpc] -> [subnet], got %+v", sim1.Waves)
	}
	c1, err := eng.Commit(ctx, CommitReq{TxID: b1.Branch.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "k-init-net"})
	if err != nil {
		t.Fatalf("commit init: %v", err)
	}

	// Register a healthy scoped event-only observer for (aws, 111122223333, eu-north-1).
	if err := eng.RecordObserverHeartbeat(ctx, &store.ObserverHeartbeat{
		ObserverID:      "obs-eu-north-1",
		Mode:            "event",
		ScopeProvider:   "aws",
		ScopeAccount:    "111122223333",
		ScopeRegion:     "eu-north-1",
		LastHeartbeatAt: clock.Load(),
		Status:          "HEALTHY",
	}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	// Advance clock by 400s (> DepMaxAgeSec=300s) and keep observer heartbeat fresh,
	// while deleting the upstream VPC out-of-band directly in the cloud!
	clock.Add(400)
	_ = eng.RecordObserverHeartbeat(ctx, &store.ObserverHeartbeat{
		ObserverID:      "obs-eu-north-1",
		Mode:            "event",
		ScopeProvider:   "aws",
		ScopeAccount:    "111122223333",
		ScopeRegion:     "eu-north-1",
		LastHeartbeatAt: clock.Load(),
		Status:          "HEALTHY",
	})
	var vpcID string
	for _, a := range c1.Applied {
		if a.NodeID == "aws_vpc.main" {
			vpcID, _ = a.LiveState["id"].(string)
		}
	}
	if !pm.SimulateOutOfBandDelete("aws", "aws_vpc", vpcID) {
		t.Fatalf("failed to simulate out-of-band VPC delete for id %q", vpcID)
	}

	// Now open a transaction touching ONLY aws_subnet.app (updating tags).
	// Auto mode MUST refresh stale upstream dependency aws_vpc.main and detect its deletion!
	b2, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-net", Description: "tag subnet"})
	_, err = eng.Patch(ctx, PatchReq{
		TxID: b2.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_subnet.app",
		Config: map[string]any{"tags": map[string]any{"env": "prod"}},
	})
	if err != nil {
		t.Fatalf("patch subnet tag: %v", err)
	}
	sim2, err := eng.Simulate(ctx, SimulateReq{TxID: b2.Branch.TxID, RefreshMode: "auto"})
	if err != nil {
		t.Fatalf("sim2: %v", err)
	}
	foundVPCDrift := false
	for _, d := range sim2.UpstreamDrift {
		if d == "aws_vpc.main" {
			foundVPCDrift = true
		}
	}
	if !foundVPCDrift {
		t.Fatalf("expected dependency-cone refresh to detect out-of-band deletion of aws_vpc.main, got refreshed=%v drift=%v", sim2.RefreshedNodes, sim2.UpstreamDrift)
	}
}

func TestReversibilityPolicyApprovalAndSensitiveMasking(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newTestEngine(t)

	// Install non-overridable capability policy: require human approval for IRREVERSIBLE actions.
	_, err := eng.SetPolicy(ctx, &store.AgentPolicy{
		PolicyID:             "pol-prod-safety",
		AgentPattern:         "agent-*",
		ProtectedTypes:       []string{"aws_db_instance"},
		MaxReversibilityAuto: string(risk.TierReversible),
		RequireApprovalTiers: []string{string(risk.TierIrreversible)},
		Enabled:              true,
		UpdatedBy:            "security-admin",
	})
	if err != nil {
		t.Fatalf("set policy: %v", err)
	}

	// 1. Create RDS with sensitive password (CREATE is REVERSIBLE -> auto-allowed).
	const secretPass = "SuperSecretProdPassword!99"
	b1, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-db", Description: "create prod rds"})
	_, err = eng.Patch(ctx, PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_db_instance.orders",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_db_instance",
		Config: map[string]any{
			"identifier":          "orders-db",
			"engine":              "postgres",
			"instance_class":      "db.t4g.micro",
			"password":            secretPass,
			"publicly_accessible": false,
		},
	})
	if err != nil {
		t.Fatalf("patch rds: %v", err)
	}
	sim1, err := eng.Simulate(ctx, SimulateReq{
		TxID:       b1.Branch.TxID,
		Invariants: []oracle.InvariantSpec{{Name: "no-public-rds", Kind: "builtin:no_public_rds"}},
	})
	if err != nil {
		t.Fatalf("sim1: %v", err)
	}
	if !sim1.Invariants.Passed {
		t.Fatalf("expected invariants pass: %+v", sim1.Invariants)
	}
	// Verify secret NEVER leaks in SimulationResult JSON!
	simJSON, _ := json.Marshal(sim1)
	if strings.Contains(string(simJSON), secretPass) {
		t.Fatalf("SECRET LEAKED in Simulate JSON: %s", string(simJSON))
	}
	if !strings.Contains(string(simJSON), SensitiveMask) {
		t.Fatalf("expected sensitive mask in Simulate JSON")
	}

	c1, err := eng.Commit(ctx, CommitReq{TxID: b1.Branch.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "k-rds-create"})
	if err != nil {
		t.Fatalf("commit rds create: %v", err)
	}
	c1JSON, _ := json.Marshal(c1)
	if strings.Contains(string(c1JSON), secretPass) {
		t.Fatalf("SECRET LEAKED in CommitResult JSON")
	}

	// Verify Query & Neighbors ALSO redact sensitive attributes!
	views, err := eng.QueryNodes(ctx, store.NodeFilter{TypeName: "aws_db_instance"})
	if err != nil || len(views) != 1 {
		t.Fatalf("query rds: %v", err)
	}
	qJSON, _ := json.Marshal(views)
	if strings.Contains(string(qJSON), secretPass) {
		t.Fatalf("SECRET LEAKED in QueryNodes JSON")
	}
	nb, err := eng.Neighbors(ctx, "aws_db_instance.orders", 1)
	if err != nil {
		t.Fatalf("neighbors: %v", err)
	}
	nbJSON, _ := json.Marshal(nb)
	if strings.Contains(string(nbJSON), secretPass) {
		t.Fatalf("SECRET LEAKED in Neighbors JSON")
	}

	// 2. Attempt to DELETE the RDS instance -> classified IRREVERSIBLE -> Commit MUST fail with ErrApprovalRequired!
	b2, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-db", Description: "delete prod rds"})
	_, err = eng.Patch(ctx, PatchReq{TxID: b2.Branch.TxID, Op: store.PatchDelete, NodeID: "aws_db_instance.orders"})
	if err != nil {
		t.Fatalf("patch delete: %v", err)
	}
	sim2, err := eng.Simulate(ctx, SimulateReq{TxID: b2.Branch.TxID})
	if err != nil {
		t.Fatalf("sim2: %v", err)
	}
	if sim2.Policy.MaxTier != risk.TierIrreversible || !sim2.Policy.ApprovalRequired {
		t.Fatalf("expected IRREVERSIBLE + ApprovalRequired, got %+v", sim2.Policy)
	}
	_, err = eng.Commit(ctx, CommitReq{TxID: b2.Branch.TxID, PlanDigest: sim2.PlanDigest, IdempotencyKey: "k-rds-del-unapproved"})
	assertAgentErr(t, err, protocol.ErrApprovalRequired)

	// Tampered digest approval MUST fail!
	_, err = eng.Approve(ctx, ApproveReq{TxID: b2.Branch.TxID, PlanDigest: "sha256:tampered", Approver: "human-sre"})
	assertAgentErr(t, err, protocol.ErrPlanDigestMismatch)

	// Exact (tx_id, plan_digest) approval unblocks commit!
	_, err = eng.Approve(ctx, ApproveReq{TxID: b2.Branch.TxID, PlanDigest: sim2.PlanDigest, Approver: "human-sre", Reason: "scheduled decommission"})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	c2, err := eng.Commit(ctx, CommitReq{TxID: b2.Branch.TxID, PlanDigest: sim2.PlanDigest, IdempotencyKey: "k-rds-del-approved"})
	if err != nil || c2.Summary["DELETE"] != 1 {
		t.Fatalf("approved commit failed: %+v err=%v", c2, err)
	}
}

func TestPostApplyOracleAutoRollbackAndManualFencedRollback(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := newTestEngine(t)

	// 1. Seed a bucket with tags={"env":"staging"}.
	b1, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-s3", Description: "create bucket"})
	_, _ = eng.Patch(ctx, PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_s3_bucket.assets",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_s3_bucket",
		Config: map[string]any{"bucket": "assets-bucket-001", "acl": "private"},
	})
	sim1, _ := eng.Simulate(ctx, SimulateReq{TxID: b1.Branch.TxID})
	c1, err := eng.Commit(ctx, CommitReq{TxID: b1.Branch.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "k-s3-1"})
	if err != nil {
		t.Fatalf("commit s3 1: %v", err)
	}

	// 2. Update bucket ACL to "public-read", but attach a post-apply convergence probe requiring acl == "private".
	// Commit MUST fail with ErrOracleFailed AND automatically roll back both cloud and DB to acl == "private"!
	b2, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-s3", Description: "bad acl update"})
	_, _ = eng.Patch(ctx, PatchReq{
		TxID: b2.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_s3_bucket.assets",
		Config: map[string]any{"acl": "public-read"},
	})
	sim2, _ := eng.Simulate(ctx, SimulateReq{TxID: b2.Branch.TxID})
	_, err = eng.Commit(ctx, CommitReq{
		TxID:           b2.Branch.TxID,
		PlanDigest:     sim2.PlanDigest,
		IdempotencyKey: "k-s3-bad",
		Probes: []oracle.ProbeSpec{
			{Name: "must-be-private", Kind: "read_attr_equals", NodeID: "aws_s3_bucket.assets", Attr: "acl", Expected: "private"},
		},
	})
	ae := assertAgentErr(t, err, protocol.ErrOracleFailed)
	det, _ := ae.Details.(map[string]any)
	if rolledBack, _ := det["rolled_back"].(bool); !rolledBack {
		t.Fatalf("expected automatic rollback on oracle failure, got details=%+v", det)
	}
	nodeAfter, _ := eng.Store.GetNode(ctx, "aws_s3_bucket.assets")
	if nodeAfter == nil || nodeAfter.LiveState["acl"] != "private" || nodeAfter.DesiredConfig["acl"] != "private" {
		t.Fatalf("expected bucket restored to acl=private after auto-rollback, got %+v", nodeAfter)
	}

	// 3. Test manual Rollback fencing conflict guard:
	// Because auto-rollback mutated aws_s3_bucket.assets with a newer fencing token than c1,
	// rolling back c1 without Force MUST return ErrRollbackConflict!
	_, err = eng.Rollback(ctx, RollbackReq{RunID: c1.RunID, AgentID: "ops"})
	assertAgentErr(t, err, protocol.ErrRollbackConflict)

	// Force=true succeeds and deletes the created bucket from c1.
	rbRes, err := eng.Rollback(ctx, RollbackReq{RunID: c1.RunID, AgentID: "ops", Force: true})
	if err != nil || len(rbRes.DeletedNodes) != 1 || rbRes.DeletedNodes[0] != "aws_s3_bucket.assets" {
		t.Fatalf("force rollback c1 failed: %+v err=%v", rbRes, err)
	}
	gone, _ := eng.Store.GetNode(ctx, "aws_s3_bucket.assets")
	if gone != nil {
		t.Fatalf("expected node deleted after rolling back CREATE run, got %+v", gone)
	}
}

func TestStripeIdempotencyReplayAndConflict(t *testing.T) {
	ctx := context.Background()
	eng, pm, _ := newTestEngine(t)

	b1, _ := eng.Begin(ctx, BeginReq{AgentID: "agent-idem", Description: "create vpc"})
	_, _ = eng.Patch(ctx, PatchReq{
		TxID: b1.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.idem",
		AccountID: "111122223333", Region: "eu-north-1", ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{"cidr_block": "10.99.0.0/16"},
	})
	sim1, _ := eng.Simulate(ctx, SimulateReq{TxID: b1.Branch.TxID})
	c1, err := eng.Commit(ctx, CommitReq{TxID: b1.Branch.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "stripe-key-1"})
	if err != nil || c1.Replayed {
		t.Fatalf("first commit failed: %+v err=%v", c1, err)
	}
	_, _, appliesBefore := pm.Stats()

	// Replay with identical key + payload returns cached CommitResult with Replayed=true and ZERO new provider applies!
	c2, err := eng.Commit(ctx, CommitReq{TxID: b1.Branch.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "stripe-key-1"})
	if err != nil || !c2.Replayed || c2.RunID != c1.RunID {
		t.Fatalf("expected idempotent replay of run %s, got %+v err=%v", c1.RunID, c2, err)
	}
	_, _, appliesAfter := pm.Stats()
	if appliesAfter != appliesBefore {
		t.Fatalf("expected 0 extra provider applies on replay, got %d -> %d", appliesBefore, appliesAfter)
	}

	// Reusing the same idempotency key with a different payload MUST fail with ErrIdempotencyConflict!
	_, err = eng.Commit(ctx, CommitReq{TxID: b1.Branch.TxID, PlanDigest: "sha256:other", IdempotencyKey: "stripe-key-1"})
	assertAgentErr(t, err, protocol.ErrIdempotencyConflict)
}

func TestRealGRPCProviderPluginEndToEnd(t *testing.T) {
	binPath, err := filepath.Abs("../../../zig-out/bin/testprovider")
	if err != nil {
		t.Skip("cannot resolve testprovider path")
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Skipf("testprovider binary not present at %s: %v", binPath, err)
	}

	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	gm := provider.NewGRPCManager()
	defer gm.Close(ctx)

	if err := gm.Open(ctx, provider.OpenConfig{
		ProviderKey: "test",
		BinaryPath:  binPath,
	}); err != nil {
		t.Fatalf("open real gRPC testprovider: %v", err)
	}

	eng := NewEngine(st, gm)
	types, err := eng.ListTypes(ctx, "test")
	if err != nil || len(types) == 0 {
		t.Fatalf("list real gRPC provider types: %v err=%v", types, err)
	}

	// Pick the first resource type exposed by testprovider and inspect its schema dynamically.
	targetType := "test_resource"
	found := false
	for _, tp := range types {
		if tp == targetType {
			found = true
			break
		}
	}
	if !found {
		targetType = types[0]
	}
	sc, err := eng.DescribeSchema(ctx, "test", targetType)
	if err != nil || sc == nil {
		t.Fatalf("describe real gRPC schema %s: %v", targetType, err)
	}

	// Build a minimal valid config from schema required/optional string attrs.
	cfg := map[string]any{}
	if _, ok := sc.Attributes["name"]; ok {
		cfg["name"] = "v2-grpc-hello"
	} else {
		for _, req := range sc.Required {
			cfg[req] = "v2-grpc-val"
		}
	}

	b, err := eng.Begin(ctx, BeginReq{AgentID: "agent-grpc", Description: "real grpc tx"})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := eng.Patch(ctx, PatchReq{
		TxID:        b.Branch.TxID,
		Op:          store.PatchUpsert,
		NodeID:      targetType + ".demo",
		ProviderKey: "test",
		TypeName:    targetType,
		Config:      cfg,
	}); err != nil {
		t.Fatalf("patch real grpc resource: %v", err)
	}
	sim, err := eng.Simulate(ctx, SimulateReq{TxID: b.Branch.TxID})
	if err != nil {
		t.Fatalf("simulate real grpc: %v", err)
	}
	if sim.Summary["CREATE"] != 1 {
		t.Fatalf("expected 1 CREATE action, got %+v", sim.Summary)
	}
	commitRes, err := eng.Commit(ctx, CommitReq{
		TxID:           b.Branch.TxID,
		PlanDigest:     sim.PlanDigest,
		IdempotencyKey: "k-grpc-1",
	})
	if err != nil || commitRes.Summary["CREATE"] != 1 {
		t.Fatalf("commit real grpc failed: %+v err=%v", commitRes, err)
	}

	// Now roll back the real gRPC resource cleanly!
	rb, err := eng.Rollback(ctx, RollbackReq{RunID: commitRes.RunID, AgentID: "agent-grpc"})
	if err != nil || len(rb.DeletedNodes) != 1 {
		t.Fatalf("rollback real grpc failed: %+v err=%v", rb, err)
	}
}
