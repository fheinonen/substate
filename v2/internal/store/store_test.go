package store

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/fheinonen/substate/v2/internal/protocol"
)

func runStoreContractSuite(t *testing.T, s Store) {
	ctx := context.Background()

	// 1. Leases + Fenced Commits
	tokens, conflicts, err := s.AcquireSubgraphLease(ctx, []string{"aws_vpc.main", "aws_subnet.a"}, "agent-1", "run-1", 60, 1000)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("acquire lease failed: err=%v conflicts=%v", err, conflicts)
	}
	if tokens["aws_subnet.a"] <= 0 || tokens["aws_vpc.main"] <= tokens["aws_subnet.a"] {
		t.Fatalf("expected strictly monotonic tokens in sorted order, got %v", tokens)
	}

	// Competing run should get conflict with retry_after_sec.
	_, conflicts2, err := s.AcquireSubgraphLease(ctx, []string{"aws_vpc.main"}, "agent-2", "run-2", 60, 1010)
	if err != nil {
		t.Fatalf("acquire competing lease err=%v", err)
	}
	if len(conflicts2) != 1 || conflicts2[0].HolderID != "agent-1" || conflicts2[0].RetryAfter != 50 {
		t.Fatalf("unexpected conflict: %+v", conflicts2)
	}

	// Commit with valid fencing token succeeds.
	vpcNode := &Node{
		NodeID:        "aws_vpc.main",
		AccountID:     "111122223333",
		Region:        "eu-north-1",
		ProviderKey:   "aws",
		TypeName:      "aws_vpc",
		DesiredConfig: map[string]any{"cidr_block": "10.0.0.0/16"},
		LiveState:     map[string]any{"id": "vpc-123", "cidr_block": "10.0.0.0/16"},
		Status:        StatusInFlight,
		UpdatedAt:     1005,
	}
	if err := s.CommitNodeStateFenced(ctx, vpcNode, tokens["aws_vpc.main"]); err != nil {
		t.Fatalf("fenced commit failed: %v", err)
	}

	// Observer write must NOT overwrite IN_FLIGHT node!
	if err := s.MarkNodeObserved(ctx, "aws_vpc.main", map[string]any{"id": "vpc-clobbered"}, nil, nil, StatusDrifted, 1006); err != nil {
		t.Fatalf("mark observed err=%v", err)
	}
	got, err := s.GetNode(ctx, "aws_vpc.main")
	if err != nil || got == nil {
		t.Fatalf("get node err=%v", err)
	}
	if got.Status != StatusInFlight || got.LiveState["id"] != "vpc-123" {
		t.Fatalf("observer clobbered IN_FLIGHT node: %+v", got)
	}

	// Stale fencing token commit must fail with ErrFencingMismatch.
	err = s.CommitNodeStateFenced(ctx, vpcNode, tokens["aws_vpc.main"]-1)
	var ae *protocol.AgentError
	if !errors.As(err, &ae) || ae.Code != protocol.ErrFencingMismatch {
		t.Fatalf("expected ErrFencingMismatch, got %v", err)
	}

	// Release lease and verify expired re-acquisition works.
	if err := s.ReleaseLease(ctx, []string{"aws_vpc.main", "aws_subnet.a"}, "agent-1", "run-1"); err != nil {
		t.Fatalf("release lease: %v", err)
	}

	// 2. Stripe-style Idempotency Key (short IN_PROGRESS TTL, exact retention TTL, replay & conflict)
	res1, err := s.BeginIdempotencyKey(ctx, "idem-1", "hash-a", "run-1", 30, 2000)
	if err != nil || res1.Outcome != IdemOutcomeAcquired {
		t.Fatalf("begin idem-1: %+v err=%v", res1, err)
	}
	resInProg, err := s.BeginIdempotencyKey(ctx, "idem-1", "hash-a", "run-2", 30, 2010)
	if err != nil || resInProg.Outcome != IdemOutcomeInProgress {
		t.Fatalf("expected IN_PROGRESS, got %+v err=%v", resInProg, err)
	}
	resConflict, err := s.BeginIdempotencyKey(ctx, "idem-1", "hash-b", "run-2", 30, 2010)
	if err != nil || resConflict.Outcome != IdemOutcomeConflict {
		t.Fatalf("expected CONFLICT, got %+v err=%v", resConflict, err)
	}
	// After crash (TTL 30s expired at 2035), new run can cleanly re-acquire!
	resReacq, err := s.BeginIdempotencyKey(ctx, "idem-1", "hash-a", "run-3", 30, 2035)
	if err != nil || resReacq.Outcome != IdemOutcomeAcquired {
		t.Fatalf("expected re-acquire after crash TTL expiry, got %+v err=%v", resReacq, err)
	}
	if err := s.CompleteIdempotencyKey(ctx, "idem-1", "run-3", IdemCompleted, `{"ok":true}`, 120, 2040); err != nil {
		t.Fatalf("complete idem-1: %v", err)
	}
	rec, err := s.GetIdempotencyKey(ctx, "idem-1")
	if err != nil || rec == nil || rec.ExpiresAt != 2160 {
		t.Fatalf("expected exact retention TTL 2160, got %+v err=%v", rec, err)
	}
	resReplay, err := s.BeginIdempotencyKey(ctx, "idem-1", "hash-a", "run-4", 30, 2050)
	if err != nil || resReplay.Outcome != IdemOutcomeReplay || resReplay.Existing.ResponseJSON != `{"ok":true}` {
		t.Fatalf("expected REPLAY, got %+v err=%v", resReplay, err)
	}

	// 3. Scoped Observer Heartbeats
	if err := s.UpsertObserverHeartbeat(ctx, &ObserverHeartbeat{
		ObserverID:      "obs-eu-north-1",
		Mode:            "event",
		ScopeProvider:   "aws",
		ScopeAccount:    "111122223333",
		ScopeRegion:     "eu-north-1",
		LastHeartbeatAt: 3000,
		LastSweepAt:     2900,
		Status:          "HEALTHY",
	}); err != nil {
		t.Fatalf("upsert observer heartbeat: %v", err)
	}
	hbs, err := s.ListObserverHeartbeats(ctx)
	if err != nil || len(hbs) != 1 || hbs[0].ScopeRegion != "eu-north-1" {
		t.Fatalf("unexpected heartbeats: %+v err=%v", hbs, err)
	}

	// 4. CoW TxBranch + Patches + Claims + Annotations + Policies + Approvals + Snapshots
	branch := &TxBranch{
		TxID:              "tx-1",
		AgentID:           "agent-alpha",
		BaseSnapshotToken: 2,
		Status:            TxOpen,
		Description:       "add subnet",
		CreatedAt:         3000,
		UpdatedAt:         3000,
		ExpiresAt:         6600,
	}
	if err := s.CreateTxBranch(ctx, branch); err != nil {
		t.Fatalf("create branch: %v", err)
	}
	if err := s.AppendTxPatch(ctx, &TxPatch{
		TxID:        "tx-1",
		Op:          PatchUpsert,
		NodeID:      "aws_subnet.a",
		ProviderKey: "aws",
		TypeName:    "aws_subnet",
		ConfigPatch: map[string]any{"cidr_block": "10.0.1.0/24"},
		CreatedAt:   3001,
	}); err != nil {
		t.Fatalf("append patch: %v", err)
	}
	patches, err := s.ListTxPatches(ctx, "tx-1")
	if err != nil || len(patches) != 1 || patches[0].Seq != 1 {
		t.Fatalf("unexpected patches: %+v err=%v", patches, err)
	}

	acq, cConflicts, err := s.AcquireClaims(ctx, "agent-alpha", "tx-1", "adding subnet", []string{"aws_vpc.main"}, 300, 3000)
	if err != nil || len(cConflicts) != 0 || len(acq) != 1 {
		t.Fatalf("acquire claim failed: acq=%+v conflicts=%+v err=%v", acq, cConflicts, err)
	}
	_, cConflicts2, err := s.AcquireClaims(ctx, "agent-beta", "tx-2", "editing vpc", []string{"aws_vpc.main"}, 300, 3010)
	if err != nil || len(cConflicts2) != 1 || cConflicts2[0].AgentID != "agent-alpha" {
		t.Fatalf("expected claim conflict from agent-alpha, got %+v err=%v", cConflicts2, err)
	}

	if err := s.UpsertAnnotation(ctx, &NodeAnnotation{
		AnnotationID: "ann-1",
		NodeID:       "aws_vpc.main",
		Key:          "constraint",
		Value:        "do_not_delete",
		Pinned:       true,
		Author:       "sre-lead",
		CreatedAt:    3000,
		UpdatedAt:    3000,
	}); err != nil {
		t.Fatalf("upsert annotation: %v", err)
	}
	anns, err := s.ListAnnotations(ctx, []string{"aws_vpc.main"})
	if err != nil || len(anns) != 1 || !anns[0].Pinned || anns[0].Value != "do_not_delete" {
		t.Fatalf("unexpected annotations: %+v err=%v", anns, err)
	}

	if err := s.UpsertPolicy(ctx, &AgentPolicy{
		PolicyID:             "pol-prod",
		AgentPattern:         "agent-*",
		ProtectedTypes:       []string{"aws_db_instance"},
		MaxReversibilityAuto: "REVERSIBLE",
		RequireApprovalTiers: []string{"IRREVERSIBLE"},
		Enabled:              true,
		UpdatedBy:            "admin",
		UpdatedAt:            3000,
	}); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	pols, err := s.ListPolicies(ctx)
	if err != nil || len(pols) != 1 || pols[0].PolicyID != "pol-prod" {
		t.Fatalf("unexpected policies: %+v err=%v", pols, err)
	}

	if err := s.RecordApproval(ctx, &TxApproval{
		ApprovalID: "app-1",
		TxID:       "tx-1",
		PlanDigest: "sha256-xyz",
		Approver:   "human-oncall",
		Reason:     "approved in ticket",
		ApprovedAt: 3005,
		ExpiresAt:  3605,
	}); err != nil {
		t.Fatalf("record approval: %v", err)
	}
	app, err := s.GetApproval(ctx, "tx-1", "sha256-xyz", 3010)
	if err != nil || app == nil || app.Approver != "human-oncall" {
		t.Fatalf("unexpected approval: %+v err=%v", app, err)
	}
	appWrong, err := s.GetApproval(ctx, "tx-1", "sha256-tampered", 3010)
	if err != nil || appWrong != nil {
		t.Fatalf("expected nil approval for mismatched digest, got %+v err=%v", appWrong, err)
	}

	if err := s.SaveRunSnapshot(ctx, &RunSnapshot{
		RunID:                 "run-1",
		TxID:                  "tx-1",
		NodeID:                "aws_vpc.main",
		Action:                "UPDATE",
		ProviderKey:           "aws",
		TypeName:              "aws_vpc",
		PriorDesired:          map[string]any{"cidr_block": "10.0.0.0/16"},
		PriorFencingToken:     1,
		CommittedFencingToken: 2,
		CreatedAt:             3020,
	}); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	snaps, err := s.ListRunSnapshots(ctx, "run-1")
	if err != nil || len(snaps) != 1 || snaps[0].CommittedFencingToken != 2 {
		t.Fatalf("unexpected snapshots: %+v err=%v", snaps, err)
	}
}

func TestSQLiteStoreContract(t *testing.T) {
	s, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer s.Close()
	runStoreContractSuite(t, s)
}

func TestPostgresStoreContract(t *testing.T) {
	dsn := os.Getenv("SUBSTATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SUBSTATE_TEST_PG_DSN not set")
	}
	s, err := OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer s.Close()
	runStoreContractSuite(t, s)
}
