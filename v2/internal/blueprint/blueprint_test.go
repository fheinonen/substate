package blueprint

import (
	"context"
	"errors"
	"testing"

	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func TestBlueprintInstantiateUpgradePatchWhereRebaseAndTFJSON(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())

	// 1. Instantiate built-in private-vpc@v1 in 1 single call (creates VPC + 3 AZ subnets + pinned annotations!).
	inst, err := Instantiate(ctx, eng, InstantiateReq{
		AgentID:     "agent-platform",
		BlueprintID: "private-vpc",
		Version:     "v1",
		Params: map[string]any{
			"name":         "payments",
			"cidr_prefix":  "10.55",
			"subnet_count": 3,
			"owner":        "payments-team",
			"account_id":   "111122223333",
			"region":       "eu-north-1",
		},
	})
	if err != nil {
		t.Fatalf("instantiate private-vpc@v1: %v", err)
	}
	if len(inst.NodesPatched) != 4 {
		t.Fatalf("expected 4 nodes (1 vpc + 3 subnets), got %v", inst.NodesPatched)
	}
	sim1, err := eng.Simulate(ctx, tx.SimulateReq{TxID: inst.TxID})
	if err != nil || len(sim1.Waves) != 2 {
		t.Fatalf("simulate blueprint: %+v err=%v", sim1, err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: inst.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "bp-init-1"}); err != nil {
		t.Fatalf("commit blueprint: %v", err)
	}

	// 2. Set-oriented bulk patch (tx.PatchWhere): merge a cost_center tag onto ALL subnets downstream of aws_vpc.payments!
	bBulk, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-finops", Description: "tag all payments subnets"})
	pw, err := eng.PatchWhere(ctx, tx.PatchWhereReq{
		TxID:         bBulk.Branch.TxID,
		DownstreamOf: "aws_vpc.payments",
		Filter:       store.NodeFilter{TypeName: "aws_subnet"},
		Config:       map[string]any{"tags": map[string]any{"CostCenter": "cc-900"}},
	})
	if err != nil || pw.PatchesApplied != 3 {
		t.Fatalf("patch_where failed: %+v err=%v", pw, err)
	}
	simBulk, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: bBulk.Branch.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bBulk.Branch.TxID, PlanDigest: simBulk.PlanDigest, IdempotencyKey: "pw-1"}); err != nil {
		t.Fatalf("commit patch_where: %v", err)
	}
	sub0, _ := st.GetNode(ctx, "aws_subnet.payments_0")
	subTags, _ := sub0.DesiredConfig["tags"].(map[string]any)
	if subTags["CostCenter"] != "cc-900" || subTags["Owner"] != "payments-team" {
		t.Fatalf("expected merged tags preserving Owner + adding CostCenter, got %+v", subTags)
	}

	// 3. tx.Rebase — 3-way attribute commutativity + conflict detection!
	// Both Agent A and Agent B branch from the same head token.
	bA, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-a", Description: "toggle dns"})
	bB, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-b", Description: "update tags"})
	bC, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-c", Description: "conflicting dns edit"})

	_, _ = eng.Patch(ctx, tx.PatchReq{TxID: bA.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_vpc.payments", Config: map[string]any{"enable_dns_hostnames": false}})
	_, _ = eng.Patch(ctx, tx.PatchReq{TxID: bB.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_vpc.payments", Config: map[string]any{"tags": map[string]any{"Name": "payments-vpc", "Rebased": "yes"}}})
	_, _ = eng.Patch(ctx, tx.PatchReq{TxID: bC.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_vpc.payments", Config: map[string]any{"enable_dns_hostnames": true}})

	// Agent A commits first!
	simA, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: bA.Branch.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bA.Branch.TxID, PlanDigest: simA.PlanDigest, IdempotencyKey: "rebase-a"}); err != nil {
		t.Fatalf("commit A: %v", err)
	}

	// Agent B edited a disjoint attribute (`tags` vs `enable_dns_hostnames`) -> clean auto-rebase!
	rebB, err := eng.Rebase(ctx, tx.RebaseReq{TxID: bB.Branch.TxID})
	if err != nil || !rebB.Rebased || len(rebB.CommutedNodes) != 1 {
		t.Fatalf("expected clean commutative rebase for Agent B, got %+v err=%v", rebB, err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bB.Branch.TxID, PlanDigest: rebB.Simulation.PlanDigest, IdempotencyKey: "rebase-b"}); err != nil {
		t.Fatalf("commit rebased B: %v", err)
	}

	// Agent C edited the SAME attribute (`enable_dns_hostnames`) as Agent A -> MUST return ErrRebaseConflict!
	_, err = eng.Rebase(ctx, tx.RebaseReq{TxID: bC.Branch.TxID})
	var ae *protocol.AgentError
	if !errors.As(err, &ae) || ae.Code != protocol.ErrRebaseConflict {
		t.Fatalf("expected ErrRebaseConflict for Agent C, got %v", err)
	}

	// 4. Fleet-wide Blueprint Upgrade (private-vpc v1 -> v2)!
	upg, err := Upgrade(ctx, eng, UpgradeReq{
		AgentID:     "agent-platform",
		BlueprintID: "private-vpc",
		FromVersion: "v1",
		ToVersion:   "v2",
	})
	if err != nil || len(upg.InstancesUpgraded) != 1 || len(upg.NodesPatched) != 4 {
		t.Fatalf("blueprint upgrade failed: %+v err=%v", upg, err)
	}
	simUpg, err := eng.Simulate(ctx, tx.SimulateReq{TxID: upg.TxID})
	if err != nil {
		t.Fatalf("sim upgrade: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: upg.TxID, PlanDigest: simUpg.PlanDigest, IdempotencyKey: "bp-upg-v2", CanaryCount: 1}); err != nil {
		t.Fatalf("commit upgrade: %v", err)
	}
	vpcUp, _ := st.GetNode(ctx, "aws_vpc.payments")
	vpcTags, _ := vpcUp.DesiredConfig["tags"].(map[string]any)
	if vpcTags["FlowLogsPolicy"] != "required" {
		t.Fatalf("expected upgraded FlowLogsPolicy=required tag, got %+v", vpcTags)
	}

	// 5. Legacy Bridge: import evaluated `terraform show -json` with nested child_modules & for_each!
	const tfShowJSON = `{
		"planned_values": {
			"root_module": {
				"child_modules": [
					{
						"address": "module.legacy_net",
						"resources": [
							{
								"address": "module.legacy_net.aws_vpc.this[\"eu\"]",
								"mode": "managed",
								"type": "aws_vpc",
								"name": "this",
								"values": {
									"id": "vpc-computed-ignored",
									"arn": "arn:computed:ignored",
									"cidr_block": "10.99.0.0/16",
									"enable_dns_hostnames": true
								}
							}
						]
					}
				]
			}
		}
	}`
	tfImp, err := projection.ImportEvaluatedTFJSON(ctx, eng, projection.ImportTFJSONReq{
		AgentID:     "agent-legacy-bridge",
		JSONContent: tfShowJSON,
		AccountID:   "111122223333",
		Region:      "eu-north-1",
	})
	if err != nil || tfImp.ParsedCount != 1 || tfImp.PatchesApplied != 1 {
		t.Fatalf("import tfjson failed: %+v err=%v", tfImp, err)
	}
}
