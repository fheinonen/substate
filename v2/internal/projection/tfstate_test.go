package projection

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func TestTFStateZeroRecreateMigrationAndLosslessExport(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	pm := provider.NewMemoryManager()
	eng := tx.NewEngine(st, pm)

	privPayload := `{"e2bfb730-ecaa-11e6-8f88-34363bc7c4c0":{"create":600000000000}}`
	privB64 := base64.StdEncoding.EncodeToString([]byte(privPayload))

	// Realistic Terraform/OpenTofu v4 state with root VPC, module for_each subnets, private bytes, and a data source.
	tfstateJSON := `{
  "version": 4,
  "terraform_version": "1.9.5",
  "serial": 42,
  "lineage": "11111111-2222-3333-4444-555555555555",
  "outputs": {},
  "resources": [
    {
      "mode": "data",
      "type": "aws_availability_zones",
      "name": "available",
      "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
      "instances": [{"schema_version": 0, "attributes": {"names": ["eu-north-1a", "eu-north-1b"]}}]
    },
    {
      "mode": "managed",
      "type": "aws_vpc",
      "name": "main",
      "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
      "instances": [
        {
          "schema_version": 1,
          "attributes": {
            "id": "vpc-0existing123",
            "arn": "arn:aws:ec2:eu-north-1:111122223333:vpc/vpc-0existing123",
            "cidr_block": "10.30.0.0/16",
            "tags": {"Name": "prod-vpc"}
          },
          "private": "` + privB64 + `"
        }
      ]
    },
    {
      "module": "module.net",
      "mode": "managed",
      "type": "aws_subnet",
      "name": "priv",
      "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
      "instances": [
        {
          "index_key": "a",
          "schema_version": 1,
          "attributes": {
            "id": "subnet-0aaa111",
            "vpc_id": "vpc-0existing123",
            "cidr_block": "10.30.1.0/24",
            "tags": {"Name": "priv-a"}
          },
          "dependencies": ["aws_vpc.main", "data.aws_availability_zones.available"]
        },
        {
          "index_key": "b",
          "schema_version": 1,
          "attributes": {
            "id": "subnet-0bbb222",
            "vpc_id": "vpc-0existing123",
            "cidr_block": "10.30.2.0/24",
            "tags": {"Name": "priv-b"}
          },
          "dependencies": ["aws_vpc.main"]
        }
      ]
    }
  ]
}`

	// 1. Onboard live tfstate directly into GraphStore.
	impRes, err := ImportTFState(ctx, eng, ImportTFStateReq{
		StateJSON: tfstateJSON,
		AccountID: "111122223333",
		Region:    "eu-north-1",
		Actor:     "migration-sre",
	})
	if err != nil {
		t.Fatalf("ImportTFState: %v", err)
	}
	if impRes.ImportedCount != 3 || impRes.SkippedData != 1 || impRes.EdgeCount != 2 {
		t.Fatalf("unexpected ImportTFStateResult: %+v", impRes)
	}

	// Verify live_state, private_state, and read-only computed filtering on DesiredConfig.
	vpcNode, err := st.GetNode(ctx, "aws_vpc.main")
	if err != nil || vpcNode == nil {
		t.Fatalf("get aws_vpc.main: %v", err)
	}
	if vpcNode.LiveState["id"] != "vpc-0existing123" {
		t.Fatalf("expected live id vpc-0existing123, got %v", vpcNode.LiveState["id"])
	}
	if string(vpcNode.PrivateState) != privPayload {
		t.Fatalf("expected decoded private payload, got %q", string(vpcNode.PrivateState))
	}
	if _, hasID := vpcNode.DesiredConfig["id"]; hasID {
		t.Fatalf("expected read-only computed 'id' stripped from DesiredConfig, got %+v", vpcNode.DesiredConfig)
	}

	// Verify graph.Impact immediately sees both module subnets downstream of aws_vpc.main!
	impact, err := eng.Impact(ctx, []string{"aws_vpc.main"})
	if err != nil {
		t.Fatalf("Impact: %v", err)
	}
	if impact.TotalAffected != 3 || len(impact.DownstreamNodes) != 2 {
		t.Fatalf("expected 3 total affected (vpc + 2 module subnets), got total=%d downstream=%+v", impact.TotalAffected, impact.DownstreamNodes)
	}

	// 2. Now import evaluated `tofu show -json` with `configuration.root_module` references -> MUST be 100% NOOP (zero recreation!)
	// AND restore `vpc_id` as `{"$ref": "aws_vpc.main", "attr": "id"}`!
	tfjsonDoc := `{
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_vpc.main",
          "mode": "managed",
          "type": "aws_vpc",
          "name": "main",
          "values": {"id": "vpc-0existing123", "cidr_block": "10.30.0.0/16", "tags": {"Name": "prod-vpc"}}
        }
      ],
      "child_modules": [
        {
          "address": "module.net",
          "resources": [
            {
              "address": "module.net.aws_subnet.priv[\"a\"]",
              "mode": "managed",
              "type": "aws_subnet",
              "name": "priv",
              "values": {"id": "subnet-0aaa111", "vpc_id": "vpc-0existing123", "cidr_block": "10.30.1.0/24", "tags": {"Name": "priv-a"}}
            },
            {
              "address": "module.net.aws_subnet.priv[\"b\"]",
              "mode": "managed",
              "type": "aws_subnet",
              "name": "priv",
              "values": {"id": "subnet-0bbb222", "vpc_id": "vpc-0existing123", "cidr_block": "10.30.2.0/24", "tags": {"Name": "priv-b"}}
            }
          ]
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_vpc.main",
          "mode": "managed",
          "type": "aws_vpc",
          "name": "main",
          "expressions": {"cidr_block": {"constant_value": "10.30.0.0/16"}}
        }
      ],
      "module_calls": {
        "net": {
          "module": {
            "resources": [
              {
                "address": "aws_subnet.priv",
                "mode": "managed",
                "type": "aws_subnet",
                "name": "priv",
                "expressions": {
                  "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}
                }
              }
            ]
          }
        }
      }
    }
  }
}`
	// Note: inside module.net, referencing root's aws_vpc.main via a module variable wouldn't match module.net.aws_vpc.main,
	// so let's also test intra-module & root-level references cleanly in TestTFJSONConfigurationReferences below.
	jRes, err := ImportEvaluatedTFJSON(ctx, eng, ImportTFJSONReq{
		JSONContent: tfjsonDoc,
		AccountID:   "111122223333",
		Region:      "eu-north-1",
	})
	if err != nil {
		t.Fatalf("ImportEvaluatedTFJSON: %v", err)
	}
	sim, err := eng.Simulate(ctx, tx.SimulateReq{TxID: jRes.TxID, RefreshMode: "none"})
	if err != nil {
		t.Fatalf("Simulate after tfstate import: %v", err)
	}
	if sim.Summary["CREATE"] != 0 || sim.Summary["UPDATE"] != 0 || sim.Summary["REPLACE"] != 0 || sim.Summary["DELETE"] != 0 {
		t.Fatalf("expected ZERO recreation (100%% NOOP) after tfstate migration, got summary=%+v actions=%+v", sim.Summary, sim.Actions)
	}

	// 3. Add a native substate Blueprint-style node and export everything atomically back to terraform.tfstate v4!
	if err := st.UpsertNode(ctx, &store.Node{
		NodeID:        "bp.payments.vpc",
		AccountID:     "111122223333",
		Region:        "eu-north-1",
		ProviderKey:   "aws",
		TypeName:      "aws_vpc",
		SchemaVersion: 1,
		DesiredConfig: map[string]any{"cidr_block": "10.90.0.0/16"},
		LiveState:     map[string]any{"id": "vpc-0bp999", "cidr_block": "10.90.0.0/16"},
		Status:        store.StatusClean,
	}); err != nil {
		t.Fatalf("UpsertNode bp.payments.vpc: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "rollback.tfstate")
	expRes, err := ExportTFState(ctx, eng, ExportTFStateReq{
		OutputPath: outPath,
		Serial:     99,
		Lineage:    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
	})
	if err != nil {
		t.Fatalf("ExportTFState: %v", err)
	}
	if expRes.NodeCount != 4 || expRes.ResourceCount != 3 {
		t.Fatalf("expected 4 nodes grouped into 3 TF resources, got %+v", expRes)
	}
	if expRes.StateJSON != "" {
		t.Fatalf("expected StateJSON omitted when OutputPath is set (avoid leaking live secrets to MCP context)")
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat exported tfstate: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600 on exported tfstate, got %o", info.Mode().Perm())
	}

	exportedRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported tfstate: %v", err)
	}
	var exportedDoc TFStateV4
	if err := json.Unmarshal(exportedRaw, &exportedDoc); err != nil {
		t.Fatalf("unmarshal exported tfstate: %v", err)
	}
	if exportedDoc.Version != 4 || exportedDoc.Serial != 99 || len(exportedDoc.Resources) != 3 {
		t.Fatalf("unexpected exported TFStateV4: version=%d serial=%d resources=%d", exportedDoc.Version, exportedDoc.Serial, len(exportedDoc.Resources))
	}

	// Verify round-trip: importing exportedDoc into a brand-new empty DB recovers all 4 nodes & private bytes!
	st2, _ := store.OpenSQLite(":memory:")
	defer st2.Close()
	eng2 := tx.NewEngine(st2, pm)
	reImp, err := ImportTFState(ctx, eng2, ImportTFStateReq{Path: outPath, AccountID: "111122223333", Region: "eu-north-1"})
	if err != nil {
		t.Fatalf("round-trip ImportTFState: %v", err)
	}
	if reImp.ImportedCount != 4 || reImp.EdgeCount != 2 {
		t.Fatalf("round-trip mismatch: %+v", reImp)
	}
	rtVPC, _ := st2.GetNode(ctx, "aws_vpc.main")
	if rtVPC == nil || string(rtVPC.PrivateState) != privPayload {
		t.Fatalf("expected round-tripped private state preserved, got %+v", rtVPC)
	}
}

func TestTFJSONConfigurationReferencesRestoreDollarRefAndEdges(t *testing.T) {
	ctx := context.Background()
	st, _ := store.OpenSQLite(":memory:")
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())

	// Evaluated `tofu show -json <plan>` where VPC is brand-new (id unknown in planned_values)
	// and subnet references `aws_vpc.core.id` inside `configuration.root_module`!
	planJSON := `{
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_vpc.core",
          "mode": "managed",
          "type": "aws_vpc",
          "name": "core",
          "values": {"cidr_block": "10.40.0.0/16"}
        },
        {
          "address": "aws_subnet.app",
          "mode": "managed",
          "type": "aws_subnet",
          "name": "app",
          "values": {"cidr_block": "10.40.1.0/24", "vpc_id": null}
        }
      ],
      "child_modules": [
        {
          "address": "module.edge",
          "resources": [
            {
              "address": "module.edge.aws_vpc.edge_vpc",
              "mode": "managed",
              "type": "aws_vpc",
              "name": "edge_vpc",
              "values": {"id": "vpc-edge-1", "cidr_block": "10.41.0.0/16"}
            },
            {
              "address": "module.edge.aws_subnet.edge_sub[\"a\"]",
              "mode": "managed",
              "type": "aws_subnet",
              "name": "edge_sub",
              "values": {"vpc_id": "vpc-edge-1", "cidr_block": "10.41.1.0/24"}
            }
          ]
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_vpc.core",
          "mode": "managed",
          "type": "aws_vpc",
          "name": "core",
          "expressions": {"cidr_block": {"constant_value": "10.40.0.0/16"}}
        },
        {
          "address": "aws_subnet.app",
          "mode": "managed",
          "type": "aws_subnet",
          "name": "app",
          "expressions": {
            "cidr_block": {"constant_value": "10.40.1.0/24"},
            "vpc_id": {"references": ["aws_vpc.core.id", "aws_vpc.core"]}
          }
        }
      ],
      "module_calls": {
        "edge": {
          "module": {
            "resources": [
              {
                "address": "aws_vpc.edge_vpc",
                "mode": "managed",
                "type": "aws_vpc",
                "name": "edge_vpc"
              },
              {
                "address": "aws_subnet.edge_sub",
                "mode": "managed",
                "type": "aws_subnet",
                "name": "edge_sub",
                "expressions": {
                  "vpc_id": {"references": ["aws_vpc.edge_vpc.id", "aws_vpc.edge_vpc"]}
                }
              }
            ]
          }
        }
      }
    }
  }
}`

	res, err := ImportEvaluatedTFJSON(ctx, eng, ImportTFJSONReq{
		JSONContent: planJSON,
		AccountID:   "111122223333",
		Region:      "eu-north-1",
	})
	if err != nil {
		t.Fatalf("ImportEvaluatedTFJSON: %v", err)
	}
	sim, err := eng.Simulate(ctx, tx.SimulateReq{TxID: res.TxID, RefreshMode: "none"})
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if len(sim.Waves) != 2 {
		t.Fatalf("expected 2 parallel DAG waves (VPCs in wave 0, subnets in wave 1 via restored $ref), got waves=%+v", sim.Waves)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: res.TxID, PlanDigest: sim.PlanDigest, IdempotencyKey: "k-refs-1"}); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Verify both root and intra-module `$ref` edges were persisted and live VPC IDs resolved!
	appSub, _ := st.GetNode(ctx, "aws_subnet.app")
	coreVPC, _ := st.GetNode(ctx, "aws_vpc.core")
	refMap, ok := appSub.DesiredConfig["vpc_id"].(map[string]any)
	if !ok || refMap["$ref"] != "aws_vpc.core" || refMap["attr"] != "id" {
		t.Fatalf("expected restored $ref on aws_subnet.app.vpc_id, got %+v", appSub.DesiredConfig["vpc_id"])
	}
	if appSub.LiveState["vpc_id"] != coreVPC.LiveState["id"] {
		t.Fatalf("expected live subnet vpc_id=%v to match created vpc id=%v", appSub.LiveState["vpc_id"], coreVPC.LiveState["id"])
	}

	edgeImp, err := eng.Impact(ctx, []string{"module.edge.aws_vpc.edge_vpc"})
	if err != nil {
		t.Fatalf("Impact edge_vpc: %v", err)
	}
	if edgeImp.TotalAffected != 2 || len(edgeImp.DownstreamNodes) != 1 {
		t.Fatalf("expected module.edge.aws_subnet.edge_sub[\"a\"] downstream of edge_vpc, got total=%d downstream=%+v", edgeImp.TotalAffected, edgeImp.DownstreamNodes)
	}
}

func TestScopedPrunePrefixProtectsAgentOwnedResources(t *testing.T) {
	ctx := context.Background()
	st, _ := store.OpenSQLite(":memory:")
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())

	// Seed: 1 agent-owned node ("svc.payments.bucket") + 2 legacy workspace nodes ("legacy.aws_vpc.a", "legacy.aws_vpc.b").
	b, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "seed-bot"})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: b.Branch.TxID, Op: store.PatchUpsert, NodeID: "svc.payments.bucket",
		ProviderKey: "aws", TypeName: "aws_s3_bucket", Config: map[string]any{"bucket": "payments-ledger", "acl": "private"},
	})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: b.Branch.TxID, Op: store.PatchUpsert, NodeID: "legacy.aws_vpc.a",
		ProviderKey: "aws", TypeName: "aws_vpc", Config: map[string]any{"cidr_block": "10.1.0.0/16"},
	})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: b.Branch.TxID, Op: store.PatchUpsert, NodeID: "legacy.aws_vpc.b",
		ProviderKey: "aws", TypeName: "aws_vpc", Config: map[string]any{"cidr_block": "10.2.0.0/16"},
	})
	simSeed, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: b.Branch.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: b.Branch.TxID, PlanDigest: simSeed.PlanDigest, IdempotencyKey: "k-coexist-seed"}); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	// 1. Test scoped prune on `hcl import` with NodePrefix="legacy." & PruneMissing=true (only aws_vpc.a remains in HCL).
	hclRes, err := ImportIntoBranch(ctx, eng, ImportReq{
		AgentID:      "git-ci",
		NodePrefix:   "legacy.",
		PruneMissing: true,
		HCLContent: `
resource "aws_vpc" "a" {
  cidr_block = "10.1.0.0/16"
}
`,
	})
	if err != nil {
		t.Fatalf("ImportIntoBranch scoped prune: %v", err)
	}
	if len(hclRes.Deleted) != 1 || hclRes.Deleted[0] != "legacy.aws_vpc.b" {
		t.Fatalf("expected ONLY legacy.aws_vpc.b pruned (protecting svc.payments.bucket), got deleted=%v", hclRes.Deleted)
	}
	_ = eng.Abort(ctx, hclRes.TxID, "git-ci")

	// 2. Test scoped prune on `hcl import-tfjson` with explicit PrunePrefix="legacy." & NodePrefix="legacy.".
	tfjsonRes, err := ImportEvaluatedTFJSON(ctx, eng, ImportTFJSONReq{
		AgentID:      "git-ci",
		NodePrefix:   "legacy.",
		PruneMissing: true,
		PrunePrefix:  "legacy.",
		JSONContent: `{
  "planned_values": {
    "root_module": {
      "resources": [
        {"address": "aws_vpc.a", "mode": "managed", "type": "aws_vpc", "name": "a", "values": {"cidr_block": "10.1.0.0/16"}}
      ]
    }
  }
}`,
	})
	if err != nil {
		t.Fatalf("ImportEvaluatedTFJSON scoped prune: %v", err)
	}
	if len(tfjsonRes.Deleted) != 1 || tfjsonRes.Deleted[0] != "legacy.aws_vpc.b" {
		t.Fatalf("expected ONLY legacy.aws_vpc.b pruned in tfjson import, got deleted=%v", tfjsonRes.Deleted)
	}

	// Commit the scoped PR sync and verify agent-owned svc.payments.bucket survived untouched!
	simPR, err := eng.Simulate(ctx, tx.SimulateReq{TxID: tfjsonRes.TxID, RefreshMode: "none"})
	if err != nil {
		t.Fatalf("Simulate PR sync: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: tfjsonRes.TxID, PlanDigest: simPR.PlanDigest, IdempotencyKey: "k-pr-sync"}); err != nil {
		t.Fatalf("Commit PR sync: %v", err)
	}
	agentBucket, _ := st.GetNode(ctx, "svc.payments.bucket")
	deletedVPC, _ := st.GetNode(ctx, "legacy.aws_vpc.b")
	if agentBucket == nil {
		t.Fatalf("agent-owned svc.payments.bucket was wrongly deleted!")
	}
	if deletedVPC != nil {
		t.Fatalf("expected legacy.aws_vpc.b to be deleted after scoped PR commit")
	}
}
