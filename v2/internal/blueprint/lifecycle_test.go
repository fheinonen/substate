package blueprint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func TestBlueprintValidatorsWhenForEachCompositionLockedAnd3WayMerge(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())

	// 1. Strict parameter validation catches invalid CIDR prefix / min-max / pattern in < 1ms.
	if _, err := Instantiate(ctx, eng, InstantiateReq{
		BlueprintID: "private-vpc", Version: "v1",
		Params: map[string]any{"name": "BAD NAME!", "cidr_prefix": "10.50", "subnet_count": 2},
	}); err == nil {
		t.Fatalf("expected pattern validation error for invalid name")
	}
	if _, err := Instantiate(ctx, eng, InstantiateReq{
		BlueprintID: "private-vpc", Version: "v1",
		Params: map[string]any{"name": "core", "cidr_prefix": "999.999", "subnet_count": 2},
	}); err == nil {
		t.Fatalf("expected cidr_prefix validation error")
	}
	if _, err := Instantiate(ctx, eng, InstantiateReq{
		BlueprintID: "private-vpc", Version: "v1",
		Params: map[string]any{"name": "core", "cidr_prefix": "10.80", "subnet_count": 99},
	}); err == nil {
		t.Fatalf("expected max validation error for subnet_count=99")
	}

	// 2. Instantiate upstream `private-vpc@v1` (instance="core") -> exposes typed output `vpc_id`.
	vpcInst, err := Instantiate(ctx, eng, InstantiateReq{
		AgentID: "platform-bot", BlueprintID: "private-vpc", Version: "v1",
		Params: map[string]any{"name": "core", "cidr_prefix": "10.80", "subnet_count": 1, "account_id": "111122223333", "region": "eu-north-1"},
	})
	if err != nil {
		t.Fatalf("instantiate core vpc: %v", err)
	}
	simVPC, err := eng.Simulate(ctx, tx.SimulateReq{TxID: vpcInst.TxID})
	if err != nil {
		t.Fatalf("sim core vpc: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: vpcInst.TxID, PlanDigest: simVPC.PlanDigest, IdempotencyKey: "k-core-vpc"}); err != nil {
		t.Fatalf("commit core vpc: %v", err)
	}

	// 3. Register a rich native Blueprint v1 + v2 with:
	// - enum validator, sensitive param
	// - `when` conditional audit bucket with locked `acl`
	// - `for_each_param` over map of service subnets
	// - cross-blueprint `$blueprint` composition consuming `private-vpc/core`'s `vpc_id` output!
	appV1 := Spec{
		BlueprintID: "app-stack",
		Version:     "v1",
		Description: "Composable app stack with conditional audit bucket, for_each subnets, and locked ACL",
		Params: []ParamSpec{
			{Name: "name", Type: "string", Required: true},
			{Name: "tier", Type: "string", Required: true, Enum: []string{"dev", "prod"}},
			{Name: "vpc_instance", Type: "string", Required: true},
			{Name: "enable_audit", Type: "bool", Default: true},
			{Name: "api_token", Type: "string", Default: "secret-bp-tok", Sensitive: true},
			{Name: "subnets", Type: "map", Required: true},
		},
		Resources: []ResourceTemplate{
			{
				NodeIDTemplate: "aws_s3_bucket.${name}_audit",
				ProviderKey:    "aws",
				TypeName:       "aws_s3_bucket",
				When:           "enable_audit",
				LockedAttrs:    []string{"acl"},
				ConfigTemplate: map[string]any{
					"bucket": "${name}-audit-logs",
					"acl":    "private",
					"tags": map[string]any{
						"Tier":      "${tier}",
						"Blueprint": "app-stack@v1",
					},
				},
			},
			{
				NodeIDTemplate: "aws_subnet.${name}_${each_key}",
				ProviderKey:    "aws",
				TypeName:       "aws_subnet",
				ForEachParam:   "subnets",
				ConfigTemplate: map[string]any{
					"vpc_id":     map[string]any{"$blueprint": "private-vpc/${vpc_instance}", "output": "vpc_id"},
					"cidr_block": "${each_value}",
					"tags": map[string]any{
						"Service":   "${each_key}",
						"Blueprint": "app-stack@v1",
					},
				},
			},
		},
	}
	appV2 := appV1
	appV2.Version = "v2"
	appV2.Resources = []ResourceTemplate{
		{
			NodeIDTemplate: "aws_s3_bucket.${name}_audit",
			ProviderKey:    "aws",
			TypeName:       "aws_s3_bucket",
			When:           "enable_audit",
			LockedAttrs:    []string{"acl"},
			ConfigTemplate: map[string]any{
				"bucket": "${name}-audit-logs",
				"acl":    "private",
				"tags": map[string]any{
					"Tier":       "${tier}",
					"Blueprint":  "app-stack@v2",
					"Compliance": "soc2",
				},
			},
		},
		{
			NodeIDTemplate: "aws_subnet.${name}_${each_key}",
			ProviderKey:    "aws",
			TypeName:       "aws_subnet",
			ForEachParam:   "subnets",
			ConfigTemplate: map[string]any{
				"vpc_id":     map[string]any{"$blueprint": "private-vpc/${vpc_instance}", "output": "vpc_id"},
				"cidr_block": "${each_value}",
				"tags": map[string]any{
					"Service":    "${each_key}",
					"Blueprint":  "app-stack@v2",
					"Compliance": "soc2",
				},
			},
		},
	}
	if _, err := Register(ctx, eng, appV1, "platform-eng"); err != nil {
		t.Fatalf("register appV1: %v", err)
	}
	if _, err := Register(ctx, eng, appV2, "platform-eng"); err != nil {
		t.Fatalf("register appV2: %v", err)
	}

	// Describe should return latest version (v2) when version is empty.
	desc, err := Describe(ctx, eng, "app-stack", "")
	if err != nil || desc.Version != "v2" {
		t.Fatalf("expected Describe latest v2, got %+v err=%v", desc, err)
	}

	// Instantiate app-stack@v1!
	appInst, err := Instantiate(ctx, eng, InstantiateReq{
		AgentID: "app-agent", BlueprintID: "app-stack", Version: "v1",
		Params: map[string]any{
			"name":         "checkout",
			"tier":         "prod",
			"vpc_instance": "core",
			"enable_audit": true,
			"api_token":    "TopSecretToken42!",
			"subnets":      map[string]any{"api": "10.80.10.0/24", "worker": "10.80.11.0/24"},
		},
	})
	if err != nil {
		t.Fatalf("instantiate app-stack@v1: %v", err)
	}
	if len(appInst.NodesPatched) != 3 {
		t.Fatalf("expected 3 nodes (1 audit bucket + 2 for_each subnets), got %v", appInst.NodesPatched)
	}
	simApp, err := eng.Simulate(ctx, tx.SimulateReq{TxID: appInst.TxID})
	if err != nil {
		t.Fatalf("sim app-stack: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: appInst.TxID, PlanDigest: simApp.PlanDigest, IdempotencyKey: "k-app-1"}); err != nil {
		t.Fatalf("commit app-stack: %v", err)
	}

	// Verify cross-blueprint `$blueprint` composition resolved to live `aws_vpc.core` ID!
	coreVPC, _ := st.GetNode(ctx, "aws_vpc.core")
	apiSub, _ := st.GetNode(ctx, "aws_subnet.checkout_api")
	if apiSub == nil || apiSub.LiveState["vpc_id"] != coreVPC.LiveState["id"] {
		t.Fatalf("expected cross-blueprint subnet vpc_id=%v, got %+v", coreVPC.LiveState["id"], apiSub)
	}

	// 4. LOCKED ATTRIBUTE ENFORCEMENT: agent tries to weaken locked `acl` to "public-read" -> MUST FAIL with POLICY_BLOCKED!
	bRogue, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "rogue-agent"})
	_, err = eng.Patch(ctx, tx.PatchReq{
		TxID: bRogue.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_s3_bucket.checkout_audit",
		Config: map[string]any{"acl": "public-read"},
	})
	var ae *protocol.AgentError
	if !errors.As(err, &ae) || ae.Code != protocol.ErrPolicyBlocked {
		t.Fatalf("expected POLICY_BLOCKED when agent patches locked attr 'acl', got %v", err)
	}
	_ = eng.Abort(ctx, bRogue.Branch.TxID, "rogue-agent")

	// 5. NON-LOCKED OVERRIDE: agent customizes `tags.Team = "checkout-sre"` WITHOUT forking the blueprint!
	bCust, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "checkout-agent"})
	_, err = eng.Patch(ctx, tx.PatchReq{
		TxID: bCust.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_s3_bucket.checkout_audit",
		Config: map[string]any{"tags": map[string]any{"Tier": "prod", "Blueprint": "app-stack@v1", "Team": "checkout-sre"}},
	})
	if err != nil {
		t.Fatalf("expected non-locked tag override to succeed, got %v", err)
	}
	simCust, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: bCust.Branch.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bCust.Branch.TxID, PlanDigest: simCust.PlanDigest, IdempotencyKey: "k-cust-1"}); err != nil {
		t.Fatalf("commit custom tag: %v", err)
	}

	// 6. ListInstances must flag `app-stack/checkout` as Outdated=true AND mask `api_token`!
	views, err := ListInstances(ctx, eng, "app-stack")
	if err != nil || len(views) != 1 {
		t.Fatalf("ListInstances: %+v err=%v", views, err)
	}
	if !views[0].Outdated || views[0].LatestVersion != "v2" {
		t.Fatalf("expected Outdated=true latest=v2, got %+v", views[0])
	}
	if views[0].Params["api_token"] != "(sensitive value)" {
		t.Fatalf("LEAKED SENSITIVE BLUEPRINT PARAM in ListInstances: %v", views[0].Params["api_token"])
	}

	// 7. UPGRADE v1 -> v2 with 3-WAY OVERRIDE MERGE!
	// Must apply v2's `Compliance: "soc2"` & `Blueprint: "app-stack@v2"` WHILE PRESERVING agent's `Team: "checkout-sre"`!
	upg, err := Upgrade(ctx, eng, UpgradeReq{
		AgentID: "platform-bot", BlueprintID: "app-stack", FromVersion: "v1", ToVersion: "v2",
	})
	if err != nil {
		t.Fatalf("Upgrade v1->v2: %v", err)
	}
	if len(upg.PreservedOverrides["aws_s3_bucket.checkout_audit"]) == 0 {
		t.Fatalf("expected preserved override reported for checkout_audit, got %+v", upg.PreservedOverrides)
	}
	simUpg, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: upg.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: upg.TxID, PlanDigest: simUpg.PlanDigest, IdempotencyKey: "k-upg-app"}); err != nil {
		t.Fatalf("commit upgrade: %v", err)
	}
	audAfter, _ := st.GetNode(ctx, "aws_s3_bucket.checkout_audit")
	audTags := audAfter.DesiredConfig["tags"].(map[string]any)
	if audTags["Compliance"] != "soc2" || audTags["Blueprint"] != "app-stack@v2" || audTags["Team"] != "checkout-sre" {
		t.Fatalf("3-way merge failed! expected Compliance=soc2 + Blueprint=app-stack@v2 + preserved Team=checkout-sre, got %+v", audTags)
	}

	// 8. RECONFIGURE: toggle `enable_audit: false` -> automatically PRUNES `aws_s3_bucket.checkout_audit`!
	rec, err := Reconfigure(ctx, eng, ReconfigureReq{
		AgentID: "platform-bot", BlueprintID: "app-stack", Instance: "checkout",
		ParamPatch: map[string]any{"enable_audit": false},
	})
	if err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if len(rec.PrunedNodes) != 1 || rec.PrunedNodes[0] != "aws_s3_bucket.checkout_audit" {
		t.Fatalf("expected audit bucket pruned when enable_audit=false, got %+v", rec.PrunedNodes)
	}
	simRec, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: rec.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: rec.TxID, PlanDigest: simRec.PlanDigest, IdempotencyKey: "k-rec-1"}); err != nil {
		t.Fatalf("commit reconfigure: %v", err)
	}
	if gone, _ := st.GetNode(ctx, "aws_s3_bucket.checkout_audit"); gone != nil {
		t.Fatalf("expected pruned audit bucket deleted from GraphStore")
	}

	// 9. DESTROY: stages full reverse-DAG deletion of remaining instance nodes!
	des, err := Destroy(ctx, eng, DestroyReq{AgentID: "platform-bot", BlueprintID: "app-stack", Instance: "checkout"})
	if err != nil || len(des.NodesDeleted) != 2 {
		t.Fatalf("Destroy failed: %+v err=%v", des, err)
	}
	simDes, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: des.TxID})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: des.TxID, PlanDigest: simDes.PlanDigest, IdempotencyKey: "k-des-1"}); err != nil {
		t.Fatalf("commit destroy: %v", err)
	}
	if n, _ := st.GetNode(ctx, "aws_subnet.checkout_api"); n != nil {
		t.Fatalf("expected checkout_api deleted after destroy")
	}
}

func TestModuleBackedBlueprintTFModuleLifecycle(t *testing.T) {
	ctx := context.Background()
	st, _ := store.OpenSQLite(":memory:")
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())

	// Inject deterministic evaluator simulating `tofu plan && tofu show -json tfplan` on a real TF module!
	prevEval := TFModuleEvaluator
	defer func() { TFModuleEvaluator = prevEval }()

	TFModuleEvaluator = func(_ context.Context, src *ModuleSource, vars map[string]any) (string, error) {
		cidr := vars["vpc_cidr"].(string)
		envTag := vars["env"].(string)
		doc := map[string]any{
			"planned_values": map[string]any{
				"root_module": map[string]any{
					"child_modules": []any{
						map[string]any{
							"address": "module.target",
							"resources": []any{
								map[string]any{
									"address": "module.target.aws_vpc.this",
									"mode":    "managed",
									"type":    "aws_vpc",
									"name":    "this",
									"values": map[string]any{
										"cidr_block": cidr,
										"tags":       map[string]any{"Env": envTag, "Module": src.Source},
									},
								},
								map[string]any{
									"address": "module.target.aws_s3_bucket.logs",
									"mode":    "managed",
									"type":    "aws_s3_bucket",
									"name":    "logs",
									"values": map[string]any{
										"bucket": "mod-logs-" + envTag,
										"acl":    "private",
										"tags":   map[string]any{"Env": envTag},
									},
								},
							},
						},
					},
				},
			},
			"configuration": map[string]any{
				"root_module": map[string]any{
					"module_calls": map[string]any{
						"target": map[string]any{
							"module": map[string]any{
								"resources": []any{
									map[string]any{"address": "aws_vpc.this", "mode": "managed", "type": "aws_vpc", "name": "this"},
									map[string]any{
										"address":    "aws_s3_bucket.logs",
										"mode":       "managed",
										"type":       "aws_s3_bucket",
										"name":       "logs",
										"depends_on": []string{"aws_vpc.this"},
									},
								},
							},
						},
					},
				},
			},
		}
		b, _ := json.Marshal(doc)
		return string(b), nil
	}

	// Register a Module-Backed Blueprint wrapping an existing TF module (`./modules/corp-vpc`) with locked ACL & typed output!
	spec := Spec{
		BlueprintID: "corp-vpc-tfmod",
		Version:     "v1",
		Description: "Wraps existing Terraform module ./modules/corp-vpc with locked S3 ACL and typed vpc_id output",
		Params: []ParamSpec{
			{Name: "name", Type: "string", Required: true},
			{Name: "cidr", Type: "string", Required: true, Format: "cidr"},
		},
		Source: &ModuleSource{
			Kind:        "tfmodule",
			Source:      "./modules/corp-vpc",
			ProviderKey: "aws",
			VarMap:      map[string]string{"cidr": "vpc_cidr"},
			StaticVars:  map[string]any{"env": "prod"},
			LockedAttrs: map[string][]string{"aws_s3_bucket": {"acl"}},
			OutputMap:   map[string]string{"vpc_id": "aws_vpc.this.id"},
		},
	}
	if _, err := Register(ctx, eng, spec, "platform-eng"); err != nil {
		t.Fatalf("Register tfmodule blueprint: %v", err)
	}

	res, err := Instantiate(ctx, eng, InstantiateReq{
		AgentID: "agent-mod", BlueprintID: "corp-vpc-tfmod", Version: "v1",
		Params: map[string]any{"name": "eu", "cidr": "10.95.0.0/16", "account_id": "111122223333", "region": "eu-north-1"},
	})
	if err != nil {
		t.Fatalf("Instantiate tfmodule blueprint: %v", err)
	}
	if res.Kind != "tfmodule" || len(res.NodesPatched) != 2 {
		t.Fatalf("unexpected tfmodule instantiate result: %+v", res)
	}
	if res.Outputs["vpc_id"] == nil {
		t.Fatalf("expected mapped vpc_id output from tfmodule blueprint, got %+v", res.Outputs)
	}
	sim, err := eng.Simulate(ctx, tx.SimulateReq{TxID: res.TxID})
	if err != nil {
		t.Fatalf("Simulate tfmodule: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: res.TxID, PlanDigest: sim.PlanDigest, IdempotencyKey: "k-tfmod-1"}); err != nil {
		t.Fatalf("Commit tfmodule: %v", err)
	}

	// Verify locked `acl` on the TF-module-created S3 bucket is enforced!
	bucketNodeID := "bp.corp-vpc-tfmod.eu.module.target.aws_s3_bucket.logs"
	bBad, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-mod"})
	_, err = eng.Patch(ctx, tx.PatchReq{
		TxID: bBad.Branch.TxID, Op: store.PatchAttrs, NodeID: bucketNodeID,
		Config: map[string]any{"acl": "public-read"},
	})
	var ae *protocol.AgentError
	if !errors.As(err, &ae) || ae.Code != protocol.ErrPolicyBlocked {
		t.Fatalf("expected POLICY_BLOCKED on tfmodule locked attr 'acl', got %v", err)
	}
	_ = eng.Abort(ctx, bBad.Branch.TxID, "agent-mod")

	// Verify ListInstances reports kind="tfmodule" cleanly!
	views, err := ListInstances(ctx, eng, "corp-vpc-tfmod")
	if err != nil || len(views) != 1 || views[0].Kind != "tfmodule" {
		t.Fatalf("expected 1 tfmodule instance view, got %+v err=%v", views, err)
	}
}

func TestModuleBackedBlueprintRealTofuBinaryOffline(t *testing.T) {
	if _, err := exec.LookPath("tofu"); err != nil {
		t.Skip("tofu binary not in PATH")
	}
	ctx := context.Background()

	// Create a real local Terraform/OpenTofu module on disk using built-in `terraform_data` (zero provider downloads!).
	modDir := t.TempDir()
	modTF := `
variable "service_name" {
  type = string
}
variable "env" {
  type = string
}
resource "terraform_data" "service_cfg" {
  input = "${var.service_name}-${var.env}"
}
resource "terraform_data" "downstream" {
  input = terraform_data.service_cfg.input
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.tf"), []byte(modTF), 0o600); err != nil {
		t.Fatalf("write module main.tf: %v", err)
	}

	showJSON, err := runTFModulePlanJSON(ctx, &ModuleSource{
		Kind:   "tfmodule",
		Source: modDir,
		Tool:   "tofu",
	}, map[string]any{"service_name": "billing", "env": "prod"})
	if err != nil {
		t.Fatalf("runTFModulePlanJSON with real tofu failed: %v", err)
	}
	if !strings.Contains(showJSON, "module.target.terraform_data.service_cfg") || !strings.Contains(showJSON, "billing-prod") {
		t.Fatalf("expected real tofu plan JSON to contain evaluated module resources, got len=%d", len(showJSON))
	}
}
