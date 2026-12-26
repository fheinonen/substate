package drift_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fheinonen/substate/v2/internal/blueprint"
	"github.com/fheinonen/substate/v2/internal/drift"
	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func startEmu(t *testing.T) (map[string]string, []string) {
	t.Helper()
	emuBin := "/opt/aws-emulator/bin/aws-emulator"
	if _, err := os.Stat(emuBin); err != nil {
		t.Skip("aws-emulator not installed")
	}
	logPath := filepath.Join(t.TempDir(), "emu.log")
	lf, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create emu log: %v", err)
	}
	cmd := exec.Command(emuBin, "-p", "0", "-t", "off")
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		t.Fatalf("start aws-emulator: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		_ = lf.Close()
	})

	home, _ := os.UserHomeDir()
	portRe := regexp.MustCompile(`:(\d+)$`)
	var port string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if f, err := os.Open(logPath); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				var obj map[string]any
				if json.Unmarshal(sc.Bytes(), &obj) == nil {
					if fields, ok := obj["fields"].(map[string]any); ok {
						if u, ok := fields["endpoint_url"].(string); ok {
							if m := portRe.FindStringSubmatch(u); len(m) == 2 {
								port = m[1]
								break
							}
						}
					}
				}
			}
			_ = f.Close()
		}
		if port != "" {
			caPath := filepath.Join(home, ".aws", "emulator", port, "ca.pem")
			if caPEM, err := os.ReadFile(caPath); err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(caPEM) {
					hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
					if resp, err := hc.Get("https://127.0.0.1:" + port + "/__admin/health"); err == nil {
						_ = resp.Body.Close()
						if resp.StatusCode == 200 {
							break
						}
					}
				}
			}
		}
	}
	if port == "" {
		t.Fatalf("aws-emulator failed to start")
	}
	emuDir := filepath.Join(home, ".aws", "emulator", port)
	envMap := map[string]string{
		"AWS_ENDPOINT_URL":            "https://127.0.0.1:" + port,
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(emuDir, "emulator_credentials"),
		"AWS_CONFIG_FILE":             filepath.Join(emuDir, "config"),
		"AWS_CA_BUNDLE":               filepath.Join(emuDir, "ca.pem"),
		"AWS_EC2_METADATA_DISABLED":   "true",
		"AWS_REGION":                  "us-east-1",
		"AWS_DEFAULT_REGION":          "us-east-1",
		"AWS_PAGER":                   "",
	}
	strip := map[string]bool{
		"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_SESSION_TOKEN": true,
		"AWS_PROFILE": true, "AWS_DEFAULT_PROFILE": true, "AWS_WEB_IDENTITY_TOKEN_FILE": true,
		"AWS_ROLE_ARN": true, "AWS_ROLE_SESSION_NAME": true,
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": true, "AWS_CONTAINER_CREDENTIALS_FULL_URI": true,
		"AWS_CONTAINER_AUTHORIZATION_TOKEN": true,
	}
	var envSlice []string
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		if strip[k] {
			continue
		}
		if _, ov := envMap[k]; ov {
			continue
		}
		envSlice = append(envSlice, kv)
	}
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
		t.Setenv(k, v)
	}
	for k := range strip {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	return envMap, envSlice
}

func runAWS(t *testing.T, envSlice []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("aws", args...)
	cmd.Env = envSlice
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("aws %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// TestLiveAgenticPrimitivesRealAWS exercises all 5 newly built agent-native primitives
// (Blueprints + Fleet Upgrade, tx.PatchWhere, 3-way tx.Rebase, Causal Drift Triage + Auto-Heal / Breakglass Adopt,
// and Evaluated Terraform show -json Import) LIVE against real terraform-provider-aws v6.75.0 + aws-emulator!
func TestLiveAgenticPrimitivesRealAWS(t *testing.T) {
	if os.Getenv("SUBSTATE_LIVE_EMU_TEST") != "1" {
		t.Skip("set SUBSTATE_LIVE_EMU_TEST=1 to run live agentic primitives test against terraform-provider-aws")
	}
	awsBin, err := filepath.Abs("../../../.substate/providers/registry.opentofu.org/hashicorp/aws/6.75.0/linux_amd64/terraform-provider-aws")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(awsBin); err != nil {
		t.Skipf("terraform-provider-aws v6.75.0 not found at %s", awsBin)
	}

	envMap, envSlice := startEmu(t)
	if acct := runAWS(t, envSlice, "sts", "get-caller-identity", "--query", "Account", "--output", "text"); acct != "000000000000" {
		t.Fatalf("SAFETY ABORT: expected account 000000000000, got %s", acct)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	gm := provider.NewGRPCManager()
	defer gm.Close(ctx)
	if err := gm.Open(ctx, provider.OpenConfig{
		ProviderKey: "aws",
		BinaryPath:  awsBin,
		Env:         envMap,
		Config:      map[string]any{"region": "us-east-1"},
	}); err != nil {
		t.Fatalf("open real terraform-provider-aws: %v", err)
	}
	eng := tx.NewEngine(st, gm)

	// 1. LIVE Typed Graph Blueprint Instantiate (private-vpc@v1) + Fleet Upgrade (v1 -> v2)!
	inst, err := blueprint.Instantiate(ctx, eng, blueprint.InstantiateReq{
		AgentID: "agent-platform", BlueprintID: "private-vpc", Version: "v1",
		Params: map[string]any{"name": "payments", "cidr_prefix": "10.71", "subnet_count": 2, "owner": "payments-team"},
	})
	if err != nil {
		t.Fatalf("instantiate blueprint: %v", err)
	}
	sim1, err := eng.Simulate(ctx, tx.SimulateReq{TxID: inst.TxID, RefreshMode: "none"})
	if err != nil {
		t.Fatalf("sim blueprint: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: inst.TxID, PlanDigest: sim1.PlanDigest, IdempotencyKey: "live-bp-v1"}); err != nil {
		t.Fatalf("commit blueprint v1: %v", err)
	}

	upg, err := blueprint.Upgrade(ctx, eng, blueprint.UpgradeReq{
		AgentID: "agent-platform", BlueprintID: "private-vpc", FromVersion: "v1", ToVersion: "v2",
	})
	if err != nil {
		t.Fatalf("upgrade blueprint v1->v2: %v", err)
	}
	simUpg, err := eng.Simulate(ctx, tx.SimulateReq{TxID: upg.TxID, RefreshMode: "none"})
	if err != nil {
		t.Fatalf("sim upgrade: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: upg.TxID, PlanDigest: simUpg.PlanDigest, IdempotencyKey: "live-bp-v2", CanaryCount: 1}); err != nil {
		t.Fatalf("commit upgrade v2: %v", err)
	}
	vpcNode, _ := st.GetNode(ctx, "aws_vpc.payments")
	vpcID := vpcNode.LiveState["id"].(string)
	flowTag := runAWS(t, envSlice, "ec2", "describe-vpcs", "--vpc-ids", vpcID, "--query", "Vpcs[0].Tags[?Key=='FlowLogsPolicy'].Value | [0]", "--output", "text")
	if flowTag != "required" {
		t.Fatalf("expected live AWS VPC FlowLogsPolicy=required after blueprint upgrade, got %q", flowTag)
	}
	t.Logf("[1] LIVE Blueprint Instantiate + Upgrade v1->v2 verified on AWS VPC %s (FlowLogsPolicy=%s)", vpcID, flowTag)

	// 2. LIVE Set-Oriented Bulk Patch (tx.PatchWhere downstream_of=aws_vpc.payments)!
	bPW, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-finops", Description: "tag all subnets"})
	pw, err := eng.PatchWhere(ctx, tx.PatchWhereReq{
		TxID: bPW.Branch.TxID, DownstreamOf: "aws_vpc.payments",
		Filter: store.NodeFilter{TypeName: "aws_subnet"},
		Config: map[string]any{"tags": map[string]any{"CostCenter": "finops-42"}},
	})
	if err != nil || pw.PatchesApplied != 2 {
		t.Fatalf("patch_where: %+v err=%v", pw, err)
	}
	simPW, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: bPW.Branch.TxID, RefreshMode: "none"})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bPW.Branch.TxID, PlanDigest: simPW.PlanDigest, IdempotencyKey: "live-pw-1"}); err != nil {
		t.Fatalf("commit patch_where: %v", err)
	}
	sub0Node, _ := st.GetNode(ctx, "aws_subnet.payments_0")
	sub0ID := sub0Node.LiveState["id"].(string)
	ccTag := runAWS(t, envSlice, "ec2", "describe-subnets", "--subnet-ids", sub0ID, "--query", "Subnets[0].Tags[?Key=='CostCenter'].Value | [0]", "--output", "text")
	if ccTag != "finops-42" {
		t.Fatalf("expected live CostCenter=finops-42 on subnet %s, got %q", sub0ID, ccTag)
	}
	t.Logf("[2] LIVE tx.PatchWhere merged CostCenter=%s across %d downstream subnets cleanly", ccTag, pw.PatchesApplied)

	// 3. LIVE 3-Way Commutative tx.Rebase on a real AWS SSM Parameter!
	bSSM, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-ssm"})
	_, _ = eng.Patch(ctx, tx.PatchReq{
		TxID: bSSM.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_ssm_parameter.app_cfg",
		AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_ssm_parameter",
		Config: map[string]any{"name": "/live/agentic/cfg", "type": "String", "value": "LOCKED_SECURE", "description": "v1"},
	})
	simSSM, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: bSSM.Branch.TxID, RefreshMode: "none"})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bSSM.Branch.TxID, PlanDigest: simSSM.PlanDigest, IdempotencyKey: "live-ssm-init"}); err != nil {
		t.Fatalf("commit ssm init: %v", err)
	}

	bRebA, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-a", Description: "update ssm description"})
	bRebB, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-b", Description: "update ssm tags"})
	_, _ = eng.Patch(ctx, tx.PatchReq{TxID: bRebA.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_ssm_parameter.app_cfg", Config: map[string]any{"description": "updated-by-A"}})
	_, _ = eng.Patch(ctx, tx.PatchReq{TxID: bRebB.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_ssm_parameter.app_cfg", Config: map[string]any{"tags": map[string]any{"RebasedBy": "agent-b"}}})

	simRebA, _ := eng.Simulate(ctx, tx.SimulateReq{TxID: bRebA.Branch.TxID, RefreshMode: "none"})
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bRebA.Branch.TxID, PlanDigest: simRebA.PlanDigest, IdempotencyKey: "live-reb-a"}); err != nil {
		t.Fatalf("commit rebA: %v", err)
	}
	rebB, err := eng.Rebase(ctx, tx.RebaseReq{TxID: bRebB.Branch.TxID})
	if err != nil || !rebB.Rebased || len(rebB.CommutedNodes) != 1 {
		t.Fatalf("live rebase B failed: %+v err=%v", rebB, err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bRebB.Branch.TxID, PlanDigest: rebB.Simulation.PlanDigest, IdempotencyKey: "live-reb-b"}); err != nil {
		t.Fatalf("commit rebased B: %v", err)
	}
	t.Logf("[3] LIVE 3-way tx.Rebase commuted concurrent description + tags edits on real AWS SSM parameter")

	// 4a. LIVE Causal Drift Triage — HUMAN_BREAKGLASS via real AWS CLI (must NOT blindly overwrite -> adopt cleanly!)
	runAWS(t, envSlice, "ec2", "create-tags", "--resources", vpcID, "--tags", "Key=BreakglassTicket,Value=INC-991")
	bgRes, err := drift.IngestEvent(ctx, eng, drift.IngestReq{
		CloudTrailEvent: map[string]any{
			"detail": map[string]any{
				"eventName": "CreateTags",
				"userAgent": "console.ec2.amazonaws.com",
				"userIdentity": map[string]any{
					"arn": "arn:aws:iam::000000000000:assumed-role/AWSReservedSSO_OnCall/alice",
				},
				"requestParameters": map[string]any{"vpcId": vpcID},
			},
		},
	})
	if err != nil || len(bgRes.Tickets) != 1 || bgRes.Tickets[0].Cause != store.DriftCauseHumanBreakglass || bgRes.Tickets[0].Status != store.DriftTicketOpen {
		t.Fatalf("expected live HUMAN_BREAKGLASS + OPEN ticket, got %+v err=%v", bgRes, err)
	}
	resAdopt, err := drift.ResolveTicket(ctx, eng, drift.ResolveReq{
		TicketID: bgRes.Tickets[0].TicketID, Choice: "adopt", Actor: "sre-agent", Reason: "verified emergency tag",
	})
	if err != nil || resAdopt.Ticket.Status != store.DriftTicketResolvedAdopt {
		t.Fatalf("resolve live breakglass adopt: %+v err=%v", resAdopt, err)
	}
	bgTagLive := runAWS(t, envSlice, "ec2", "describe-vpcs", "--vpc-ids", vpcID, "--query", "Vpcs[0].Tags[?Key=='BreakglassTicket'].Value | [0]", "--output", "text")
	if bgTagLive != "INC-991" {
		t.Fatalf("breakglass tag lost in AWS: %q", bgTagLive)
	}
	t.Logf("[4a] LIVE Causal Drift Triage preserved HUMAN_BREAKGLASS tag (%s) and adopted it into GraphStore", bgTagLive)

	// 4b. LIVE Causal Drift Triage — SECURITY_REGRESSION violating pinned constraint -> AUTO-REMEDIATED in AWS!
	_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
		NodeID: "aws_ssm_parameter.app_cfg", Key: "require:value", Value: "LOCKED_SECURE", Pinned: true, Author: "secops",
	})
	runAWS(t, envSlice, "ssm", "put-parameter", "--name", "/live/agentic/cfg", "--type", "String", "--value", "EXPOSED_ROGUE", "--overwrite")
	secRes, err := drift.IngestEvent(ctx, eng, drift.IngestReq{
		NodeID:         "aws_ssm_parameter.app_cfg",
		ActorPrincipal: "arn:aws:iam::000000000000:user/rogue-bot",
		UserAgent:      "aws-cli/2.15",
		EventName:      "PutParameter",
	})
	if err != nil || len(secRes.Tickets) != 1 || secRes.Tickets[0].Cause != store.DriftCauseSecurityRegression || secRes.Tickets[0].Status != store.DriftTicketAutoRemediated {
		t.Fatalf("expected live SECURITY_REGRESSION + AUTO_REMEDIATED, got %+v err=%v", secRes, err)
	}
	liveVal := runAWS(t, envSlice, "ssm", "get-parameter", "--name", "/live/agentic/cfg", "--query", "Parameter.Value", "--output", "text")
	if liveVal != "LOCKED_SECURE" {
		t.Fatalf("expected live AWS SSM auto-reverted to LOCKED_SECURE, got %q", liveVal)
	}
	t.Logf("[4b] LIVE Causal Drift Triage caught SECURITY_REGRESSION and AUTO-REVERTED real AWS SSM to %q!", liveVal)

	// 5. LIVE Evaluated `tofu show -json` Bridge importing nested module into real terraform-provider-aws!
	const legacyTFJSON = `{
		"planned_values": {
			"root_module": {
				"child_modules": [{
					"address": "module.legacy",
					"resources": [{
						"address": "module.legacy.aws_ssm_parameter.migrated[\"prod\"]",
						"mode": "managed",
						"type": "aws_ssm_parameter",
						"name": "migrated",
						"values": {
							"arn": "arn:computed:ignored",
							"name": "/live/legacy/migrated",
							"type": "String",
							"value": "imported-from-tofu-show-json"
						}
					}]
				}]
			}
		}
	}`
	impRes, err := projection.ImportEvaluatedTFJSON(ctx, eng, projection.ImportTFJSONReq{
		AgentID: "agent-bridge", JSONContent: legacyTFJSON, AccountID: "000000000000", Region: "us-east-1",
	})
	if err != nil || impRes.PatchesApplied != 1 {
		t.Fatalf("live tfjson import: %+v err=%v", impRes, err)
	}
	simImp, err := eng.Simulate(ctx, tx.SimulateReq{TxID: impRes.TxID, RefreshMode: "none"})
	if err != nil {
		t.Fatalf("sim tfjson import: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: impRes.TxID, PlanDigest: simImp.PlanDigest, IdempotencyKey: "live-tfjson-1"}); err != nil {
		t.Fatalf("commit tfjson import: %v", err)
	}
	migVal := runAWS(t, envSlice, "ssm", "get-parameter", "--name", "/live/legacy/migrated", "--query", "Parameter.Value", "--output", "text")
	if migVal != "imported-from-tofu-show-json" {
		t.Fatalf("expected migrated SSM value, got %q", migVal)
	}
	t.Logf("[5] LIVE Evaluated tofu/terraform show -json bridge applied module.legacy.aws_ssm_parameter.migrated[\"prod\"] -> %q!", migVal)
}
