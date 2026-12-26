package tx_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/risk"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

type emulatorEnv struct {
	port       string
	endpoint   string
	caBundle   string
	configFile string
	credsFile  string
	envMap     map[string]string
	envSlice   []string
	cmd        *exec.Cmd
}

func startEphemeralAWSEmulator(t *testing.T) *emulatorEnv {
	t.Helper()
	emuBin, err := exec.LookPath("aws-emulator")
	if err != nil {
		if _, statErr := os.Stat("/opt/aws-emulator/bin/aws-emulator"); statErr == nil {
			emuBin = "/opt/aws-emulator/bin/aws-emulator"
		} else {
			t.Skip("aws-emulator not installed")
		}
	}

	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "emulator.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create emulator log: %v", err)
	}

	// Start isolated loopback emulator on OS-assigned free port with telemetry off.
	cmd := exec.Command(emuBin, "-p", "0", "-t", "off")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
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
		_ = logFile.Close()
	})

	home, _ := os.UserHomeDir()
	portRe := regexp.MustCompile(`:(\d+)$`)
	var port string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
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
					hc := &http.Client{
						Timeout: 2 * time.Second,
						Transport: &http.Transport{
							TLSClientConfig: &tls.Config{RootCAs: pool},
						},
					}
					if resp, err := hc.Get("https://127.0.0.1:" + port + "/__admin/health"); err == nil {
						_ = resp.Body.Close()
						if resp.StatusCode == 200 {
							break
						}
					}
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if port == "" {
		raw, _ := os.ReadFile(logPath)
		t.Fatalf("timed out waiting for aws-emulator startup; log:\n%s", string(raw))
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

	// Strip ALL real AWS credentials so requests can NEVER leak to real AWS!
	stripKeys := map[string]bool{
		"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_SESSION_TOKEN": true,
		"AWS_PROFILE": true, "AWS_DEFAULT_PROFILE": true, "AWS_WEB_IDENTITY_TOKEN_FILE": true,
		"AWS_ROLE_ARN": true, "AWS_ROLE_SESSION_NAME": true,
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": true, "AWS_CONTAINER_CREDENTIALS_FULL_URI": true,
		"AWS_CONTAINER_AUTHORIZATION_TOKEN": true,
	}
	var envSlice []string
	for _, kv := range os.Environ() {
		parts := strings.SplitN(kv, "=", 2)
		if stripKeys[parts[0]] {
			continue
		}
		if _, overridden := envMap[parts[0]]; overridden {
			continue
		}
		envSlice = append(envSlice, kv)
	}
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}

	e := &emulatorEnv{
		port:       port,
		endpoint:   envMap["AWS_ENDPOINT_URL"],
		caBundle:   envMap["AWS_CA_BUNDLE"],
		configFile: envMap["AWS_CONFIG_FILE"],
		credsFile:  envMap["AWS_SHARED_CREDENTIALS_FILE"],
		envMap:     envMap,
		envSlice:   envSlice,
		cmd:        cmd,
	}

	// Safety verification: aws sts get-caller-identity MUST return 000000000000!
	acct := e.awsCLI(t, "sts", "get-caller-identity", "--query", "Account", "--output", "text")
	if strings.TrimSpace(acct) != "000000000000" {
		t.Fatalf("SAFETY ABORT: expected aws-emulator account 000000000000, got %q", acct)
	}
	return e
}

func (e *emulatorEnv) awsCLI(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("aws", args...)
	cmd.Env = e.envSlice
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("aws %v failed: %v\noutput: %s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func assertCode(t *testing.T, err error, code protocol.ErrorCode) *protocol.AgentError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	var ae *protocol.AgentError
	if !errors.As(err, &ae) || ae.Code != code {
		t.Fatalf("expected AgentError(%s), got %v", code, err)
	}
	return ae
}

// TestLivePracticeRealTerraformProviderAWS tests ALL substate v2 agentic theories LIVE
// against the real hashicorp/aws v6.75.0 Terraform provider binary and an isolated AWS Emulator.
func TestLivePracticeRealTerraformProviderAWS(t *testing.T) {
	if os.Getenv("SUBSTATE_LIVE_EMU_TEST") != "1" {
		t.Skip("set SUBSTATE_LIVE_EMU_TEST=1 to run live terraform-provider-aws + aws-emulator crucible")
	}

	awsBin, err := filepath.Abs("../../../.substate/providers/registry.opentofu.org/hashicorp/aws/6.75.0/linux_amd64/terraform-provider-aws")
	if err != nil {
		t.Fatalf("resolve provider path: %v", err)
	}
	if _, err := os.Stat(awsBin); err != nil {
		t.Skipf("terraform-provider-aws v6.75.0 not cached at %s: %v", awsBin, err)
	}

	emu := startEphemeralAWSEmulator(t)
	t.Logf("[0] Ephemeral AWS Emulator ready on %s (Account=000000000000)", emu.endpoint)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Ensure provider subprocess inherits ONLY emulator env (never real AWS creds).
	for _, k := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	for k, v := range emu.envMap {
		t.Setenv(k, v)
	}

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	gm := provider.NewGRPCManager()
	defer gm.Close(ctx)

	t0 := time.Now()
	if err := gm.Open(ctx, provider.OpenConfig{
		ProviderKey: "aws",
		BinaryPath:  awsBin,
		Env:         emu.envMap,
		Config: map[string]any{
			"region": "us-east-1",
		},
	}); err != nil {
		t.Fatalf("open real terraform-provider-aws v6.75.0: %v", err)
	}
	t.Logf("[1] Opened REAL terraform-provider-aws v6.75.0 directly in-process via gRPC in %s", time.Since(t0).Round(time.Millisecond))

	var clock atomic.Int64
	clock.Store(time.Now().Unix())
	eng := tx.NewEngine(st, gm)
	eng.Now = func() int64 { return clock.Load() }

	// --- THEORY 1: Live Schema Introspection & Zero-Hallucination Patch Validation ---
	tSchema := time.Now()
	types, err := eng.ListTypes(ctx, "aws")
	if err != nil {
		t.Fatalf("ListTypes: %v", err)
	}
	vpcSchema, err := eng.DescribeSchema(ctx, "aws", "aws_vpc")
	if err != nil {
		t.Fatalf("DescribeSchema(aws_vpc): %v", err)
	}
	ssmSchema, err := eng.DescribeSchema(ctx, "aws", "aws_ssm_parameter")
	if err != nil {
		t.Fatalf("DescribeSchema(aws_ssm_parameter): %v", err)
	}
	t.Logf("[2] THEORY 1 — Live schema introspection: %d real AWS resource types discovered in %s (aws_vpc=%d attrs, aws_ssm_parameter sensitive=%v)",
		len(types), time.Since(tSchema), len(vpcSchema.Attributes), ssmSchema.Sensitive)

	bBad, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "test hallucination guard"})
	tVal := time.Now()
	_, err = eng.Patch(ctx, tx.PatchReq{
		TxID: bBad.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.bad",
		ProviderKey: "aws", TypeName: "aws_vpc",
		Config: map[string]any{
			"cidr_block":          "10.88.0.0/16",
			"hallucinated_option": true,
			"arn":                 "arn:aws:ec2:us-east-1:000000000000:vpc/fake", // computed read-only!
		},
	})
	aeVal := assertCode(t, err, protocol.ErrSchemaValidation)
	t.Logf("[2b] Hallucinated + read-only computed attrs caught locally in %s BEFORE cloud call: %s", time.Since(tVal), aeVal.Message)
	_ = eng.Abort(ctx, bBad.Branch.TxID, "agent-alpha")

	// --- THEORY 2: Pre-Edit Advisory Subgraph Claims & Multi-Agent CoW Branch Isolation ---
	if _, err := eng.ClaimSubgraph(ctx, tx.ClaimReq{
		AgentID: "agent-alpha", Intent: "provisioning core network + messaging stack",
		NodeIDs: []string{"aws_vpc.core", "aws_sqs_queue.jobs"}, TTLSec: 300,
	}); err != nil {
		t.Fatalf("claim alpha: %v", err)
	}
	_, err = eng.ClaimSubgraph(ctx, tx.ClaimReq{
		AgentID: "agent-beta", Intent: "conflicting edit",
		NodeIDs: []string{"aws_vpc.core"}, TTLSec: 300,
	})
	aeClaim := assertCode(t, err, protocol.ErrClaimConflict)
	t.Logf("[3] THEORY 2 — Multi-agent claim conflict surfaced before planning (retryable=%v retry_after=%ds)", aeClaim.Retryable, aeClaim.RetryAfterSec)

	// --- THEORY 3: Parallel DAG-Wave Real AWS Stack + Live Sensitive Masking ---
	const realSecret = "LiveAWSSecureString!2026#Secret"
	bStack, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "create multi-service AWS stack"})

	patches := []tx.PatchReq{
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_vpc.core",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_vpc",
			Config: map[string]any{
				"cidr_block":           "10.88.0.0/16",
				"enable_dns_hostnames": true,
				"enable_dns_support":   true,
				"tags":                 map[string]any{"Name": "v2-live-vpc"},
			},
		},
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_subnet.app_a",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_subnet",
			Config: map[string]any{
				"vpc_id":            map[string]any{"$ref": "aws_vpc.core", "attr": "id"},
				"cidr_block":        "10.88.1.0/24",
				"availability_zone": "us-east-1a",
				"tags":              map[string]any{"Name": "v2-live-subnet-a"},
			},
		},
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_subnet.app_b",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_subnet",
			Config: map[string]any{
				"vpc_id":            map[string]any{"$ref": "aws_vpc.core", "attr": "id"},
				"cidr_block":        "10.88.2.0/24",
				"availability_zone": "us-east-1b",
				"tags":              map[string]any{"Name": "v2-live-subnet-b"},
			},
		},
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_sqs_queue.jobs",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_sqs_queue",
			Config: map[string]any{
				"name":                       "substate-v2-live-jobs",
				"visibility_timeout_seconds": 30,
			},
		},
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_ssm_parameter.secret_token",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_ssm_parameter",
			Config: map[string]any{
				"name":  "/substate/v2/api-secret",
				"type":  "SecureString",
				"value": realSecret,
			},
		},
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_ssm_parameter.subnet_ref",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_ssm_parameter",
			Config: map[string]any{
				"name":  "/substate/v2/subnet-a-id",
				"type":  "String",
				"value": map[string]any{"$ref": "aws_subnet.app_a", "attr": "id"},
			},
		},
		{
			TxID: bStack.Branch.TxID, Op: store.PatchUpsert, NodeID: "aws_kms_key.ledger",
			AccountID: "000000000000", Region: "us-east-1", ProviderKey: "aws", TypeName: "aws_kms_key",
			Config: map[string]any{
				"description": "substate v2 live ledger encryption key",
			},
		},
	}
	for _, p := range patches {
		if _, err := eng.Patch(ctx, p); err != nil {
			t.Fatalf("patch %s: %v", p.NodeID, err)
		}
	}

	tSim := time.Now()
	simStack, err := eng.Simulate(ctx, tx.SimulateReq{TxID: bStack.Branch.TxID})
	if err != nil {
		t.Fatalf("simulate stack: %v", err)
	}
	t.Logf("[4] THEORY 3a — Simulated 7 real AWS resources in %s across %d parallel DAG waves: %v (digest=%s)",
		time.Since(tSim).Round(time.Millisecond), len(simStack.Waves), simStack.Waves, simStack.PlanDigest[:22])
	if len(simStack.Waves) != 3 {
		t.Fatalf("expected 3 parallel DAG waves (vpc/sqs/ssm/kms -> subnets -> ssm_ref), got %v", simStack.Waves)
	}
	if simJSON, _ := json.Marshal(simStack); strings.Contains(string(simJSON), realSecret) {
		t.Fatalf("SECRET LEAKED in live AWS Simulate output!")
	}

	tCommit := time.Now()
	cStack, err := eng.Commit(ctx, tx.CommitReq{
		TxID:           bStack.Branch.TxID,
		PlanDigest:     simStack.PlanDigest,
		IdempotencyKey: "live-stack-init-1",
	})
	if err != nil {
		t.Fatalf("commit live AWS stack: %v", err)
	}
	t.Logf("[4b] THEORY 3b — Committed 7 real AWS resources in %s (summary=%v)", time.Since(tCommit).Round(time.Millisecond), cStack.Summary)
	if cJSON, _ := json.Marshal(cStack); strings.Contains(string(cJSON), realSecret) {
		t.Fatalf("SECRET LEAKED in live AWS Commit output!")
	}

	// Verify LIVE in AWS Emulator via real AWS CLI!
	vpcNode, _ := st.GetNode(ctx, "aws_vpc.core")
	subnetANode, _ := st.GetNode(ctx, "aws_subnet.app_a")
	sqsNode, _ := st.GetNode(ctx, "aws_sqs_queue.jobs")
	vpcID := vpcNode.LiveState["id"].(string)
	subnetAID := subnetANode.LiveState["id"].(string)
	queueURL := sqsNode.LiveState["url"].(string)

	gotVPC := emu.awsCLI(t, "ec2", "describe-vpcs", "--vpc-ids", vpcID, "--query", "Vpcs[0].CidrBlock", "--output", "text")
	if gotVPC != "10.88.0.0/16" {
		t.Fatalf("AWS CLI describe-vpcs mismatch: got %q", gotVPC)
	}
	gotSSMRef := emu.awsCLI(t, "ssm", "get-parameter", "--name", "/substate/v2/subnet-a-id", "--query", "Parameter.Value", "--output", "text")
	if gotSSMRef != subnetAID {
		t.Fatalf("AWS CLI cross-wave $ref verification failed: SSM has %q, expected subnet %q", gotSSMRef, subnetAID)
	}
	t.Logf("[4c] Verified LIVE via AWS CLI: VPC=%s (10.88.0.0/16), cross-wave $ref SSM=/substate/v2/subnet-a-id -> %s", vpcID, gotSSMRef)

	// --- THEORY 7: Stripe Idempotency Replay & Conflict (LIVE) ---
	tReplay := time.Now()
	cReplay, err := eng.Commit(ctx, tx.CommitReq{
		TxID:           bStack.Branch.TxID,
		PlanDigest:     simStack.PlanDigest,
		IdempotencyKey: "live-stack-init-1",
	})
	if err != nil || !cReplay.Replayed || cReplay.RunID != cStack.RunID {
		t.Fatalf("expected live idempotent replay, got %+v err=%v", cReplay, err)
	}
	t.Logf("[5] THEORY 7 — Stripe idempotency replay returned cached live RunID=%s in %s (0 AWS API calls!)", cReplay.RunID, time.Since(tReplay))
	_, err = eng.Commit(ctx, tx.CommitReq{
		TxID:           bStack.Branch.TxID,
		PlanDigest:     "sha256:altered-payload",
		IdempotencyKey: "live-stack-init-1",
	})
	assertCode(t, err, protocol.ErrIdempotencyConflict)

	// --- THEORY 6: Post-Apply Convergence Oracle Failure -> Automatic Fenced Rollback on REAL AWS! ---
	bBadSQS, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "bad sqs timeout"})
	if _, err := eng.Patch(ctx, tx.PatchReq{
		TxID: bBadSQS.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_sqs_queue.jobs",
		Config: map[string]any{"visibility_timeout_seconds": 120},
	}); err != nil {
		t.Fatalf("patch sqs: %v", err)
	}
	simBadSQS, err := eng.Simulate(ctx, tx.SimulateReq{TxID: bBadSQS.Branch.TxID})
	if err != nil {
		t.Fatalf("sim bad sqs: %v", err)
	}
	tOracle := time.Now()
	_, err = eng.Commit(ctx, tx.CommitReq{
		TxID:           bBadSQS.Branch.TxID,
		PlanDigest:     simBadSQS.PlanDigest,
		IdempotencyKey: "live-sqs-oracle-fail",
		Probes: []oracle.ProbeSpec{
			{
				Name:     "sqs-timeout-must-remain-30",
				Kind:     "read_attr_equals",
				NodeID:   "aws_sqs_queue.jobs",
				Attr:     "visibility_timeout_seconds",
				Expected: 30,
			},
		},
	})
	aeOracle := assertCode(t, err, protocol.ErrOracleFailed)
	det := aeOracle.Details.(map[string]any)
	if det["rolled_back"] != true {
		t.Fatalf("expected live automatic rollback on oracle failure, got details=%+v", det)
	}
	// Verify directly via AWS CLI that SQS visibility timeout was ACTUALLY rolled back in AWS Emulator to 30!
	gotVis := emu.awsCLI(t, "sqs", "get-queue-attributes", "--queue-url", queueURL, "--attribute-names", "VisibilityTimeout", "--query", "Attributes.VisibilityTimeout", "--output", "text")
	if gotVis != "30" {
		t.Fatalf("LIVE AWS ROLLBACK FAILED: SQS VisibilityTimeout is %q, expected 30", gotVis)
	}
	t.Logf("[6] THEORY 6 — Post-apply oracle caught live SQS misconfig and AUTO-ROLLED BACK real AWS SQS to VisibilityTimeout=%s in %s!", gotVis, time.Since(tOracle).Round(time.Millisecond))

	// --- THEORY 4: Scoped Observer + Stale Dependency-Cone Refresh Catching Real Out-of-Band AWS CLI Drift! ---
	_ = eng.RecordObserverHeartbeat(ctx, &store.ObserverHeartbeat{
		ObserverID: "obs-us-east-1", Mode: "event",
		ScopeProvider: "aws", ScopeAccount: "000000000000", ScopeRegion: "us-east-1",
		LastHeartbeatAt: clock.Load(), Status: "HEALTHY",
	})
	// Advance clock by 400s (> 300s DepMaxAgeSec) while observer heartbeat remains fresh!
	clock.Add(400)
	_ = eng.RecordObserverHeartbeat(ctx, &store.ObserverHeartbeat{
		ObserverID: "obs-us-east-1", Mode: "event",
		ScopeProvider: "aws", ScopeAccount: "000000000000", ScopeRegion: "us-east-1",
		LastHeartbeatAt: clock.Load(), Status: "HEALTHY",
	})
	// Mutate upstream aws_vpc.core OUT-OF-BAND directly via AWS CLI (adding a rogue tag)!
	emu.awsCLI(t, "ec2", "create-tags", "--resources", vpcID, "--tags", "Key=OutOfBandDrift,Value=rogue-console-edit")

	// Open a transaction touching ONLY downstream aws_ssm_parameter.subnet_ref (which transitively depends on aws_subnet.app_a -> aws_vpc.core!).
	bDrift, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "touch downstream leaf only"})
	if _, err := eng.Patch(ctx, tx.PatchReq{
		TxID: bDrift.Branch.TxID, Op: store.PatchAttrs, NodeID: "aws_ssm_parameter.subnet_ref",
		Config: map[string]any{"description": "updated by agent"},
	}); err != nil {
		t.Fatalf("patch leaf ssm: %v", err)
	}
	tCone := time.Now()
	simDrift, err := eng.Simulate(ctx, tx.SimulateReq{TxID: bDrift.Branch.TxID, RefreshMode: "auto"})
	if err != nil {
		t.Fatalf("simulate dep-cone drift: %v", err)
	}
	caughtVPCDrift := false
	for _, d := range simDrift.UpstreamDrift {
		if d == "aws_vpc.core" {
			caughtVPCDrift = true
		}
	}
	if !caughtVPCDrift {
		t.Fatalf("expected dep-cone refresh to catch out-of-band AWS CLI tag drift on aws_vpc.core, got refreshed=%v drift=%v", simDrift.RefreshedNodes, simDrift.UpstreamDrift)
	}
	t.Logf("[7] THEORY 4 — Scoped observer + stale dep-cone auto-refresh caught REAL out-of-band AWS CLI drift on transitive grandparent aws_vpc.core in %s (refreshed=%v, drift=%v)!",
		time.Since(tCone).Round(time.Millisecond), simDrift.RefreshedNodes, simDrift.UpstreamDrift)
	_ = eng.Abort(ctx, bDrift.Branch.TxID, "agent-alpha")

	// --- THEORY 5: Reversibility Tier + Non-Overridable DB Policy + Digest-Bound Human Approval ---
	if _, err := eng.SetPolicy(ctx, &store.AgentPolicy{
		PolicyID:             "pol-protect-kms",
		AgentPattern:         "agent-*",
		ProtectedTypes:       []string{"aws_kms_key"},
		MaxReversibilityAuto: string(risk.TierReversible),
		RequireApprovalTiers: []string{string(risk.TierIrreversible)},
		Enabled:              true,
		UpdatedBy:            "secops",
	}); err != nil {
		t.Fatalf("set policy: %v", err)
	}
	bDelKMS, _ := eng.Begin(ctx, tx.BeginReq{AgentID: "agent-alpha", Description: "delete kms key"})
	if _, err := eng.Patch(ctx, tx.PatchReq{TxID: bDelKMS.Branch.TxID, Op: store.PatchDelete, NodeID: "aws_kms_key.ledger"}); err != nil {
		t.Fatalf("patch delete kms: %v", err)
	}
	simDelKMS, err := eng.Simulate(ctx, tx.SimulateReq{TxID: bDelKMS.Branch.TxID})
	if err != nil {
		t.Fatalf("sim delete kms: %v", err)
	}
	if simDelKMS.Policy.MaxTier != risk.TierIrreversible || !simDelKMS.Policy.ApprovalRequired {
		t.Fatalf("expected IRREVERSIBLE + ApprovalRequired for aws_kms_key delete, got %+v", simDelKMS.Policy)
	}
	_, err = eng.Commit(ctx, tx.CommitReq{TxID: bDelKMS.Branch.TxID, PlanDigest: simDelKMS.PlanDigest, IdempotencyKey: "live-kms-unapproved"})
	assertCode(t, err, protocol.ErrApprovalRequired)

	// Approve exact digest -> Commit succeeds against real AWS KMS!
	if _, err := eng.Approve(ctx, tx.ApproveReq{TxID: bDelKMS.Branch.TxID, PlanDigest: simDelKMS.PlanDigest, Approver: "sre-oncall", Reason: "verified decommission"}); err != nil {
		t.Fatalf("approve kms delete: %v", err)
	}
	if _, err := eng.Commit(ctx, tx.CommitReq{TxID: bDelKMS.Branch.TxID, PlanDigest: simDelKMS.PlanDigest, IdempotencyKey: "live-kms-approved"}); err != nil {
		t.Fatalf("commit approved kms delete: %v", err)
	}
	t.Logf("[8] THEORY 5 — Policy blocked unapproved IRREVERSIBLE aws_kms_key delete; digest-bound human approval unblocked live commit!")

	// --- THEORY 8: Bidirectional HCL2 Export with Real Provider Sensitive Parameterization ---
	exp, err := projection.ExportHCL(ctx, eng, projection.ExportReq{})
	if err != nil {
		t.Fatalf("export hcl: %v", err)
	}
	if strings.Contains(exp.HCL, realSecret) {
		t.Fatalf("SECRET LEAKED in exported HCL2:\n%s", exp.HCL)
	}
	if !strings.Contains(exp.HCL, "vpc_id = aws_vpc.core.id") || !strings.Contains(exp.HCL, "var.aws_ssm_parameter_secret_token_value") {
		t.Fatalf("exported HCL missing expected $ref traversal or sensitive variable:\n%s", exp.HCL)
	}
	t.Logf("[9] THEORY 8 — Exported %d live AWS resources to clean deterministic HCL2 (restored $ref traversals, parameterized sensitive vars=%v)", exp.NodeCount, exp.Variables)

	// --- THEORY 9: Full Fenced Rollback tearing down the entire live AWS stack in reverse DAG order ---
	tRB := time.Now()
	// Force=true because SQS had a newer fencing token from auto-rollback in step [6] and KMS was deleted in step [8].
	rb, err := eng.Rollback(ctx, tx.RollbackReq{RunID: cStack.RunID, AgentID: "sre-oncall", Force: true})
	if err != nil {
		t.Fatalf("full rollback of live stack: %v", err)
	}
	// Verify VPC is actually gone in AWS Emulator!
	remVPCs := emu.awsCLI(t, "ec2", "describe-vpcs", "--filters", fmt.Sprintf("Name=vpc-id,Values=%s", vpcID), "--query", "Vpcs", "--output", "json")
	if remVPCs != "[]" {
		t.Fatalf("expected VPC %s destroyed after rollback, still found: %s", vpcID, remVPCs)
	}
	t.Logf("[10] THEORY 9 — Full reverse-DAG Rollback destroyed %d live AWS resources cleanly in %s (AWS CLI confirms VPC %s gone)!",
		len(rb.DeletedNodes), time.Since(tRB).Round(time.Millisecond), vpcID)
}
