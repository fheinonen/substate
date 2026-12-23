package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-plugin"
	"github.com/zclconf/go-cty/cty"
	"google.golang.org/grpc/connectivity"
)

func TestCodecUnknownSentinelRoundTrip(t *testing.T) {
	ty := cty.Object(map[string]cty.Type{
		"bucket": cty.String,
		"id":     cty.String,
		"tags":   cty.Map(cty.String),
		"count":  cty.Number,
	})
	input := map[string]any{
		"bucket": "my-bucket",
		"id":     map[string]any{"$unknown": true},
		"tags":   map[string]any{"env": "prod"},
		"count":  json.Number("42"),
	}
	mp, err := EncodeMsgPack(input, ty)
	if err != nil {
		t.Fatalf("EncodeMsgPack: %v", err)
	}
	decoded, err := DecodeMsgPack(mp, ty)
	if err != nil {
		t.Fatalf("DecodeMsgPack: %v", err)
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("expected map, got %T", decoded)
	}
	if m["bucket"] != "my-bucket" {
		t.Fatalf("bucket mismatch: %v", m["bucket"])
	}
	if !IsUnknownSentinel(m["id"]) {
		t.Fatalf("expected id to be $unknown sentinel, got %#v", m["id"])
	}
	if m["count"] != int64(42) {
		t.Fatalf("count mismatch: %#v", m["count"])
	}
}

func TestCodecBlockCoercionNonNullEmptyCollections(t *testing.T) {
	childBlock := &UnifiedBlock{
		Attributes: map[string]*UnifiedAttr{
			"tags": {Name: "tags", Type: cty.Map(cty.String), Optional: true},
		},
		Blocks: map[string]*UnifiedNestedBlock{},
	}
	childTy := cty.Object(map[string]cty.Type{
		"tags": cty.Map(cty.String),
	})
	schema := &UnifiedSchema{
		Block: &UnifiedBlock{
			Attributes: map[string]*UnifiedAttr{
				"ami": {Name: "ami", Type: cty.String, Optional: true},
			},
			Blocks: map[string]*UnifiedNestedBlock{
				"root_block_device": {TypeName: "root_block_device", Mode: NestingList, Block: childBlock},
				"ebs_block_device":  {TypeName: "ebs_block_device", Mode: NestingSet, Block: childBlock},
				"named_blocks":      {TypeName: "named_blocks", Mode: NestingMap, Block: childBlock},
			},
		},
		Type: cty.Object(map[string]cty.Type{
			"ami":               cty.String,
			"root_block_device": cty.List(childTy),
			"ebs_block_device":  cty.Set(childTy),
			"named_blocks":      cty.Map(childTy),
		}),
	}

	// Omitted nested collection blocks must coerce to non-null empty collections,
	// matching Terraform Core configschema semantics (avoiding LengthInt() panics).
	cv, err := JSONToCtyWithBlock(map[string]any{"ami": "ami-123"}, schema.Block, schema.Type)
	if err != nil {
		t.Fatalf("JSONToCtyWithBlock: %v", err)
	}
	for _, attr := range []string{"root_block_device", "ebs_block_device", "named_blocks"} {
		v := cv.GetAttr(attr)
		if v.IsNull() {
			t.Fatalf("expected %s to be empty non-null collection, got null", attr)
		}
		if v.LengthInt() != 0 {
			t.Fatalf("expected %s length 0, got %d", attr, v.LengthInt())
		}
	}

	// Top-level nil (e.g. PriorState on CREATE or Config on DELETE) must still encode as null.
	nullCv, err := JSONToCtyWithBlock(nil, schema.Block, schema.Type)
	if err != nil {
		t.Fatalf("JSONToCtyWithBlock(nil): %v", err)
	}
	if !nullCv.IsNull() {
		t.Fatalf("expected nil input to encode as null cty.Value")
	}
}

func TestProviderPoolV5AndV6EndToEnd(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	build := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	for _, proto := range []int{5, 6} {
		t.Run("protocol_v"+string(rune('0'+proto)), func(t *testing.T) {
			stateFile := filepath.Join(tmp, "cloud.json")
			pool := NewProviderPool()
			ctx := context.Background()
			defer pool.CloseAll(ctx)

			openRes, err := pool.Open(ctx, OpenParams{
				ProviderKey: "aws:test",
				BinaryPath:  bin,
				Args:        []string{"-protocol", string(rune('0' + proto))},
				Config: map[string]any{
					"region":     "eu-north-1",
					"account_id": "111122223333",
					"state_file": stateFile,
				},
			})
			if err != nil {
				t.Fatalf("Open(v%d): %v", proto, err)
			}
			if openRes.ProtocolVersion != proto {
				t.Fatalf("got protocol %d, want %d", openRes.ProtocolVersion, proto)
			}

			// 1. data.read
			dataRes, err := pool.DataRead(ctx, DataReadParams{
				ProviderKey: "aws:test",
				TypeName:    "aws_organizations_organization",
				Config:      map[string]any{},
			})
			if err != nil {
				t.Fatalf("DataRead(v%d): %v", proto, err)
			}
			dataMap := dataRes.State.(map[string]any)
			if dataMap["id"] != "o-example" {
				t.Fatalf("unexpected org id: %#v", dataMap["id"])
			}

			// 2. resource.plan (create)
			cfg := map[string]any{
				"bucket": "substate-demo-bucket",
				"region": "eu-west-1",
				"tags":   map[string]any{"env": "sandbox"},
			}
			planRes, err := pool.ResourcePlan(ctx, ResourcePlanParams{
				ProviderKey: "aws:test",
				TypeName:    "aws_s3_bucket",
				PriorState:  nil,
				Config:      cfg,
			})
			if err != nil {
				t.Fatalf("ResourcePlan(v%d): %v", proto, err)
			}
			plannedMap := planRes.PlannedState.(map[string]any)
			if !IsUnknownSentinel(plannedMap["id"]) {
				t.Fatalf("expected planned id to be $unknown, got %#v", plannedMap["id"])
			}

			// 3. resource.apply (create)
			applyRes, err := pool.ResourceApply(ctx, ResourceApplyParams{
				ProviderKey:     "aws:test",
				TypeName:        "aws_s3_bucket",
				PriorState:      nil,
				PlannedState:    planRes.PlannedState,
				Config:          cfg,
				PlannedPrivate:  planRes.PlannedPrivate,
				PlannedIdentity: planRes.PlannedIdentity,
			})
			if err != nil {
				t.Fatalf("ResourceApply(v%d): %v", proto, err)
			}
			newState := applyRes.NewState.(map[string]any)
			if newState["id"] != "substate-demo-bucket" {
				t.Fatalf("unexpected bucket id: %#v", newState["id"])
			}
			if applyRes.Private == "" {
				t.Fatalf("expected non-empty Private bytes")
			}
			if applyRes.NewIdentity == nil {
				t.Fatalf("expected non-nil NewIdentity")
			}

			// 4. resource.read
			readRes, err := pool.ResourceRead(ctx, ResourceReadParams{
				ProviderKey:     "aws:test",
				TypeName:        "aws_s3_bucket",
				CurrentState:    applyRes.NewState,
				Private:         applyRes.Private,
				CurrentIdentity: applyRes.NewIdentity,
			})
			if err != nil {
				t.Fatalf("ResourceRead(v%d): %v", proto, err)
			}
			readMap := readRes.NewState.(map[string]any)
			if readMap["arn"] != "arn:aws:s3:::substate-demo-bucket" {
				t.Fatalf("unexpected arn: %#v", readMap["arn"])
			}

			// 5. resource.apply (destroy)
			delPlan, err := pool.ResourcePlan(ctx, ResourcePlanParams{
				ProviderKey: "aws:test",
				TypeName:    "aws_s3_bucket",
				PriorState:  readRes.NewState,
				Config:      nil,
			})
			if err != nil {
				t.Fatalf("ResourcePlan destroy(v%d): %v", proto, err)
			}
			delApply, err := pool.ResourceApply(ctx, ResourceApplyParams{
				ProviderKey:  "aws:test",
				TypeName:     "aws_s3_bucket",
				PriorState:   readRes.NewState,
				PlannedState: delPlan.PlannedState,
				Config:       nil,
			})
			if err != nil {
				t.Fatalf("ResourceApply destroy(v%d): %v", proto, err)
			}
			if delApply.NewState != nil {
				t.Fatalf("expected nil state after destroy, got %#v", delApply.NewState)
			}
		})
	}
}

func TestJSONRPCMultiplexedDispatch(t *testing.T) {
	var out bytes.Buffer
	srv := NewServer(&out)
	in := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"provider.close","params":{"provider_key":"*"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"unknown.method","params":{}}` + "\n")
	if err := srv.Serve(context.Background(), in); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %s", len(lines), out.String())
	}
}

func TestSchemaPklGeneration(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	pool := NewProviderPool()
	ctx := context.Background()
	defer pool.CloseAll(ctx)

	if _, err := pool.Open(ctx, OpenParams{
		ProviderKey: "schema:test",
		BinaryPath:  bin,
		Args:        []string{"-protocol=6"},
		SchemaOnly:  true,
	}); err != nil {
		t.Fatalf("Open(SchemaOnly): %v", err)
	}

	res, err := pool.SchemaPkl(ctx, SchemaPklParams{
		ProviderKey: "schema:test",
		Resources:   []string{"aws_vpc", "aws_subnet"},
		CoreImport:  "../substate/Core.pkl",
	})
	if err != nil {
		t.Fatalf("SchemaPkl: %v", err)
	}
	if res.ResourceCount != 2 {
		t.Fatalf("expected ResourceCount=2, got %d", res.ResourceCount)
	}
	for _, want := range []string{
		`import "../substate/Core.pkl" as Core`,
		`open class AwsVpcConfig {`,
		`open class AwsVpc extends Core.ResourceNode {`,
		"`type`: \"aws_vpc\" = \"aws_vpc\"",
		`open class AwsSubnet extends Core.ResourceNode {`,
		`vpc_id: String|Core.Ref`,
	} {
		if !strings.Contains(res.Pkl, want) {
			t.Fatalf("generated Pkl missing %q:\n%s", want, res.Pkl)
		}
	}
}

func TestUnixDaemonWarmReuse(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	sock := filepath.Join(tmp, "tfshim.sock")
	pool := NewProviderPool()
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		pool.CloseAll(context.Background())
	}()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveUnixDaemon(ctx, sock, pool, 30*time.Second)
	}()

	var conn1 net.Conn
	var err error
	for i := 0; i < 40; i++ {
		conn1, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial unix daemon: %v", err)
	}

	sendReq := func(c net.Conn, id int, method string, params any) map[string]any {
		t.Helper()
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := c.Write(append(b, '\n')); err != nil {
			t.Fatalf("write: %v", err)
		}
		line, err := bufio.NewReader(c).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("unmarshal response: %v (%s)", err, string(line))
		}
		if resp["error"] != nil {
			t.Fatalf("rpc error: %v", resp["error"])
		}
		return resp
	}

	// Client 1 opens provider and disconnects
	sendReq(conn1, 1, "provider.open", map[string]any{
		"provider_key": "aws:warm",
		"binary_path":  bin,
		"args":         []string{"-protocol=6"},
		"config":       map[string]any{"region": "eu-north-1"},
	})
	_ = conn1.Close()

	// Verify provider stays warm in the shared pool after client 1 disconnects!
	pool.mu.RLock()
	inst1 := pool.instances["aws:warm"]
	pool.mu.RUnlock()
	if inst1 == nil {
		t.Fatalf("expected provider aws:warm to remain warm after client disconnect")
	}

	// Client 2 reconnects and calls provider.open + resource.plan -> must reuse the EXACT same ProviderInstance!
	conn2, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix daemon #2: %v", err)
	}
	defer conn2.Close()

	sendReq(conn2, 1, "provider.open", map[string]any{
		"provider_key": "aws:warm",
		"binary_path":  bin,
		"args":         []string{"-protocol=6"},
		"config":       map[string]any{"region": "eu-north-1"},
	})
	sendReq(conn2, 2, "resource.plan", map[string]any{
		"provider_key": "aws:warm",
		"type_name":    "aws_s3_bucket",
		"prior_state":  nil,
		"config":       map[string]any{"bucket": "warm-bucket", "region": "eu-north-1"},
	})

	pool.mu.RLock()
	inst2 := pool.instances["aws:warm"]
	pool.mu.RUnlock()
	if inst1 != inst2 {
		t.Fatalf("expected warm daemon to reuse exact ProviderInstance pointer across clients")
	}
}

func TestProviderPoolConcurrentOpenAndDeadRespawn(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	pool := NewProviderPool()
	defer pool.CloseAll(context.Background())

	ctx := context.Background()
	params := OpenParams{
		ProviderKey: "aws:concurrent",
		BinaryPath:  bin,
		Args:        []string{"-protocol=6"},
		Config:      map[string]any{"region": "eu-north-1"},
	}

	// 1. 8 concurrent Open() calls for the same key must singleflight into 1 healthy ProviderInstance.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := pool.Open(ctx, params); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Open failed: %v", err)
	}

	pool.mu.RLock()
	inst1 := pool.instances["aws:concurrent"]
	pool.mu.RUnlock()
	if inst1 == nil || !inst1.isAlive() {
		t.Fatalf("expected live provider instance after concurrent Open")
	}

	// 2. Kill the underlying provider process to simulate a provider crash/OOM.
	inst1.client.Kill()
	deadline := time.Now().Add(3 * time.Second)
	for !inst1.client.Exited() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !inst1.client.Exited() {
		t.Fatalf("expected killed provider client to report Exited() == true")
	}

	// 3. Subsequent ResourcePlan must detect dead instance, evict it, respawn cleanly, and succeed!
	planRes, err := pool.ResourcePlan(ctx, ResourcePlanParams{
		ProviderKey: "aws:concurrent",
		TypeName:    "aws_s3_bucket",
		PriorState:  nil,
		Config:      map[string]any{"bucket": "respawn-bucket", "region": "eu-north-1"},
	})
	if err != nil {
		t.Fatalf("ResourcePlan after provider crash failed: %v", err)
	}
	if planRes == nil || planRes.PlannedState == nil {
		t.Fatalf("expected non-nil planned state after dead-provider respawn")
	}

	pool.mu.RLock()
	inst2 := pool.instances["aws:concurrent"]
	pool.mu.RUnlock()
	if inst2 == nil || inst2 == inst1 || !inst2.isAlive() {
		t.Fatalf("expected fresh live ProviderInstance replacing crashed instance")
	}

	// 4. Verify stopInstance drains active inFlight RPCs before terminating the provider.
	inst2.inFlight.Add(1)
	stopped := make(chan struct{})
	go func() {
		stopInstance(ctx, inst2, false)
		close(stopped)
	}()
	time.Sleep(80 * time.Millisecond)
	select {
	case <-stopped:
		t.Fatalf("stopInstance returned prematurely while inFlight > 0")
	default:
	}
	inst2.inFlight.Add(-1)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatalf("stopInstance did not complete after inFlight drained")
	}
}

func TestProviderPoolRespawnAfterClientConnShutdown(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	pool := NewProviderPool()
	defer pool.CloseAll(context.Background())

	ctx := context.Background()
	params := OpenParams{
		ProviderKey: "aws:conn-shutdown",
		BinaryPath:  bin,
		Args:        []string{"-protocol=6"},
		Config:      map[string]any{"region": "eu-north-1"},
	}
	if _, err := pool.Open(ctx, params); err != nil {
		t.Fatalf("Open: %v", err)
	}

	pool.mu.RLock()
	inst1 := pool.instances["aws:conn-shutdown"]
	pool.mu.RUnlock()
	if inst1 == nil || inst1.client == nil {
		t.Fatalf("expected live provider instance after Open")
	}

	proto, err := inst1.client.Client()
	if err != nil {
		t.Fatalf("plugin Client: %v", err)
	}
	grpcClient, ok := proto.(*plugin.GRPCClient)
	if !ok || grpcClient.Conn == nil {
		t.Fatalf("expected gRPC plugin client, got %T", proto)
	}

	// plugin.Client.Kill() closes the gRPC ClientConn immediately, then waits up
	// to 2s for the process to exit. During that window Exited() is still false,
	// but new RPCs fail with Canceled / "client connection is closing".
	if err := grpcClient.Conn.Close(); err != nil {
		t.Fatalf("close client conn: %v", err)
	}
	if grpcClient.Conn.GetState() != connectivity.Shutdown {
		t.Fatalf("expected ClientConn Shutdown after Close, got %s", grpcClient.Conn.GetState())
	}
	if inst1.isAlive() {
		t.Fatalf("expected pool to treat a Shutdown ClientConn as not alive (exited=%v)", inst1.client.Exited())
	}

	planRes, err := pool.ResourcePlan(ctx, ResourcePlanParams{
		ProviderKey: "aws:conn-shutdown",
		TypeName:    "aws_s3_bucket",
		PriorState:  nil,
		Config:      map[string]any{"bucket": "respawn-after-shutdown", "region": "eu-north-1"},
	})
	if err != nil {
		t.Fatalf("ResourcePlan after ClientConn shutdown failed: %v", err)
	}
	if planRes == nil || planRes.PlannedState == nil {
		t.Fatalf("expected non-nil planned state after ClientConn shutdown respawn")
	}

	pool.mu.RLock()
	inst2 := pool.instances["aws:conn-shutdown"]
	pool.mu.RUnlock()
	if inst2 == nil || inst2 == inst1 || !inst2.isAlive() {
		t.Fatalf("expected fresh live ProviderInstance after ClientConn shutdown")
	}
}

func TestProviderPoolMaxOpenWithConcurrentDistinctOpens(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "testprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/testprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testprovider: %v\n%s", err, string(out))
	}

	pool := NewProviderPool()
	pool.maxOpen = 2
	defer pool.CloseAll(context.Background())

	ctx := context.Background()
	keys := []string{"aws:acct-1", "aws:acct-2", "aws:acct-3", "aws:acct-4"}
	var wg sync.WaitGroup
	errs := make(chan error, len(keys))
	for _, k := range keys {
		wg.Add(1)
		go func(pk string) {
			defer wg.Done()
			_, err := pool.Open(ctx, OpenParams{
				ProviderKey: pk,
				BinaryPath:  bin,
				Args:        []string{"-protocol=6"},
				Config:      map[string]any{"region": "eu-north-1"},
			})
			if err != nil {
				errs <- err
			}
		}(k)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent distinct Open failed: %v", err)
	}

	pool.mu.RLock()
	openCount := len(pool.instances)
	pool.mu.RUnlock()
	if openCount > 2 {
		t.Fatalf("expected pool to respect maxOpen=2 across concurrent distinct opens, got %d", openCount)
	}
}
