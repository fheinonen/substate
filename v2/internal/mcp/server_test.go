package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

func callMCP(t *testing.T, srv *Server, method string, id int, params any) rpcResponse {
	t.Helper()
	var rawParams json.RawMessage
	if params != nil {
		b, _ := json.Marshal(params)
		rawParams = b
	}
	reqLine, _ := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: rawParams})
	reqLine = append(reqLine, '\n')
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), bytes.NewReader(reqLine), &out); err != nil {
		t.Fatalf("serve stdio %s: %v", method, err)
	}
	var resp rpcResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode rpc response %s: %v (raw=%s)", method, err, out.String())
	}
	if resp.Error != nil {
		t.Fatalf("unexpected rpc error on %s: %+v", method, resp.Error)
	}
	return resp
}

func callTool(t *testing.T, srv *Server, id int, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	resp := callMCP(t, srv, "tools/call", id, map[string]any{"name": name, "arguments": args})
	rawRes, _ := json.Marshal(resp.Result)
	var tr toolCallResult
	if err := json.Unmarshal(rawRes, &tr); err != nil {
		t.Fatalf("unmarshal toolCallResult: %v", err)
	}
	if len(tr.Content) == 0 {
		t.Fatalf("empty MCP content for %s", name)
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(tr.Content[0].Text), &env); err != nil {
		t.Fatalf("unmarshal envelope JSON for %s: %v", name, err)
	}
	return env, tr.IsError
}

func TestMCPSessionEndToEnd(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	eng := tx.NewEngine(st, provider.NewMemoryManager())
	srv := NewServer(eng)

	// 1. Initialize & list tools.
	initResp := callMCP(t, srv, "initialize", 1, map[string]any{"protocolVersion": "2024-11-05"})
	if initResp.Result == nil {
		t.Fatalf("expected initialize result")
	}
	listResp := callMCP(t, srv, "tools/list", 2, nil)
	rawList, _ := json.Marshal(listResp.Result)
	if !strings.Contains(string(rawList), "substate_tx_simulate") || !strings.Contains(string(rawList), "substate_hcl_export") {
		t.Fatalf("expected agentic tools in tools/list, got: %s", string(rawList))
	}

	// 2. Introspect schema -> Begin -> Invalid Patch -> Valid Patch -> Simulate -> Commit -> Export HCL -> Rollback.
	env, isErr := callTool(t, srv, 3, "substate_schema_describe", map[string]any{"provider_key": "aws", "type_name": "aws_vpc"})
	if isErr || env["ok"] != true {
		t.Fatalf("schema_describe failed: %+v", env)
	}

	env, isErr = callTool(t, srv, 4, "substate_tx_begin", map[string]any{"agent_id": "mcp-agent", "description": "mcp vpc"})
	if isErr {
		t.Fatalf("tx_begin failed: %+v", env)
	}
	branch := env["data"].(map[string]any)["branch"].(map[string]any)
	txID := branch["tx_id"].(string)

	// Invalid hallucinated attribute MUST return isError=true with SCHEMA_VALIDATION_FAILED.
	envBad, isErrBad := callTool(t, srv, 5, "substate_tx_patch", map[string]any{
		"tx_id": txID, "op": "UPSERT", "node_id": "aws_vpc.mcp",
		"provider_key": "aws", "type_name": "aws_vpc",
		"config": map[string]any{"fake_attr": 123},
	})
	if !isErrBad || envBad["error"].(map[string]any)["error_code"] != "SCHEMA_VALIDATION_FAILED" {
		t.Fatalf("expected SCHEMA_VALIDATION_FAILED, got isErr=%v env=%+v", isErrBad, envBad)
	}

	// Valid patch.
	env, isErr = callTool(t, srv, 6, "substate_tx_patch", map[string]any{
		"tx_id": txID, "op": "UPSERT", "node_id": "aws_vpc.mcp",
		"provider_key": "aws", "type_name": "aws_vpc",
		"account_id": "111122223333", "region": "eu-north-1",
		"config": map[string]any{"cidr_block": "10.77.0.0/16"},
	})
	if isErr {
		t.Fatalf("valid patch failed: %+v", env)
	}

	// Simulate.
	env, isErr = callTool(t, srv, 7, "substate_tx_simulate", map[string]any{"tx_id": txID})
	if isErr {
		t.Fatalf("simulate failed: %+v", env)
	}
	digest := env["data"].(map[string]any)["plan_digest"].(string)

	// Commit.
	env, isErr = callTool(t, srv, 8, "substate_tx_commit", map[string]any{
		"tx_id": txID, "plan_digest": digest, "idempotency_key": "mcp-idem-1",
	})
	if isErr {
		t.Fatalf("commit failed: %+v", env)
	}
	runID := env["data"].(map[string]any)["run_id"].(string)

	// Export HCL2.
	env, isErr = callTool(t, srv, 9, "substate_hcl_export", map[string]any{})
	if isErr {
		t.Fatalf("hcl_export failed: %+v", env)
	}
	hclText := env["data"].(map[string]any)["hcl"].(string)
	if !strings.Contains(hclText, `resource "aws_vpc" "mcp"`) {
		t.Fatalf("unexpected exported HCL:\n%s", hclText)
	}

	// Rollback.
	env, isErr = callTool(t, srv, 10, "substate_tx_rollback", map[string]any{"run_id": runID, "agent_id": "mcp-agent"})
	if isErr {
		t.Fatalf("rollback failed: %+v", env)
	}
}
