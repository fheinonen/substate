package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/fheinonen/substate/v2/internal/blueprint"
	"github.com/fheinonen/substate/v2/internal/drift"
	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/projection"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Server serves substate v2 agentic primitives over stdio JSON-RPC 2.0 (MCP),
// keeping one warm tx.Engine and provider pool alive across the entire agent session.
type Server struct {
	Engine *tx.Engine
}

func NewServer(eng *tx.Engine) *Server {
	return &Server{Engine: eng}
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		// Notifications have nil ID and expect no response.
		if req.ID == nil && (req.Method == "notifications/initialized" || req.Method == "notifications/cancelled") {
			continue
		}
		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "substate-v2",
					"version": "2.0.0",
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolDefs()},
		}
	case "tools/call":
		var p toolCallParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}
		}
		data, err := s.dispatchTool(ctx, p.Name, p.Arguments)
		var env protocol.Envelope
		isErr := false
		if err != nil {
			env = protocol.Fail(err)
			isErr = true
		} else {
			env = protocol.OK(data)
		}
		b, _ := env.MarshalPretty()
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: toolCallResult{
				Content: []toolContent{{Type: "text", Text: string(b)}},
				IsError: isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) dispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, error) {
	if len(rawArgs) == 0 {
		rawArgs = []byte("{}")
	}
	switch name {
	case "substate_schema_list":
		var a struct {
			ProviderKey string `json:"provider_key"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Engine.ListTypes(ctx, a.ProviderKey)

	case "substate_schema_describe":
		var a struct {
			ProviderKey string `json:"provider_key"`
			TypeName    string `json:"type_name"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Engine.DescribeSchema(ctx, a.ProviderKey, a.TypeName)

	case "substate_schema_validate":
		var a struct {
			ProviderKey string         `json:"provider_key"`
			TypeName    string         `json:"type_name"`
			Config      map[string]any `json:"config"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Engine.ValidateConfig(ctx, a.ProviderKey, a.TypeName, a.Config)

	case "substate_query":
		var f store.NodeFilter
		if err := json.Unmarshal(rawArgs, &f); err != nil {
			return nil, err
		}
		return s.Engine.QueryNodes(ctx, f)

	case "substate_neighbors":
		var a struct {
			NodeID string `json:"node_id"`
			Depth  int    `json:"depth"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Engine.Neighbors(ctx, a.NodeID, a.Depth)

	case "substate_impact":
		var a struct {
			NodeIDs []string `json:"node_ids"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Engine.Impact(ctx, a.NodeIDs)

	case "substate_claim":
		var req tx.ClaimReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.ClaimSubgraph(ctx, req)

	case "substate_release_claim":
		var a struct {
			AgentID string   `json:"agent_id"`
			TxID    string   `json:"tx_id"`
			NodeIDs []string `json:"node_ids"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if err := s.Engine.ReleaseClaim(ctx, a.AgentID, a.TxID, a.NodeIDs); err != nil {
			return nil, err
		}
		return map[string]any{"released": true}, nil

	case "substate_annotate":
		var req tx.AnnotateReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.AnnotateNode(ctx, req)

	case "substate_policy_set":
		var pol store.AgentPolicy
		if err := json.Unmarshal(rawArgs, &pol); err != nil {
			return nil, err
		}
		return s.Engine.SetPolicy(ctx, &pol)

	case "substate_policy_list":
		return s.Engine.ListPolicies(ctx)

	case "substate_tx_begin":
		var req tx.BeginReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Begin(ctx, req)

	case "substate_tx_patch":
		var req tx.PatchReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Patch(ctx, req)

	case "substate_tx_simulate":
		var req tx.SimulateReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Simulate(ctx, req)

	case "substate_tx_approve":
		var req tx.ApproveReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Approve(ctx, req)

	case "substate_tx_commit":
		var req tx.CommitReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Commit(ctx, req)

	case "substate_tx_abort":
		var a struct {
			TxID    string `json:"tx_id"`
			AgentID string `json:"agent_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if err := s.Engine.Abort(ctx, a.TxID, a.AgentID); err != nil {
			return nil, err
		}
		return map[string]any{"aborted": true, "tx_id": a.TxID}, nil

	case "substate_tx_rollback":
		var req tx.RollbackReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Rollback(ctx, req)

	case "substate_tx_patch_where":
		var req tx.PatchWhereReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.PatchWhere(ctx, req)

	case "substate_tx_rebase":
		var req tx.RebaseReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return s.Engine.Rebase(ctx, req)

	case "substate_blueprint_register":
		var a struct {
			Spec      blueprint.Spec `json:"spec"`
			UpdatedBy string         `json:"updated_by"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return blueprint.Register(ctx, s.Engine, a.Spec, a.UpdatedBy)

	case "substate_blueprint_list":
		return blueprint.List(ctx, s.Engine)

	case "substate_blueprint_describe":
		var a struct {
			BlueprintID string `json:"blueprint_id"`
			Version     string `json:"version"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return blueprint.Describe(ctx, s.Engine, a.BlueprintID, a.Version)

	case "substate_blueprint_instances":
		var a struct {
			BlueprintID string `json:"blueprint_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return blueprint.ListInstances(ctx, s.Engine, a.BlueprintID)

	case "substate_blueprint_instantiate":
		var req blueprint.InstantiateReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return blueprint.Instantiate(ctx, s.Engine, req)

	case "substate_blueprint_reconfigure":
		var req blueprint.ReconfigureReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return blueprint.Reconfigure(ctx, s.Engine, req)

	case "substate_blueprint_upgrade":
		var req blueprint.UpgradeReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return blueprint.Upgrade(ctx, s.Engine, req)

	case "substate_blueprint_destroy":
		var req blueprint.DestroyReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return blueprint.Destroy(ctx, s.Engine, req)

	case "substate_drift_ingest":
		var req drift.IngestReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return drift.IngestEvent(ctx, s.Engine, req)

	case "substate_drift_list":
		var a struct {
			Status store.DriftTicketStatus `json:"status"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Engine.Store.ListDriftTickets(ctx, a.Status)

	case "substate_drift_resolve":
		var req drift.ResolveReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return drift.ResolveTicket(ctx, s.Engine, req)

	case "substate_hcl_import":
		var req projection.ImportReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return projection.ImportIntoBranch(ctx, s.Engine, req)

	case "substate_hcl_import_tfjson":
		var req projection.ImportTFJSONReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return projection.ImportEvaluatedTFJSON(ctx, s.Engine, req)

	case "substate_hcl_export":
		var req projection.ExportReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return projection.ExportHCL(ctx, s.Engine, req)

	case "substate_state_import_tfstate":
		var req projection.ImportTFStateReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return projection.ImportTFState(ctx, s.Engine, req)

	case "substate_state_export_tfstate":
		var req projection.ExportTFStateReq
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, err
		}
		return projection.ExportTFState(ctx, s.Engine, req)

	default:
		return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("unknown tool %q", name), false, "call tools/list to inspect valid tools", nil)
	}
}

func (s *Server) toolDefs() []toolDef {
	obj := func(props map[string]any, req ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props}
		if len(req) > 0 {
			m["required"] = req
		}
		return m
	}
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	strArr := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	num := func(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }
	boolean := func(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
	anyObj := func(desc string) map[string]any { return map[string]any{"type": "object", "description": desc} }

	_ = oracle.InvariantSpec{}
	return []toolDef{
		{Name: "substate_schema_list", Description: "List all resource types supported by a provider", InputSchema: obj(map[string]any{"provider_key": str("Provider key, e.g. aws")}, "provider_key")},
		{Name: "substate_schema_describe", Description: "Inspect live provider schema (required, optional, computed, sensitive, force_new) for a resource type", InputSchema: obj(map[string]any{"provider_key": str("Provider key"), "type_name": str("Resource type, e.g. aws_vpc")}, "provider_key", "type_name")},
		{Name: "substate_schema_validate", Description: "Validate a candidate resource config map against live provider schema before patching", InputSchema: obj(map[string]any{"provider_key": str("Provider key"), "type_name": str("Resource type"), "config": anyObj("Candidate resource attributes")}, "provider_key", "type_name", "config")},
		{Name: "substate_query", Description: "Query tracked infrastructure nodes with optional filters (sensitive values masked)", InputSchema: obj(map[string]any{"prefix": str("Node ID prefix"), "type_name": str("Resource type"), "provider_key": str("Provider key"), "account_id": str("Account ID"), "region": str("Region"), "status": str("Node status")})},
		{Name: "substate_neighbors", Description: "Return a bounded depth-N upstream/downstream subgraph slice around a node with institutional annotations and active claims", InputSchema: obj(map[string]any{"node_id": str("Center node ID"), "depth": num("BFS hop depth (default 1)")}, "node_id")},
		{Name: "substate_impact", Description: "Compute exact transitive downstream blast radius, affected types/accounts/regions, and pinned safety constraints", InputSchema: obj(map[string]any{"node_ids": strArr("Target node IDs")}, "node_ids")},
		{Name: "substate_claim", Description: "Acquire pre-edit advisory claims on a subgraph so concurrent agents coordinate before planning", InputSchema: obj(map[string]any{"agent_id": str("Calling agent ID"), "tx_id": str("Optional transaction ID"), "intent": str("Human-readable intent"), "node_ids": strArr("Node IDs to claim"), "ttl_sec": num("Claim TTL seconds")}, "agent_id", "node_ids")},
		{Name: "substate_release_claim", Description: "Release advisory subgraph claims held by an agent or transaction", InputSchema: obj(map[string]any{"agent_id": str("Agent ID"), "tx_id": str("Transaction ID"), "node_ids": strArr("Optional node IDs")})},
		{Name: "substate_annotate", Description: "Attach institutional memory, ownership, or pinned safety constraints (e.g. constraint=do_not_delete) to a node", InputSchema: obj(map[string]any{"node_id": str("Node ID"), "key": str("Annotation key"), "value": str("Annotation value"), "pinned": boolean("Pin as safety constraint"), "author": str("Author identity")}, "node_id", "key", "value")},
		{Name: "substate_policy_set", Description: "Upsert a non-overridable DB-enforced agent capability policy", InputSchema: obj(map[string]any{"policy_id": str("Policy ID"), "agent_pattern": str("Glob/prefix matching agent_id"), "allowed_node_prefixes": strArr("Allowed node prefixes"), "denied_node_prefixes": strArr("Denied node prefixes"), "protected_types": strArr("Protected resource types"), "max_mutations": num("Max mutations per tx"), "max_reversibility_auto": str("REVERSIBLE | DISRUPTIVE | IRREVERSIBLE"), "require_approval_tiers": strArr("Tiers requiring approval"), "deny_tiers": strArr("Denied tiers"), "enabled": boolean("Enable policy"), "updated_by": str("Operator ID")}, "agent_pattern")},
		{Name: "substate_policy_list", Description: "List all configured agent capability policies", InputSchema: obj(map[string]any{})},
		{Name: "substate_tx_begin", Description: "Open an isolated Copy-on-Write infrastructure transaction branch", InputSchema: obj(map[string]any{"agent_id": str("Calling agent ID"), "description": str("Change intent"), "claim_nodes": strArr("Optional nodes to claim"), "ttl_sec": num("Branch TTL seconds")}, "agent_id")},
		{Name: "substate_tx_patch", Description: "Apply a live-schema-validated typed patch (UPSERT, PATCH_ATTRS, DELETE) onto a CoW transaction branch", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "op": str("UPSERT | PATCH_ATTRS | DELETE"), "node_id": str("Node ID"), "provider_key": str("Provider key"), "type_name": str("Resource type"), "account_id": str("Account ID"), "region": str("Region"), "config": anyObj("Attributes map"), "remove_attrs": strArr("Attrs to remove"), "explicit_deps": strArr("Explicit dependency node IDs")}, "tx_id", "op", "node_id")},
		{Name: "substate_tx_patch_where", Description: "Set-oriented bulk attribute patch across all nodes matching a filter or downstream cone (replaces brittle for_each loops)", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "filter": anyObj("NodeFilter"), "downstream_of": str("Optional upstream node ID to scope to its transitive dependents"), "config": anyObj("Attributes to merge/set"), "remove_attrs": strArr("Attributes to remove"), "merge_maps": boolean("Deep-merge top-level map attrs like tags (default true)")}, "tx_id")},
		{Name: "substate_tx_rebase", Description: "Rebase a CoW branch onto the latest fencing head with 3-way attribute-level commutativity checks against concurrent commits", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "strategy": str("fail_on_conflict | ours"), "refresh_mode": str("none | auto | deps | all")}, "tx_id")},
		{Name: "substate_tx_simulate", Description: "Simulate a CoW branch in parallel DAG waves with scoped observer coverage, stale dependency-cone refresh, risk tiers, policy check, invariants, and deterministic plan_digest", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "refresh_mode": str("auto | all | deps | none"), "dep_max_age_sec": num("Upstream dependency staleness threshold seconds"), "target_nodes": strArr("Optional extra target nodes"), "invariants": map[string]any{"type": "array", "description": "Pre-commit invariant specs"}}, "tx_id")},
		{Name: "substate_tx_approve", Description: "Bind a human approval receipt to an exact (tx_id, plan_digest) pair", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "plan_digest": str("Exact plan_digest from tx.simulate"), "approver": str("Approver identity"), "reason": str("Approval justification")}, "tx_id", "plan_digest", "approver")},
		{Name: "substate_tx_commit", Description: "Commit a simulated branch with Stripe idempotency, fenced subgraph leases, non-overridable policy/approval enforcement, WAL, post-apply probes, and automatic rollback on probe failure", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "plan_digest": str("Exact plan_digest from tx.simulate"), "idempotency_key": str("Unique Stripe-style idempotency key"), "canary_count": num("Optional Wave 0 canary size"), "invariants": map[string]any{"type": "array", "description": "Pre-commit invariants"}, "probes": map[string]any{"type": "array", "description": "Post-apply convergence probes"}, "auto_rollback_on_oracle_failure": boolean("Automatically rollback on probe failure (default true)")}, "tx_id", "plan_digest", "idempotency_key")},
		{Name: "substate_tx_abort", Description: "Abort an uncommitted CoW branch and release its claims", InputSchema: obj(map[string]any{"tx_id": str("Transaction ID"), "agent_id": str("Agent ID")}, "tx_id")},
		{Name: "substate_tx_rollback", Description: "Roll back a committed run using fenced run_snapshots (guards against clobbering newer commits unless force=true)", InputSchema: obj(map[string]any{"run_id": str("Run ID returned by tx.commit"), "agent_id": str("Operator/agent ID"), "force": boolean("Override fencing conflict guard")}, "run_id")},
		{Name: "substate_blueprint_register", Description: "Register or update a versioned Typed Graph Blueprint (native or tfmodule-backed) in the GraphStore", InputSchema: obj(map[string]any{"spec": anyObj("Blueprint Spec"), "updated_by": str("Author")}, "spec")},
		{Name: "substate_blueprint_list", Description: "List all built-in and registered Typed Graph Blueprints", InputSchema: obj(map[string]any{})},
		{Name: "substate_blueprint_describe", Description: "Inspect a Blueprint's compact typed contract (params, validators, locked attrs, outputs, probes, tfmodule source)", InputSchema: obj(map[string]any{"blueprint_id": str("Blueprint ID"), "version": str("Optional version (defaults to latest)")}, "blueprint_id")},
		{Name: "substate_blueprint_instances", Description: "List all deployed Blueprint instances across the fleet with version compliance, outdated flag, and drift counts", InputSchema: obj(map[string]any{"blueprint_id": str("Optional blueprint ID filter")})},
		{Name: "substate_blueprint_instantiate", Description: "Expand a versioned native or tfmodule-backed Blueprint directly into schema-validated CoW patches, locked attr guards, outputs, and probes in one tool call", InputSchema: obj(map[string]any{"tx_id": str("Optional existing tx_id"), "agent_id": str("Agent ID"), "blueprint_id": str("Blueprint ID"), "version": str("Version, e.g. v1"), "instance": str("Optional instance label"), "params": anyObj("Typed parameter map")}, "blueprint_id", "version", "params")},
		{Name: "substate_blueprint_reconfigure", Description: "Update parameters on an existing Blueprint instance inside a CoW branch, preserving non-locked overrides via 3-way merge and pruning removed nodes", InputSchema: obj(map[string]any{"tx_id": str("Optional existing tx_id"), "agent_id": str("Agent ID"), "blueprint_id": str("Blueprint ID"), "instance": str("Instance name"), "version": str("Optional new version"), "param_patch": anyObj("Parameters to update")}, "blueprint_id", "instance", "param_patch")},
		{Name: "substate_blueprint_upgrade", Description: "Upgrade tracked instances of a blueprint from one version to another inside a single canary-ready CoW branch with 3-way override preservation", InputSchema: obj(map[string]any{"tx_id": str("Optional existing tx_id"), "agent_id": str("Agent ID"), "blueprint_id": str("Blueprint ID"), "from_version": str("Current deployed version"), "to_version": str("Target version"), "instances": strArr("Optional subset of instance names for staged rollouts")}, "blueprint_id", "from_version", "to_version")},
		{Name: "substate_blueprint_destroy", Description: "Stage full reverse-DAG deletion of a Blueprint instance inside a CoW branch with downstream blast-radius impact", InputSchema: obj(map[string]any{"tx_id": str("Optional existing tx_id"), "agent_id": str("Agent ID"), "blueprint_id": str("Blueprint ID"), "instance": str("Instance name")}, "blueprint_id", "instance")},
		{Name: "substate_drift_ingest", Description: "Ingest a CloudTrail/EventBridge event or node drift trigger, classify causality (SELF_ECHO/AWS_MANAGED/SECURITY_REGRESSION/HUMAN_BREAKGLASS), open dual pre-simulated REVERT & ADOPT CoW branches, and optionally auto-remediate reversible security regressions", InputSchema: obj(map[string]any{"node_id": str("Explicit node ID"), "actor_principal": str("IAM principal ARN"), "user_agent": str("AWS userAgent"), "event_name": str("CloudTrail eventName"), "event_time": num("Unix event time"), "cloudtrail_event": anyObj("Raw EventBridge/CloudTrail JSON event"), "auto_remediate_security": boolean("Auto-commit reversible security regressions (default true)")})},
		{Name: "substate_drift_list", Description: "List causal drift triage tickets and their pre-simulated REVERT/ADOPT CoW branch IDs", InputSchema: obj(map[string]any{"status": str("Optional filter: OPEN | AUTO_REMEDIATED | RESOLVED_REVERT | RESOLVED_ADOPT | DISMISSED")})},
		{Name: "substate_drift_resolve", Description: "Resolve an OPEN drift ticket in one call by committing its pre-simulated REVERT or ADOPT CoW branch (or dismissing it)", InputSchema: obj(map[string]any{"ticket_id": str("Drift ticket ID"), "choice": str("revert | adopt | dismiss"), "actor": str("Resolving agent/human"), "reason": str("Audit reason")}, "ticket_id", "choice")},
		{Name: "substate_hcl_import", Description: "Project .tf HCL2 files or inline HCL content into schema-validated patches on a CoW branch", InputSchema: obj(map[string]any{"tx_id": str("Optional existing branch"), "agent_id": str("Agent ID"), "path": str("Path to .tf file or directory"), "hcl_content": str("Inline HCL2 content"), "account_id": str("Account ID"), "region": str("Region"), "variables": anyObj("Variable overrides"), "node_prefix": str("Optional namespace prefix for multi-workspace isolation"), "prune_missing": boolean("Delete tracked nodes absent from HCL"), "prune_prefix": str("Optional prefix restricting which nodes prune_missing may delete")})},
		{Name: "substate_hcl_import_tfjson", Description: "Import evaluated `terraform show -json` / `tofu show -json` output (flattening nested modules, for_each, count, and restoring $ref edges from configuration) directly into schema-validated CoW patches", InputSchema: obj(map[string]any{"tx_id": str("Optional existing branch"), "agent_id": str("Agent ID"), "path": str("Path to show -json file"), "json_content": str("Inline show -json content"), "account_id": str("Account ID"), "region": str("Region"), "provider_key": str("Optional provider key override"), "node_prefix": str("Optional namespace prefix for multi-workspace isolation"), "prune_missing": boolean("Delete tracked nodes absent from JSON"), "prune_prefix": str("Optional prefix restricting which nodes prune_missing may delete")})},
		{Name: "substate_hcl_export", Description: "Deterministically export tracked GraphStore state to clean HCL2 with $ref traversals restored and sensitive values parameterized", InputSchema: obj(map[string]any{"output_path": str("Optional file path to write .tf output"), "filter": anyObj("Optional NodeFilter")})},
		{Name: "substate_state_import_tfstate", Description: "Onboard an existing live Terraform/OpenTofu v4 terraform.tfstate directly into GraphStore live_state, private_state, desired_config, and dependency edges with zero resource recreation", InputSchema: obj(map[string]any{"path": str("Path to terraform.tfstate v4 JSON file"), "state_json": str("Inline terraform.tfstate v4 JSON"), "account_id": str("Account ID"), "region": str("Region"), "provider_key": str("Optional provider key override"), "node_prefix": str("Optional namespace prefix for multi-workspace isolation"), "actor": str("Importing operator/agent ID")})},
		{Name: "substate_state_export_tfstate", Description: "Export GraphStore nodes atomically to a valid Terraform/OpenTofu v4 terraform.tfstate file as a lossless rollback escape hatch", InputSchema: obj(map[string]any{"output_path": str("File path to write terraform.tfstate atomically (mode 0600)"), "filter": anyObj("Optional NodeFilter"), "strip_prefix": str("Optional namespace prefix to strip from exported addresses"), "serial": num("Optional state serial"), "lineage": str("Optional state lineage UUID"), "terraform_version": str("Optional terraform_version field")})},
	}
}
