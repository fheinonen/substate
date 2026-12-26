package tx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/fheinonen/substate/v2/internal/graph"
	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/risk"
	"github.com/fheinonen/substate/v2/internal/store"
)

// Engine is the unified agent-native transactional control plane for substate v2.
type Engine struct {
	Store                   store.Store
	Providers               provider.Manager
	Now                     func() int64
	Parallelism             int
	LeaseTTLSec             int64
	IdemLockTTLSec          int64
	IdemRetentionTTLSec     int64
	DepMaxAgeSec            int64
	EventOnlyMaxAgeSec      int64
	ObserverHeartbeatTTLSec int64
	DefaultBranchTTLSec     int64

	eventsMu    sync.Mutex
	subscribers map[chan store.AuditEvent]struct{}
}

func NewEngine(s store.Store, pm provider.Manager) *Engine {
	return &Engine{
		Store:                   s,
		Providers:               pm,
		Now:                     func() int64 { return time.Now().Unix() },
		Parallelism:             8,
		LeaseTTLSec:             120,
		IdemLockTTLSec:          60,
		IdemRetentionTTLSec:     86400,
		DepMaxAgeSec:            300,
		EventOnlyMaxAgeSec:      86400,
		ObserverHeartbeatTTLSec: 600,
		DefaultBranchTTLSec:     3600,
	}
}

func (e *Engine) now() int64 {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now().Unix()
}

func (e *Engine) parallelism() int {
	if e.Parallelism <= 0 {
		return 8
	}
	return e.Parallelism
}

// --- Schema Introspection Primitives ---

func (e *Engine) ListTypes(ctx context.Context, providerKey string) ([]string, error) {
	return e.Providers.ListTypes(ctx, providerKey)
}

func (e *Engine) DescribeSchema(ctx context.Context, providerKey, typeName string) (*provider.ResourceSchema, error) {
	return e.Providers.DescribeSchema(ctx, providerKey, typeName)
}

func (e *Engine) ValidateConfig(ctx context.Context, providerKey, typeName string, cfg map[string]any) (*provider.ValidationResult, error) {
	return e.Providers.ValidateConfig(ctx, providerKey, typeName, cfg)
}

// --- Graph Query, Provenance, Claims & Policy Primitives ---

func (e *Engine) sensitiveAttrsFor(ctx context.Context, providerKey, typeName string) []string {
	if providerKey == "" || typeName == "" || e.Providers == nil {
		return nil
	}
	sc, err := e.Providers.DescribeSchema(ctx, providerKey, typeName)
	if err != nil || sc == nil {
		return nil
	}
	return sc.Sensitive
}

func (e *Engine) nodeToView(ctx context.Context, n *store.Node, annsByNode map[string][]store.NodeAnnotation, claimByNode map[string]store.SubgraphClaim) *graph.NodeView {
	if n == nil {
		return nil
	}
	sens := e.sensitiveAttrsFor(ctx, n.ProviderKey, n.TypeName)
	v := &graph.NodeView{
		NodeID:          n.NodeID,
		AccountID:       n.AccountID,
		Region:          n.Region,
		ProviderKey:     n.ProviderKey,
		ProviderVersion: n.ProviderVersion,
		TypeName:        n.TypeName,
		Status:          n.Status,
		FencingToken:    n.FencingToken,
		LastObservedAt:  n.LastObservedAt,
		DesiredConfig:   MaskMap(n.DesiredConfig, sens),
		LiveState:       MaskMap(n.LiveState, sens),
		Annotations:     annsByNode[n.NodeID],
	}
	if c, ok := claimByNode[n.NodeID]; ok {
		cc := c
		v.ActiveClaim = &cc
	}
	return v
}

func (e *Engine) QueryNodes(ctx context.Context, filter store.NodeFilter) ([]*graph.NodeView, error) {
	nodes, err := e.Store.ListNodes(ctx, filter)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.NodeID
	}
	anns, err := e.Store.ListAnnotations(ctx, ids)
	if err != nil {
		return nil, err
	}
	claims, err := e.Store.ListActiveClaims(ctx, ids, e.now())
	if err != nil {
		return nil, err
	}
	annsByNode := groupAnnotations(anns)
	claimByNode := indexClaims(claims)
	out := make([]*graph.NodeView, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, e.nodeToView(ctx, n, annsByNode, claimByNode))
	}
	return out, nil
}

func (e *Engine) Neighbors(ctx context.Context, nodeID string, depth int) (*graph.NeighborResult, error) {
	center, err := e.Store.GetNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if center == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("node %q not found", nodeID), false, "call graph.query to list valid node_ids", nil)
	}
	edges, err := e.Store.ListEdges(ctx)
	if err != nil {
		return nil, err
	}
	upIDs, downIDs, subEdges := graph.ComputeNeighborhood(nodeID, depth, edges)
	allIDs := make([]string, 0, 1+len(upIDs)+len(downIDs))
	allIDs = append(allIDs, nodeID)
	allIDs = append(allIDs, upIDs...)
	allIDs = append(allIDs, downIDs...)

	fetched, err := e.Store.GetNodesByIDs(ctx, allIDs)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*store.Node, len(fetched))
	for _, n := range fetched {
		byID[n.NodeID] = n
	}
	anns, err := e.Store.ListAnnotations(ctx, allIDs)
	if err != nil {
		return nil, err
	}
	claims, err := e.Store.ListActiveClaims(ctx, allIDs, e.now())
	if err != nil {
		return nil, err
	}
	annsByNode := groupAnnotations(anns)
	claimByNode := indexClaims(claims)

	if depth <= 0 {
		depth = 1
	}
	res := &graph.NeighborResult{
		Center:       e.nodeToView(ctx, center, annsByNode, claimByNode),
		Depth:        depth,
		Edges:        subEdges,
		Annotations:  anns,
		ActiveClaims: claims,
	}
	for _, id := range upIDs {
		if n := byID[id]; n != nil {
			res.Upstream = append(res.Upstream, e.nodeToView(ctx, n, annsByNode, claimByNode))
		}
	}
	for _, id := range downIDs {
		if n := byID[id]; n != nil {
			res.Downstream = append(res.Downstream, e.nodeToView(ctx, n, annsByNode, claimByNode))
		}
	}
	return res, nil
}

func (e *Engine) Impact(ctx context.Context, nodeIDs []string) (*graph.ImpactResult, error) {
	allNodes, err := e.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*store.Node, len(allNodes))
	for _, n := range allNodes {
		byID[n.NodeID] = n
	}
	edges, err := e.Store.ListEdges(ctx)
	if err != nil {
		return nil, err
	}
	anns, err := e.Store.ListAnnotations(ctx, nil)
	if err != nil {
		return nil, err
	}
	claims, err := e.Store.ListActiveClaims(ctx, nil, e.now())
	if err != nil {
		return nil, err
	}
	imp := graph.ComputeImpact(nodeIDs, byID, edges, anns, claims)
	return &imp, nil
}

type ClaimReq struct {
	AgentID string   `json:"agent_id"`
	TxID    string   `json:"tx_id,omitempty"`
	Intent  string   `json:"intent,omitempty"`
	NodeIDs []string `json:"node_ids"`
	TTLSec  int64    `json:"ttl_sec,omitempty"`
}

func (e *Engine) ClaimSubgraph(ctx context.Context, req ClaimReq) ([]store.SubgraphClaim, error) {
	if req.AgentID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "agent_id is required", false, "provide agent_id", nil)
	}
	if len(req.NodeIDs) == 0 {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "node_ids must not be empty", false, "provide at least one node_id to claim", nil)
	}
	ttl := req.TTLSec
	if ttl <= 0 {
		ttl = 300
	}
	now := e.now()
	acq, conflicts, err := e.Store.AcquireClaims(ctx, req.AgentID, req.TxID, req.Intent, req.NodeIDs, ttl, now)
	if err != nil {
		return nil, err
	}
	if len(conflicts) > 0 {
		var maxRetry int64 = 1
		for _, c := range conflicts {
			if r := c.ExpiresAt - now; r > maxRetry {
				maxRetry = r
			}
		}
		return nil, protocol.WithRetryAfter(protocol.NewError(
			protocol.ErrClaimConflict,
			fmt.Sprintf("subgraph claim conflict on %d node(s) held by another agent", len(conflicts)),
			true,
			"coordinate with the active claim holder or wait until claim expiry",
			map[string]any{"conflicts": conflicts},
		), maxRetry)
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:    "claim.acquire",
		Actor:   req.AgentID,
		TxID:    req.TxID,
		Summary: fmt.Sprintf("claimed %d node(s) (%s)", len(acq), req.Intent),
		Payload: map[string]any{"node_ids": req.NodeIDs, "intent": req.Intent, "ttl_sec": ttl},
	})
	return acq, nil
}

func (e *Engine) ReleaseClaim(ctx context.Context, agentID, txID string, nodeIDs []string) error {
	return e.Store.ReleaseClaims(ctx, agentID, txID, nodeIDs)
}

func (e *Engine) ListClaims(ctx context.Context, nodeIDs []string) ([]store.SubgraphClaim, error) {
	return e.Store.ListActiveClaims(ctx, nodeIDs, e.now())
}

type AnnotateReq struct {
	NodeID string `json:"node_id"`
	Key    string `json:"key"`
	Value  string `json:"value"`
	Pinned bool   `json:"pinned,omitempty"`
	Author string `json:"author,omitempty"`
}

func (e *Engine) AnnotateNode(ctx context.Context, req AnnotateReq) (*store.NodeAnnotation, error) {
	if req.NodeID == "" || req.Key == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "node_id and key are required", false, "provide node_id and key", nil)
	}
	now := e.now()
	ann := &store.NodeAnnotation{
		AnnotationID: "ann_" + uuid.NewString()[:8],
		NodeID:       req.NodeID,
		Key:          req.Key,
		Value:        req.Value,
		Pinned:       req.Pinned,
		Author:       req.Author,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := e.Store.UpsertAnnotation(ctx, ann); err != nil {
		return nil, err
	}
	return ann, nil
}

func (e *Engine) SetPolicy(ctx context.Context, pol *store.AgentPolicy) (*store.AgentPolicy, error) {
	if pol.PolicyID == "" {
		pol.PolicyID = "pol_" + uuid.NewString()[:8]
	}
	if pol.AgentPattern == "" {
		pol.AgentPattern = "*"
	}
	pol.UpdatedAt = e.now()
	if err := e.Store.UpsertPolicy(ctx, pol); err != nil {
		return nil, err
	}
	sev := "info"
	if pol.Enabled && len(pol.DenyTiers) > 0 {
		sev = "warn"
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "policy.updated",
		Severity: sev,
		Actor:    pol.UpdatedBy,
		Summary:  fmt.Sprintf("policy %s (pattern=%s enabled=%v deny=%v approval=%v)", pol.PolicyID, pol.AgentPattern, pol.Enabled, pol.DenyTiers, pol.RequireApprovalTiers),
		Payload: map[string]any{
			"policy_id":              pol.PolicyID,
			"agent_pattern":          pol.AgentPattern,
			"enabled":                pol.Enabled,
			"deny_tiers":             pol.DenyTiers,
			"require_approval_tiers": pol.RequireApprovalTiers,
			"max_mutations":          pol.MaxMutations,
		},
	})
	return pol, nil
}

func (e *Engine) ListPolicies(ctx context.Context) ([]store.AgentPolicy, error) {
	return e.Store.ListPolicies(ctx)
}

func (e *Engine) ListLocks(ctx context.Context) ([]store.Lease, error) {
	return e.Store.ListActiveLeases(ctx, e.now())
}

func (e *Engine) RecordObserverHeartbeat(ctx context.Context, hb *store.ObserverHeartbeat) error {
	if hb.LastHeartbeatAt == 0 {
		hb.LastHeartbeatAt = e.now()
	}
	return e.Store.UpsertObserverHeartbeat(ctx, hb)
}

// --- Copy-on-Write Infrastructure Transactions ---

type BeginReq struct {
	AgentID     string   `json:"agent_id"`
	Description string   `json:"description,omitempty"`
	ClaimNodes  []string `json:"claim_nodes,omitempty"`
	TTLSec      int64    `json:"ttl_sec,omitempty"`
}

type BeginResult struct {
	Branch       *store.TxBranch       `json:"branch"`
	ActiveClaims []store.SubgraphClaim `json:"active_claims,omitempty"`
	OtherClaims  []store.SubgraphClaim `json:"other_agent_claims,omitempty"`
}

func (e *Engine) Begin(ctx context.Context, req BeginReq) (*BeginResult, error) {
	if req.AgentID == "" {
		req.AgentID = "anonymous-agent"
	}
	now := e.now()
	ttl := req.TTLSec
	if ttl <= 0 {
		ttl = e.DefaultBranchTTLSec
	}
	baseTok, err := e.Store.MaxFencingToken(ctx)
	if err != nil {
		return nil, err
	}
	branch := &store.TxBranch{
		TxID:              "tx_" + uuid.NewString()[:12],
		AgentID:           req.AgentID,
		BaseSnapshotToken: baseTok,
		Status:            store.TxOpen,
		Description:       req.Description,
		CreatedAt:         now,
		UpdatedAt:         now,
		ExpiresAt:         now + ttl,
	}
	if err := e.Store.CreateTxBranch(ctx, branch); err != nil {
		return nil, err
	}
	res := &BeginResult{Branch: branch}
	if len(req.ClaimNodes) > 0 {
		acq, conflicts, err := e.Store.AcquireClaims(ctx, req.AgentID, branch.TxID, req.Description, req.ClaimNodes, ttl, now)
		if err != nil {
			return nil, err
		}
		res.ActiveClaims = acq
		res.OtherClaims = conflicts
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:    "tx.begin",
		Actor:   req.AgentID,
		TxID:    branch.TxID,
		Summary: fmt.Sprintf("opened CoW branch %s (%s)", branch.TxID, req.Description),
		Payload: map[string]any{"description": req.Description, "claim_nodes": req.ClaimNodes},
	})
	return res, nil
}

type PatchReq struct {
	TxID                     string            `json:"tx_id"`
	Op                       store.PatchOpType `json:"op"` // UPSERT | PATCH_ATTRS | DELETE
	NodeID                   string            `json:"node_id"`
	AccountID                string            `json:"account_id,omitempty"`
	Region                   string            `json:"region,omitempty"`
	ProviderKey              string            `json:"provider_key,omitempty"`
	ProviderVersion          string            `json:"provider_version,omitempty"`
	TypeName                 string            `json:"type_name,omitempty"`
	Config                   map[string]any    `json:"config,omitempty"`
	RemoveAttrs              []string          `json:"remove_attrs,omitempty"`
	ExplicitDeps             []string          `json:"explicit_deps,omitempty"`
	AllowBlueprintLockUpdate bool              `json:"-"` // internal-only: never settable from MCP/CLI JSON
}

type PatchResult struct {
	TxID            string         `json:"tx_id"`
	PatchSeq        int64          `json:"patch_seq"`
	NodeID          string         `json:"node_id"`
	Op              string         `json:"op"`
	ExtractedRefs   []store.Edge   `json:"extracted_refs,omitempty"`
	EffectiveConfig map[string]any `json:"effective_config,omitempty"`
}

func (e *Engine) Patch(ctx context.Context, req PatchReq) (*PatchResult, error) {
	if req.TxID == "" || req.NodeID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tx_id and node_id are required", false, "provide tx_id and node_id", nil)
	}
	branch, err := e.Store.GetTxBranch(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	if branch == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("transaction %q not found", req.TxID), false, "call tx.begin first", nil)
	}
	if branch.Status == store.TxCommitted || branch.Status == store.TxAborted {
		return nil, protocol.NewError(protocol.ErrTxStateInvalid, fmt.Sprintf("cannot patch transaction %s in status %s", req.TxID, branch.Status), false, "open a new transaction via tx.begin", nil)
	}

	op := req.Op
	if op == "" {
		op = store.PatchUpsert
	}

	// Compute current overlaid state for this node to validate schema before persisting the patch.
	overlay, _, err := e.buildBranchOverlay(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	cur := overlay[req.NodeID]

	pKey := req.ProviderKey
	tName := req.TypeName
	acct := req.AccountID
	reg := req.Region
	pVer := req.ProviderVersion
	if cur != nil {
		if pKey == "" {
			pKey = cur.ProviderKey
		}
		if tName == "" {
			tName = cur.TypeName
		}
		if acct == "" {
			acct = cur.AccountID
		}
		if reg == "" {
			reg = cur.Region
		}
		if pVer == "" {
			pVer = cur.ProviderVersion
		}
	}

	var effCfg map[string]any
	var extractedRefs []store.Edge

	switch op {
	case store.PatchDelete:
		if cur == nil {
			return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("cannot delete unknown node %q", req.NodeID), false, "check node_id via graph.query", nil)
		}
	case store.PatchUpsert, store.PatchAttrs, store.PatchImportNode:
		if pKey == "" || tName == "" {
			return nil, protocol.NewError(protocol.ErrInvalidArgument, "provider_key and type_name are required for new nodes", false, "specify provider_key and type_name", nil)
		}
		if op == store.PatchAttrs {
			if cur == nil {
				return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("cannot PATCH_ATTRS on non-existent node %q; use UPSERT", req.NodeID), false, "use op=UPSERT to create new resources", nil)
			}
			effCfg = provider.DeepCloneMap(cur.DesiredConfig)
			if effCfg == nil {
				effCfg = map[string]any{}
			}
			for k, v := range req.Config {
				effCfg[k] = v
			}
			for _, rem := range req.RemoveAttrs {
				delete(effCfg, rem)
			}
		} else {
			effCfg = provider.DeepCloneMap(req.Config)
			if effCfg == nil {
				effCfg = map[string]any{}
			}
		}

		// Enforce blueprint-locked attributes (pinned `lock:<attr>` annotations cannot be mutated by agents).
		if !req.AllowBlueprintLockUpdate && cur != nil {
			if anns, aerr := e.Store.ListAnnotations(ctx, []string{req.NodeID}); aerr == nil {
				for _, ann := range anns {
					if !ann.Pinned || !strings.HasPrefix(ann.Key, "lock:") {
						continue
					}
					lockedAttr := strings.TrimPrefix(ann.Key, "lock:")
					if !jsonEqual(cur.DesiredConfig[lockedAttr], effCfg[lockedAttr]) {
						return nil, protocol.NewError(
							protocol.ErrPolicyBlocked,
							fmt.Sprintf("attribute %q on %s is locked by blueprint (%s)", lockedAttr, req.NodeID, ann.Value),
							false,
							"patch only non-locked attributes or upgrade/reconfigure the owning blueprint",
							map[string]any{"node_id": req.NodeID, "locked_attr": lockedAttr, "locked_by": ann.Value},
						)
					}
				}
			}
		}

		// Live provider schema validation before recording patch!
		valRes, err := e.Providers.ValidateConfig(ctx, pKey, tName, effCfg)
		if err != nil {
			return nil, protocol.NewError(protocol.ErrSchemaValidation, err.Error(), false, fmt.Sprintf("check schema.list(%q) and schema.describe(%q, %q)", pKey, pKey, tName), nil)
		}
		if valRes != nil && !valRes.Valid {
			return nil, protocol.NewError(
				protocol.ErrSchemaValidation,
				fmt.Sprintf("schema validation failed for %s (%s): %d issue(s)", req.NodeID, tName, len(valRes.Issues)),
				false,
				fmt.Sprintf("fix the listed attributes using schema.describe(%q, %q) and retry tx.patch", pKey, tName),
				map[string]any{"node_id": req.NodeID, "type_name": tName, "issues": valRes.Issues},
			)
		}
		extractedRefs = graph.ExtractRefs(req.NodeID, effCfg, req.ExplicitDeps)
	default:
		return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("unsupported patch op %q", op), false, "use UPSERT, PATCH_ATTRS, or DELETE", nil)
	}

	patch := &store.TxPatch{
		TxID:            req.TxID,
		Op:              op,
		NodeID:          req.NodeID,
		AccountID:       acct,
		Region:          reg,
		ProviderKey:     pKey,
		ProviderVersion: pVer,
		TypeName:        tName,
		ConfigPatch:     req.Config,
		RemoveAttrs:     req.RemoveAttrs,
		ExplicitDeps:    req.ExplicitDeps,
		CreatedAt:       e.now(),
	}
	if err := e.Store.AppendTxPatch(ctx, patch); err != nil {
		return nil, err
	}

	// Any new patch invalidates a previous simulation / approval digest!
	branch.Status = store.TxOpen
	branch.PlanDigest = ""
	branch.UpdatedAt = e.now()
	if err := e.Store.UpdateTxBranch(ctx, branch); err != nil {
		return nil, err
	}

	sens := e.sensitiveAttrsFor(ctx, pKey, tName)
	maskedCfg := MaskMap(effCfg, sens)
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:    "tx.patch",
		Actor:   branch.AgentID,
		TxID:    req.TxID,
		NodeID:  req.NodeID,
		Summary: fmt.Sprintf("%s %s (%s) on branch %s", op, req.NodeID, tName, req.TxID),
		Payload: map[string]any{"op": string(op), "type_name": tName, "patch_seq": patch.Seq},
	})
	return &PatchResult{
		TxID:            req.TxID,
		PatchSeq:        patch.Seq,
		NodeID:          req.NodeID,
		Op:              string(op),
		ExtractedRefs:   extractedRefs,
		EffectiveConfig: maskedCfg,
	}, nil
}

type SimulateReq struct {
	TxID         string                 `json:"tx_id"`
	RefreshMode  string                 `json:"refresh_mode,omitempty"` // auto | all | deps | none
	DepMaxAgeSec int64                  `json:"dep_max_age_sec,omitempty"`
	TargetNodes  []string               `json:"target_nodes,omitempty"`
	Invariants   []oracle.InvariantSpec `json:"invariants,omitempty"`
}

type PlannedAction struct {
	NodeID          string          `json:"node_id"`
	ProviderKey     string          `json:"provider_key"`
	TypeName        string          `json:"type_name"`
	AccountID       string          `json:"account_id,omitempty"`
	Region          string          `json:"region,omitempty"`
	Action          string          `json:"action"` // NOOP | CREATE | UPDATE | DELETE | REPLACE
	Wave            int             `json:"wave"`
	Refreshed       bool            `json:"refreshed,omitempty"`
	RefreshReason   string          `json:"refresh_reason,omitempty"`
	Diffs           []AttrDiff      `json:"diffs,omitempty"`
	DiffText        string          `json:"diff_text,omitempty"`
	RequiresReplace []string        `json:"requires_replace,omitempty"`
	Risk            risk.ActionRisk `json:"risk"`
	PlannedState    map[string]any  `json:"planned_state,omitempty"` // sensitive-masked
	// Unmasked internal fields (not serialized in JSON responses!)
	rawDesired        map[string]any
	rawPrior          map[string]any
	rawPlanned        map[string]any
	rawPrivate        []byte
	rawIdentity       map[string]any
	priorFencingToken int64
	schemaVer         int64
	sensAttrs         []string
}

type SimulationResult struct {
	TxID             string                `json:"tx_id"`
	AgentID          string                `json:"agent_id"`
	PlanDigest       string                `json:"plan_digest"`
	Actions          []PlannedAction       `json:"actions"`
	RefreshedNodes   []string              `json:"refreshed_nodes,omitempty"`
	UpstreamDrift    []string              `json:"upstream_drift_detected,omitempty"`
	Waves            [][]string            `json:"waves,omitempty"`
	Impact           graph.ImpactResult    `json:"impact"`
	Policy           risk.PolicyDecision   `json:"policy"`
	Invariants       oracle.Report         `json:"invariants"`
	OtherAgentClaims []store.SubgraphClaim `json:"other_agent_claims,omitempty"`
	Summary          map[string]int        `json:"summary"`
}

func (e *Engine) Simulate(ctx context.Context, req SimulateReq) (*SimulationResult, error) {
	if req.TxID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tx_id is required", false, "provide tx_id", nil)
	}
	branch, err := e.Store.GetTxBranch(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	if branch == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("transaction %q not found", req.TxID), false, "call tx.begin first", nil)
	}
	if branch.Status == store.TxCommitted || branch.Status == store.TxAborted {
		return nil, protocol.NewError(protocol.ErrTxStateInvalid, fmt.Sprintf("cannot simulate transaction %s in status %s", req.TxID, branch.Status), false, "open a new transaction via tx.begin", nil)
	}

	sim, _, err := e.simulateInternal(ctx, branch, req)
	if err != nil {
		return nil, err
	}

	// Persist rich sensitive-masked simulation preview on tx_branch so live UI renders exact diffs & risk!
	type previewAction struct {
		NodeID          string     `json:"node_id"`
		TypeName        string     `json:"type_name"`
		Action          string     `json:"action"`
		RiskTier        string     `json:"risk_tier"`
		RequiresReplace []string   `json:"requires_replace,omitempty"`
		DiffText        string     `json:"diff_text,omitempty"`
		Diffs           []AttrDiff `json:"diffs,omitempty"`
	}
	previews := make([]previewAction, 0, len(sim.Actions))
	for _, a := range sim.Actions {
		if a.Action == "NOOP" {
			continue
		}
		previews = append(previews, previewAction{
			NodeID:          a.NodeID,
			TypeName:        a.TypeName,
			Action:          a.Action,
			RiskTier:        string(a.Risk.Tier),
			RequiresReplace: a.RequiresReplace,
			DiffText:        a.DiffText,
			Diffs:           a.Diffs,
		})
	}
	summaryBytes, _ := json.Marshal(map[string]any{
		"summary":           sim.Summary,
		"max_tier":          sim.Policy.MaxTier,
		"allowed":           sim.Policy.Allowed,
		"approval_required": sim.Policy.ApprovalRequired,
		"approval_reasons":  sim.Policy.ApprovalReasons,
		"denied_reasons":    sim.Policy.DeniedReasons,
		"impact_affected":   sim.Impact.TotalAffected,
		"actions":           previews,
	})
	branch.PlanDigest = sim.PlanDigest
	branch.PlanSummaryJSON = string(summaryBytes)
	branch.Status = store.TxSimulated
	branch.UpdatedAt = e.now()
	if err := e.Store.UpdateTxBranch(ctx, branch); err != nil {
		return nil, err
	}
	sev := "info"
	if !sim.Policy.Allowed {
		sev = "critical"
	} else if sim.Policy.ApprovalRequired || sim.Policy.MaxTier == risk.TierIrreversible {
		sev = "warn"
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "tx.simulate",
		Severity: sev,
		Actor:    branch.AgentID,
		TxID:     branch.TxID,
		RiskTier: string(sim.Policy.MaxTier),
		Summary:  fmt.Sprintf("simulated %s (+%d ~%d -%d ±%d) tier=%s approval_required=%v", branch.TxID, sim.Summary["CREATE"], sim.Summary["UPDATE"], sim.Summary["DELETE"], sim.Summary["REPLACE"], sim.Policy.MaxTier, sim.Policy.ApprovalRequired),
		Payload: map[string]any{
			"plan_digest":       sim.PlanDigest,
			"summary":           sim.Summary,
			"approval_required": sim.Policy.ApprovalRequired,
			"actions":           previews,
		},
	})
	return sim, nil
}

func (e *Engine) simulateInternal(ctx context.Context, branch *store.TxBranch, req SimulateReq) (*SimulationResult, map[string]*overlayNode, error) {
	overlay, touchedSet, err := e.buildBranchOverlay(ctx, branch.TxID)
	if err != nil {
		return nil, nil, err
	}

	// Build overlaid edges across all non-deleted nodes.
	var overlaidEdges []store.Edge
	for _, on := range overlay {
		if on.Deleted {
			continue
		}
		overlaidEdges = append(overlaidEdges, on.Edges...)
	}

	// Determine scope: touched nodes + explicit targets + direct/transitive downstream dependents of touched nodes.
	mutatedIDs := make([]string, 0, len(touchedSet))
	for id := range touchedSet {
		mutatedIDs = append(mutatedIDs, id)
	}
	for _, id := range req.TargetNodes {
		if !touchedSet[id] {
			mutatedIDs = append(mutatedIDs, id)
		}
	}
	sort.Strings(mutatedIDs)

	downstreamOfTouched := graph.TransitiveDownstream(mutatedIDs, overlaidEdges)
	upstreamCone := graph.TransitiveUpstream(mutatedIDs, overlaidEdges)

	scopeSet := make(map[string]bool)
	for _, id := range mutatedIDs {
		scopeSet[id] = true
	}
	for _, id := range downstreamOfTouched {
		if on := overlay[id]; on != nil && !on.Deleted {
			scopeSet[id] = true
		}
	}
	scopeIDs := make([]string, 0, len(scopeSet))
	for id := range scopeSet {
		scopeIDs = append(scopeIDs, id)
	}
	sort.Strings(scopeIDs)

	// 1. Scoped Observer Coverage & Dependency-Cone Refresh!
	refreshMode := strings.ToLower(strings.TrimSpace(req.RefreshMode))
	if refreshMode == "" {
		refreshMode = "auto"
	}
	depMaxAge := req.DepMaxAgeSec
	if depMaxAge <= 0 {
		depMaxAge = e.DepMaxAgeSec
	}
	heartbeats, err := e.Store.ListObserverHeartbeats(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := e.now()

	upstreamSet := toStringSet(upstreamCone)
	refreshTargets := make(map[string]string) // node_id -> reason
	checkRefresh := func(nid string) {
		on := overlay[nid]
		if on == nil || on.Persisted == nil || on.Persisted.LiveState == nil {
			return
		}
		switch refreshMode {
		case "none":
			return
		case "all":
			refreshTargets[nid] = "refresh_mode=all"
		case "deps":
			if upstreamSet[nid] || touchedSet[nid] {
				refreshTargets[nid] = "refresh_mode=deps"
			}
		default: // "auto"
			if on.Persisted.Status == store.StatusDrifted {
				refreshTargets[nid] = "node_marked_drifted"
				return
			}
			covered, eventOnly := e.observerCoversNode(on.Persisted, heartbeats, now)
			if !covered {
				refreshTargets[nid] = "no_healthy_scoped_observer"
				return
			}
			age := now - on.Persisted.LastObservedAt
			if eventOnly && age > e.EventOnlyMaxAgeSec {
				refreshTargets[nid] = "event_only_observer_24h_max_age_exceeded"
				return
			}
			if upstreamSet[nid] && age > depMaxAge {
				refreshTargets[nid] = fmt.Sprintf("stale_upstream_dependency_cone(age=%ds>%ds)", age, depMaxAge)
				return
			}
		}
	}
	for _, id := range upstreamCone {
		checkRefresh(id)
	}
	for _, id := range scopeIDs {
		checkRefresh(id)
	}

	var refreshedNodes []string
	var upstreamDrift []string
	if len(refreshTargets) > 0 {
		refreshIDs := make([]string, 0, len(refreshTargets))
		for id := range refreshTargets {
			refreshIDs = append(refreshIDs, id)
		}
		sort.Strings(refreshIDs)

		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, e.parallelism())
		var firstErr error
		for _, id := range refreshIDs {
			nid := id
			on := overlay[nid]
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				resp, rerr := e.Providers.Read(ctx, provider.ReadRequest{
					ProviderKey:     on.ProviderKey,
					TypeName:        on.TypeName,
					CurrentState:    on.Persisted.LiveState,
					Private:         on.Persisted.PrivateState,
					CurrentIdentity: on.Persisted.Identity,
				})
				mu.Lock()
				defer mu.Unlock()
				if rerr != nil {
					if firstErr == nil {
						firstErr = rerr
					}
					return
				}
				if hasErr, d := provider.HasErrorDiag(resp.Diagnostics); hasErr {
					if firstErr == nil {
						firstErr = protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("refresh %s failed: %s", nid, d.Summary), true, "inspect provider diagnostics", d)
					}
					return
				}
				refreshedNodes = append(refreshedNodes, nid)
				if !reflectDeepEqualMap(on.Persisted.LiveState, resp.NewState) {
					if upstreamSet[nid] {
						upstreamDrift = append(upstreamDrift, nid)
					}
				}
				// Update live state in virtual overlay (and safely update observed timestamp if not IN_FLIGHT).
				on.EffectiveLive = resp.NewState
				on.EffectivePrivate = resp.Private
				if resp.NewIdentity != nil {
					on.EffectiveIdentity = resp.NewIdentity
				}
				newStatus := store.StatusClean
				if resp.NewState == nil {
					newStatus = store.StatusDrifted
				} else if !reflectDeepEqualMap(on.Persisted.LiveState, resp.NewState) {
					newStatus = store.StatusDrifted
				}
				_ = e.Store.MarkNodeObserved(ctx, nid, resp.NewState, resp.Private, resp.NewIdentity, newStatus, now)
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return nil, nil, firstErr
		}
		sort.Strings(refreshedNodes)
		sort.Strings(upstreamDrift)
		// If any upstream dependency drifted or was deleted out-of-band, include it in scope so the plan surfaces it!
		for _, uid := range upstreamDrift {
			if !scopeSet[uid] {
				scopeSet[uid] = true
				scopeIDs = append(scopeIDs, uid)
			}
		}
		sort.Strings(scopeIDs)
	}

	// 2. Compute Parallel DAG Waves for planning!
	waves, err := graph.ComputeWaves(scopeIDs, overlaidEdges)
	if err != nil {
		return nil, nil, err
	}

	// Preload annotations & active claims for risk classification and conflict awareness.
	allAnns, err := e.Store.ListAnnotations(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	annsByNode := groupAnnotations(allAnns)

	activeClaims, err := e.Store.ListActiveClaims(ctx, scopeIDs, now)
	if err != nil {
		return nil, nil, err
	}
	var otherClaims []store.SubgraphClaim
	for _, c := range activeClaims {
		if c.AgentID != branch.AgentID {
			otherClaims = append(otherClaims, c)
		}
	}

	// 3. Wave-by-wave parallel planning with $ref resolution.
	plannedStates := make(map[string]map[string]any, len(overlay))
	for id, on := range overlay {
		if on.EffectiveLive != nil {
			plannedStates[id] = on.EffectiveLive
		}
	}

	actionsByID := make(map[string]PlannedAction, len(scopeIDs))
	var planMu sync.Mutex
	for waveIdx, wave := range waves {
		var wg sync.WaitGroup
		sem := make(chan struct{}, e.parallelism())
		var waveErr error
		for _, id := range wave {
			nid := id
			on := overlay[nid]
			if on == nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				planMu.Lock()
				var resolvedCfg map[string]any
				if !on.Deleted {
					resolvedCfg = resolveRefs(on.DesiredConfig, plannedStates)
				}
				planMu.Unlock()

				priorLive := on.EffectiveLive
				var planResp *provider.PlanResponse
				var perr error
				if on.Deleted {
					if priorLive == nil {
						// Deleting a node that does not exist live -> NOOP.
						planResp = &provider.PlanResponse{}
					} else {
						planResp, perr = e.Providers.Plan(ctx, provider.PlanRequest{
							ProviderKey:   on.ProviderKey,
							TypeName:      on.TypeName,
							PriorState:    priorLive,
							Config:        nil,
							PriorPrivate:  on.EffectivePrivate,
							PriorIdentity: on.EffectiveIdentity,
						})
					}
				} else {
					planResp, perr = e.Providers.Plan(ctx, provider.PlanRequest{
						ProviderKey:   on.ProviderKey,
						TypeName:      on.TypeName,
						PriorState:    priorLive,
						Config:        resolvedCfg,
						PriorPrivate:  on.EffectivePrivate,
						PriorIdentity: on.EffectiveIdentity,
					})
				}
				planMu.Lock()
				defer planMu.Unlock()
				if perr != nil {
					if waveErr == nil {
						waveErr = perr
					}
					return
				}
				if hasErr, d := provider.HasErrorDiag(planResp.Diagnostics); hasErr {
					if waveErr == nil {
						waveErr = protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("plan %s failed: %s", nid, d.Summary), false, "adjust patch config and re-simulate", d)
					}
					return
				}

				sens := unionStrings(planResp.SensitiveAttrs, e.sensitiveAttrsFor(ctx, on.ProviderKey, on.TypeName))
				diffs, changedAttrs, diffText := ComputeDiff(priorLive, planResp.PlannedState, planResp.RequiresReplace, sens)

				action := "NOOP"
				switch {
				case on.Deleted && priorLive != nil:
					action = "DELETE"
				case !on.Deleted && priorLive == nil:
					action = "CREATE"
				case !on.Deleted && len(planResp.RequiresReplace) > 0:
					action = "REPLACE"
				case !on.Deleted && len(diffs) > 0:
					action = "UPDATE"
				}

				reqReplace := append([]string(nil), planResp.RequiresReplace...)
				sort.Strings(reqReplace)
				var priorTok int64
				if on.Persisted != nil {
					priorTok = on.Persisted.FencingToken
				}

				ar := risk.ClassifyAction(nid, on.TypeName, action, reqReplace, changedAttrs, annsByNode[nid])
				pa := PlannedAction{
					NodeID:            nid,
					ProviderKey:       on.ProviderKey,
					TypeName:          on.TypeName,
					AccountID:         on.AccountID,
					Region:            on.Region,
					Action:            action,
					Wave:              waveIdx,
					Refreshed:         refreshTargets[nid] != "",
					RefreshReason:     refreshTargets[nid],
					Diffs:             diffs,
					DiffText:          diffText,
					RequiresReplace:   reqReplace,
					Risk:              ar,
					PlannedState:      MaskMap(planResp.PlannedState, sens),
					rawDesired:        on.DesiredConfig,
					rawPrior:          priorLive,
					rawPlanned:        planResp.PlannedState,
					rawPrivate:        planResp.PlannedPrivate,
					rawIdentity:       planResp.PlannedIdentity,
					priorFencingToken: priorTok,
					schemaVer:         planResp.SchemaVersion,
					sensAttrs:         sens,
				}
				actionsByID[nid] = pa
				if on.Deleted {
					delete(plannedStates, nid)
				} else if planResp.PlannedState != nil {
					plannedStates[nid] = planResp.PlannedState
				}
			}()
		}
		wg.Wait()
		if waveErr != nil {
			return nil, nil, waveErr
		}
	}

	// Assemble sorted actions + summary + risk list + oracle views.
	actions := make([]PlannedAction, 0, len(scopeIDs))
	actionRisks := make([]risk.ActionRisk, 0, len(scopeIDs))
	summary := map[string]int{"CREATE": 0, "UPDATE": 0, "DELETE": 0, "REPLACE": 0, "NOOP": 0}
	oracleViews := make(map[string]oracle.PlannedNodeView, len(overlay))

	// Include unchanged nodes in oracle views so global invariants see the full graph!
	for id, on := range overlay {
		if on.Deleted {
			continue
		}
		oracleViews[id] = oracle.PlannedNodeView{
			NodeID:       id,
			ProviderKey:  on.ProviderKey,
			TypeName:     on.TypeName,
			Action:       "NOOP",
			PlannedState: on.EffectiveLive,
		}
	}
	for _, id := range scopeIDs {
		pa := actionsByID[id]
		actions = append(actions, pa)
		actionRisks = append(actionRisks, pa.Risk)
		summary[pa.Action]++
		oracleViews[id] = oracle.PlannedNodeView{
			NodeID:       id,
			ProviderKey:  pa.ProviderKey,
			TypeName:     pa.TypeName,
			Action:       pa.Action,
			PlannedState: pa.rawPlanned,
			Private:      pa.rawPrivate,
			Identity:     pa.rawIdentity,
		}
	}

	// 4. Compute exact downstream blast-radius impact.
	nodesForImpact := make(map[string]*store.Node, len(overlay))
	for id, on := range overlay {
		nodesForImpact[id] = &store.Node{
			NodeID:      on.NodeID,
			AccountID:   on.AccountID,
			Region:      on.Region,
			ProviderKey: on.ProviderKey,
			TypeName:    on.TypeName,
		}
	}
	mutatingTargets := make([]string, 0)
	for _, pa := range actions {
		if pa.Action != "NOOP" {
			mutatingTargets = append(mutatingTargets, pa.NodeID)
		}
	}
	impact := graph.ComputeImpact(mutatingTargets, nodesForImpact, overlaidEdges, allAnns, activeClaims)

	// 5. Evaluate non-overridable DB AgentPolicies.
	policies, err := e.Store.ListPolicies(ctx)
	if err != nil {
		return nil, nil, err
	}
	polDec := risk.EvaluatePolicies(branch.AgentID, actionRisks, policies)

	// 6. Evaluate pre-commit invariants.
	invReport := oracle.EvaluateInvariants(req.Invariants, oracleViews)

	// 7. Compute deterministic PlanDigest bound to the exact actions & planned states.
	planDigest := computePlanDigest(branch.TxID, actions)

	return &SimulationResult{
		TxID:             branch.TxID,
		AgentID:          branch.AgentID,
		PlanDigest:       planDigest,
		Actions:          actions,
		RefreshedNodes:   refreshedNodes,
		UpstreamDrift:    upstreamDrift,
		Waves:            waves,
		Impact:           impact,
		Policy:           polDec,
		Invariants:       invReport,
		OtherAgentClaims: otherClaims,
		Summary:          summary,
	}, overlay, nil
}

type ApproveReq struct {
	TxID       string `json:"tx_id"`
	PlanDigest string `json:"plan_digest"`
	Approver   string `json:"approver"`
	Reason     string `json:"reason,omitempty"`
	TTLSec     int64  `json:"ttl_sec,omitempty"`
}

func (e *Engine) Approve(ctx context.Context, req ApproveReq) (*store.TxApproval, error) {
	if req.TxID == "" || req.PlanDigest == "" || req.Approver == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tx_id, plan_digest, and approver are required", false, "provide tx_id, plan_digest, and approver", nil)
	}
	branch, err := e.Store.GetTxBranch(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	if branch == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("transaction %q not found", req.TxID), false, "verify tx_id", nil)
	}
	if branch.PlanDigest == "" || branch.PlanDigest != req.PlanDigest {
		return nil, protocol.NewError(
			protocol.ErrPlanDigestMismatch,
			fmt.Sprintf("approval plan_digest %q does not match current simulated plan %q", req.PlanDigest, branch.PlanDigest),
			false,
			"re-run tx.simulate and approve the latest plan_digest",
			map[string]any{"expected_digest": branch.PlanDigest, "provided_digest": req.PlanDigest},
		)
	}
	now := e.now()
	ttl := req.TTLSec
	if ttl <= 0 {
		ttl = 3600
	}
	app := &store.TxApproval{
		ApprovalID: "app_" + uuid.NewString()[:10],
		TxID:       req.TxID,
		PlanDigest: req.PlanDigest,
		Approver:   req.Approver,
		Reason:     req.Reason,
		ApprovedAt: now,
		ExpiresAt:  now + ttl,
	}
	if err := e.Store.RecordApproval(ctx, app); err != nil {
		return nil, err
	}
	branch.Status = store.TxApproved
	branch.UpdatedAt = now
	if err := e.Store.UpdateTxBranch(ctx, branch); err != nil {
		return nil, err
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "tx.approve",
		Severity: "success",
		Actor:    req.Approver,
		TxID:     req.TxID,
		Summary:  fmt.Sprintf("approved %s (digest %s) by %s: %s", req.TxID, shortDigest(req.PlanDigest), req.Approver, req.Reason),
		Payload:  map[string]any{"plan_digest": req.PlanDigest, "reason": req.Reason},
	})
	return app, nil
}

type CommitReq struct {
	TxID                        string                 `json:"tx_id"`
	PlanDigest                  string                 `json:"plan_digest"`
	IdempotencyKey              string                 `json:"idempotency_key"`
	CanaryCount                 int                    `json:"canary_count,omitempty"`
	Invariants                  []oracle.InvariantSpec `json:"invariants,omitempty"`
	Probes                      []oracle.ProbeSpec     `json:"probes,omitempty"`
	AutoRollbackOnOracleFailure *bool                  `json:"auto_rollback_on_oracle_failure,omitempty"`
}

type CommittedNode struct {
	NodeID       string         `json:"node_id"`
	Action       string         `json:"action"`
	FencingToken int64          `json:"fencing_token"`
	LiveState    map[string]any `json:"live_state,omitempty"` // sensitive-masked
}

type CommitResult struct {
	RunID        string          `json:"run_id"`
	TxID         string          `json:"tx_id"`
	PlanDigest   string          `json:"plan_digest"`
	Replayed     bool            `json:"replayed,omitempty"`
	Applied      []CommittedNode `json:"applied"`
	OracleReport *oracle.Report  `json:"oracle_report,omitempty"`
	Summary      map[string]int  `json:"summary"`
}

func (e *Engine) Commit(ctx context.Context, req CommitReq) (*CommitResult, error) {
	if req.TxID == "" || req.PlanDigest == "" || req.IdempotencyKey == "" {
		return nil, protocol.NewError(
			protocol.ErrInvalidArgument,
			"tx_id, plan_digest, and idempotency_key are all required for tx.commit",
			false,
			"pass the plan_digest from tx.simulate and a unique idempotency_key",
			nil,
		)
	}

	branch, err := e.Store.GetTxBranch(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	if branch == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("transaction %q not found", req.TxID), false, "call tx.begin first", nil)
	}

	// 1. Stripe-style Idempotency Gate (before acquiring cloud locks or mutating anything).
	runID := "run_" + uuid.NewString()[:12]
	reqHash := sha256Hex(fmt.Sprintf("%s|%s|%s", req.TxID, req.PlanDigest, branch.AgentID))
	now := e.now()
	idemRes, err := e.Store.BeginIdempotencyKey(ctx, req.IdempotencyKey, reqHash, runID, e.IdemLockTTLSec, now)
	if err != nil {
		return nil, err
	}
	switch idemRes.Outcome {
	case store.IdemOutcomeReplay:
		var cached CommitResult
		if err := json.Unmarshal([]byte(idemRes.Existing.ResponseJSON), &cached); err != nil {
			return nil, err
		}
		cached.Replayed = true
		return &cached, nil
	case store.IdemOutcomeConflict:
		return nil, protocol.NewError(
			protocol.ErrIdempotencyConflict,
			fmt.Sprintf("idempotency_key %q was already used with a different commit payload", req.IdempotencyKey),
			false,
			"generate a new idempotency_key for this distinct commit",
			map[string]any{"idempotency_key": req.IdempotencyKey, "existing_run_id": idemRes.Existing.RunID},
		)
	case store.IdemOutcomeInProgress:
		retryAfter := idemRes.Existing.ExpiresAt - now
		if retryAfter < 1 {
			retryAfter = 1
		}
		return nil, protocol.WithRetryAfter(protocol.NewError(
			protocol.ErrIdempotencyInProg,
			fmt.Sprintf("commit with idempotency_key %q is already in progress (run %s)", req.IdempotencyKey, idemRes.Existing.RunID),
			true,
			"wait retry_after_sec and retry with the same idempotency_key to observe the result",
			map[string]any{"idempotency_key": req.IdempotencyKey, "active_run_id": idemRes.Existing.RunID},
		), retryAfter)
	}

	completedIdem := false
	defer func() {
		if !completedIdem {
			_ = e.Store.CompleteIdempotencyKey(ctx, req.IdempotencyKey, runID, store.IdemFailed, "", e.IdemLockTTLSec, e.now())
		}
	}()

	if branch.Status == store.TxCommitted || branch.Status == store.TxAborted {
		return nil, protocol.NewError(protocol.ErrTxStateInvalid, fmt.Sprintf("transaction %s is already %s", req.TxID, branch.Status), false, "open a new transaction via tx.begin", nil)
	}
	if branch.PlanDigest == "" || branch.PlanDigest != req.PlanDigest {
		return nil, protocol.NewError(
			protocol.ErrPlanDigestMismatch,
			fmt.Sprintf("plan_digest %q does not match branch's current simulated digest %q", req.PlanDigest, branch.PlanDigest),
			false,
			"run tx.simulate to obtain a fresh plan_digest",
			map[string]any{"expected_digest": branch.PlanDigest, "provided_digest": req.PlanDigest},
		)
	}

	// Re-simulate cleanly to obtain fresh actions & check for drift / policy / approvals.
	sim, overlay, err := e.simulateInternal(ctx, branch, SimulateReq{
		TxID:        req.TxID,
		RefreshMode: "none",
		Invariants:  req.Invariants,
	})
	if err != nil {
		return nil, err
	}
	if sim.PlanDigest != req.PlanDigest {
		return nil, protocol.NewError(
			protocol.ErrPlanDigestMismatch,
			"underlying graph changed between tx.simulate and tx.commit; plan_digest no longer matches",
			true,
			"re-run tx.simulate to review the updated diff and obtain a new plan_digest",
			map[string]any{"expected_digest": req.PlanDigest, "actual_digest": sim.PlanDigest},
		)
	}

	// 2. Non-overridable Policy & Digest-Bound Approval Gate!
	if !sim.Policy.Allowed {
		e.EmitEvent(ctx, store.AuditEvent{
			Kind:     "tx.commit.blocked",
			Severity: "critical",
			Actor:    branch.AgentID,
			TxID:     req.TxID,
			RiskTier: string(sim.Policy.MaxTier),
			Summary:  fmt.Sprintf("commit blocked by policy on %s: %s", req.TxID, strings.Join(sim.Policy.DeniedReasons, "; ")),
			Payload:  map[string]any{"plan_digest": req.PlanDigest, "denied_reasons": sim.Policy.DeniedReasons},
		})
		return nil, protocol.NewError(
			protocol.ErrPolicyBlocked,
			fmt.Sprintf("commit blocked by agent capability policy: %s", strings.Join(sim.Policy.DeniedReasons, "; ")),
			false,
			"remove prohibited mutations or ask an operator to update agent_policies",
			sim.Policy,
		)
	}
	if sim.Policy.ApprovalRequired {
		app, err := e.Store.GetApproval(ctx, req.TxID, req.PlanDigest, e.now())
		if err != nil {
			return nil, err
		}
		if app == nil {
			e.EmitEvent(ctx, store.AuditEvent{
				Kind:     "tx.approval_required",
				Severity: "warn",
				Actor:    branch.AgentID,
				TxID:     req.TxID,
				RiskTier: string(sim.Policy.MaxTier),
				Summary:  fmt.Sprintf("awaiting human approval for %s (%s): %s", req.TxID, shortDigest(req.PlanDigest), strings.Join(sim.Policy.ApprovalReasons, "; ")),
				Payload:  map[string]any{"plan_digest": req.PlanDigest, "reasons": sim.Policy.ApprovalReasons},
			})
			return nil, protocol.NewError(
				protocol.ErrApprovalRequired,
				fmt.Sprintf("human approval required for (tx_id=%s, plan_digest=%s): %s", req.TxID, req.PlanDigest, strings.Join(sim.Policy.ApprovalReasons, "; ")),
				false,
				fmt.Sprintf("request human approval via tx.approve(tx_id=%q, plan_digest=%q)", req.TxID, req.PlanDigest),
				map[string]any{"tx_id": req.TxID, "plan_digest": req.PlanDigest, "policy": sim.Policy},
			)
		}
	}
	if !sim.Invariants.Passed {
		return nil, protocol.NewError(
			protocol.ErrOracleFailed,
			"pre-commit invariant checks failed",
			false,
			"fix failing invariants in the branch patches and re-simulate",
			sim.Invariants,
		)
	}

	// Collect mutating actions.
	mutating := make(map[string]PlannedAction)
	mutIDs := make([]string, 0)
	for _, a := range sim.Actions {
		if a.Action != "NOOP" {
			mutating[a.NodeID] = a
			mutIDs = append(mutIDs, a.NodeID)
		}
	}
	sort.Strings(mutIDs)

	// 3. Acquire Fenced Subgraph Lease!
	leaseTokens, conflicts, err := e.Store.AcquireSubgraphLease(ctx, mutIDs, branch.AgentID, runID, e.LeaseTTLSec, e.now())
	if err != nil {
		return nil, err
	}
	if len(conflicts) > 0 {
		var maxRetry int64 = 1
		for _, c := range conflicts {
			if c.RetryAfter > maxRetry {
				maxRetry = c.RetryAfter
			}
		}
		return nil, protocol.WithRetryAfter(protocol.NewError(
			protocol.ErrSubgraphLocked,
			fmt.Sprintf("subgraph locked by active run on %d node(s)", len(conflicts)),
			true,
			"wait retry_after_sec and retry tx.commit with a fresh idempotency_key",
			map[string]any{"conflicts": conflicts},
		), maxRetry)
	}
	defer func() {
		_ = e.Store.ReleaseLease(ctx, mutIDs, branch.AgentID, runID)
	}()

	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "tx.commit.start",
		Severity: "info",
		Actor:    branch.AgentID,
		TxID:     req.TxID,
		RunID:    runID,
		RiskTier: string(sim.Policy.MaxTier),
		Summary:  fmt.Sprintf("starting fenced commit %s (%d mutation(s))", runID, len(mutIDs)),
		Payload:  map[string]any{"nodes": mutIDs, "plan_digest": req.PlanDigest},
	})

	// 4. Save pre-commit RunSnapshots for every mutating node (for manual or automatic rollback).
	snapTime := e.now()
	for _, nid := range mutIDs {
		pa := mutating[nid]
		on := overlay[nid]
		var priorDes, priorLive, priorIdent map[string]any
		var priorPriv []byte
		var priorTok int64
		if on != nil && on.Persisted != nil {
			priorDes = on.Persisted.DesiredConfig
			priorLive = on.Persisted.LiveState
			priorPriv = on.Persisted.PrivateState
			priorIdent = on.Persisted.Identity
			priorTok = on.Persisted.FencingToken
		}
		if err := e.Store.SaveRunSnapshot(ctx, &store.RunSnapshot{
			RunID:                 runID,
			TxID:                  req.TxID,
			NodeID:                nid,
			Action:                pa.Action,
			ProviderKey:           pa.ProviderKey,
			TypeName:              pa.TypeName,
			AccountID:             pa.AccountID,
			Region:                pa.Region,
			PriorDesired:          priorDes,
			PriorLive:             priorLive,
			PriorPrivate:          priorPriv,
			PriorIdentity:         priorIdent,
			PriorFencingToken:     priorTok,
			CommittedFencingToken: leaseTokens[nid],
			CreatedAt:             snapTime,
		}); err != nil {
			return nil, err
		}
	}

	// 5. Execute Parallel DAG Waves (non-deletes in forward DAG order; deletes in reverse DAG order).
	liveStates := make(map[string]map[string]any)
	for id, on := range overlay {
		if on.EffectiveLive != nil {
			liveStates[id] = on.EffectiveLive
		}
	}
	var liveMu sync.Mutex

	var fwdIDs, delIDs []string
	var overlaidEdges []store.Edge
	for _, on := range overlay {
		if !on.Deleted {
			overlaidEdges = append(overlaidEdges, on.Edges...)
		} else if on.Persisted != nil {
			// Preserve original edges of deleted nodes so reverse-DAG deletes children before parents!
			overlaidEdges = append(overlaidEdges, on.Edges...)
		}
	}
	persistedEdges, _ := e.Store.ListEdges(ctx)
	overlaidEdges = append(overlaidEdges, persistedEdges...)

	for _, nid := range mutIDs {
		if mutating[nid].Action == "DELETE" {
			delIDs = append(delIDs, nid)
		} else {
			fwdIDs = append(fwdIDs, nid)
		}
	}

	fwdWaves, err := graph.ComputeWaves(fwdIDs, overlaidEdges)
	if err != nil {
		return nil, err
	}
	delWavesRaw, err := graph.ComputeWaves(delIDs, overlaidEdges)
	if err != nil {
		return nil, err
	}
	delWaves := graph.ReverseWaves(delWavesRaw)

	// Optional Canary split on Wave 0 of forward waves.
	if req.CanaryCount > 0 && len(fwdWaves) > 0 && len(fwdWaves[0]) > req.CanaryCount {
		canary := fwdWaves[0][:req.CanaryCount]
		rest := fwdWaves[0][req.CanaryCount:]
		fwdWaves = append([][]string{canary, rest}, fwdWaves[1:]...)
	}

	allWaves := append(fwdWaves, delWaves...)
	appliedNodes := make([]CommittedNode, 0, len(mutIDs))
	appliedOracleViews := make(map[string]oracle.PlannedNodeView, len(mutIDs))
	summary := map[string]int{"CREATE": 0, "UPDATE": 0, "DELETE": 0, "REPLACE": 0}

	applyOne := func(nid string) error {
		pa := mutating[nid]
		on := overlay[nid]
		tok := leaseTokens[nid]
		nowTs := e.now()

		// Renew lease + idempotency key heartbeat on each wave item.
		_ = e.Store.RenewIdempotencyKey(ctx, req.IdempotencyKey, runID, e.IdemLockTTLSec, nowTs)

		// Mark node IN_FLIGHT (fenced) before mutating cloud state so observer cannot clobber it!
		if on.Persisted != nil {
			inFlight := *on.Persisted
			inFlight.Status = store.StatusInFlight
			inFlight.UpdatedAt = nowTs
			if err := e.Store.CommitNodeStateFenced(ctx, &inFlight, tok); err != nil {
				return err
			}
		}

		// Record WAL intent BEFORE calling provider Apply!
		intentID := "wal_" + uuid.NewString()[:10]
		if err := e.Store.RecordWALIntent(ctx, &store.WALIntent{
			IntentID:     intentID,
			RunID:        runID,
			NodeID:       nid,
			Action:       pa.Action,
			FencingToken: tok,
			PlannedState: pa.rawPlanned,
			Status:       "PENDING",
			CreatedAt:    nowTs,
			UpdatedAt:    nowTs,
		}); err != nil {
			return err
		}

		liveMu.Lock()
		var resolvedCfg map[string]any
		if pa.Action != "DELETE" {
			resolvedCfg = resolveRefs(pa.rawDesired, liveStates)
		}
		liveMu.Unlock()

		// Re-plan with concrete upstream IDs if needed.
		planResp, err := e.Providers.Plan(ctx, provider.PlanRequest{
			ProviderKey:   pa.ProviderKey,
			TypeName:      pa.TypeName,
			PriorState:    pa.rawPrior,
			Config:        resolvedCfg,
			PriorPrivate:  on.EffectivePrivate,
			PriorIdentity: on.EffectiveIdentity,
		})
		if err != nil {
			_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", err.Error(), e.now())
			return err
		}
		if hasErr, d := provider.HasErrorDiag(planResp.Diagnostics); hasErr {
			_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", d.Summary, e.now())
			return protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("apply-plan %s failed: %s", nid, d.Summary), false, "inspect provider diagnostics", d)
		}

		var finalState map[string]any
		var finalPrivate []byte
		var finalIdentity map[string]any

		if pa.Action == "REPLACE" && pa.rawPrior != nil {
			// Destroy prior first, then create replacement.
			delResp, derr := e.Providers.Apply(ctx, provider.ApplyRequest{
				ProviderKey:     pa.ProviderKey,
				TypeName:        pa.TypeName,
				PriorState:      pa.rawPrior,
				PlannedState:    nil,
				Config:          nil,
				PlannedPrivate:  on.EffectivePrivate,
				PlannedIdentity: on.EffectiveIdentity,
			})
			if derr != nil {
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", derr.Error(), e.now())
				return derr
			}
			if hasErr, d := provider.HasErrorDiag(delResp.Diagnostics); hasErr {
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", d.Summary, e.now())
				return protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("replace-destroy %s failed: %s", nid, d.Summary), false, "inspect provider diagnostics", d)
			}
			createPlan, cperr := e.Providers.Plan(ctx, provider.PlanRequest{
				ProviderKey: pa.ProviderKey,
				TypeName:    pa.TypeName,
				PriorState:  nil,
				Config:      resolvedCfg,
			})
			if cperr != nil {
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", cperr.Error(), e.now())
				return cperr
			}
			createResp, cerr := e.Providers.Apply(ctx, provider.ApplyRequest{
				ProviderKey:     pa.ProviderKey,
				TypeName:        pa.TypeName,
				PriorState:      nil,
				PlannedState:    createPlan.PlannedState,
				Config:          resolvedCfg,
				PlannedPrivate:  createPlan.PlannedPrivate,
				PlannedIdentity: createPlan.PlannedIdentity,
			})
			if cerr != nil {
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", cerr.Error(), e.now())
				return cerr
			}
			if hasErr, d := provider.HasErrorDiag(createResp.Diagnostics); hasErr {
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", d.Summary, e.now())
				return protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("replace-create %s failed: %s", nid, d.Summary), false, "inspect provider diagnostics", d)
			}
			finalState = createResp.NewState
			finalPrivate = createResp.Private
			finalIdentity = createResp.NewIdentity
		} else {
			applyResp, aerr := e.Providers.Apply(ctx, provider.ApplyRequest{
				ProviderKey:     pa.ProviderKey,
				TypeName:        pa.TypeName,
				PriorState:      pa.rawPrior,
				PlannedState:    planResp.PlannedState,
				Config:          resolvedCfg,
				PlannedPrivate:  planResp.PlannedPrivate,
				PlannedIdentity: planResp.PlannedIdentity,
			})
			if aerr != nil {
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", aerr.Error(), e.now())
				return aerr
			}
			if hasErr, d := provider.HasErrorDiag(applyResp.Diagnostics); hasErr {
				// Preserve partial state if returned on provider error!
				if applyResp.NewState != nil {
					partial := &store.Node{
						NodeID:          nid,
						AccountID:       pa.AccountID,
						Region:          pa.Region,
						ProviderKey:     pa.ProviderKey,
						ProviderVersion: on.ProviderVersion,
						TypeName:        pa.TypeName,
						SchemaVersion:   planResp.SchemaVersion,
						DesiredConfig:   pa.rawDesired,
						LiveState:       applyResp.NewState,
						PrivateState:    applyResp.Private,
						Identity:        applyResp.NewIdentity,
						Status:          store.StatusDrifted,
						LastObservedAt:  e.now(),
						UpdatedAt:       e.now(),
					}
					_ = e.Store.CommitNodeStateFenced(ctx, partial, tok)
				}
				_ = e.Store.UpdateWALIntent(ctx, intentID, "FAILED", d.Summary, e.now())
				return protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("apply %s failed: %s", nid, d.Summary), false, "inspect partial state and provider diagnostics", d)
			}
			finalState = applyResp.NewState
			finalPrivate = applyResp.Private
			finalIdentity = applyResp.NewIdentity
		}

		commitTs := e.now()
		if pa.Action == "DELETE" {
			if err := e.Store.DeleteNode(ctx, nid); err != nil {
				return err
			}
		} else {
			committed := &store.Node{
				NodeID:          nid,
				AccountID:       pa.AccountID,
				Region:          pa.Region,
				ProviderKey:     pa.ProviderKey,
				ProviderVersion: on.ProviderVersion,
				TypeName:        pa.TypeName,
				SchemaVersion:   planResp.SchemaVersion,
				DesiredConfig:   pa.rawDesired,
				LiveState:       finalState,
				PrivateState:    finalPrivate,
				Identity:        finalIdentity,
				Status:          store.StatusClean,
				FencingToken:    tok,
				LastObservedAt:  commitTs,
				UpdatedAt:       commitTs,
			}
			if err := e.Store.CommitNodeStateFenced(ctx, committed, tok); err != nil {
				return err
			}
			if err := e.Store.ReplaceNodeEdges(ctx, nid, on.Edges); err != nil {
				return err
			}
			// Record provenance metadata on the node.
			_ = e.Store.UpsertAnnotation(ctx, &store.NodeAnnotation{
				AnnotationID: "ann_" + uuid.NewString()[:8],
				NodeID:       nid,
				Key:          "last_commit",
				Value:        fmt.Sprintf("run=%s tx=%s agent=%s", runID, req.TxID, branch.AgentID),
				Pinned:       false,
				Author:       branch.AgentID,
				CreatedAt:    commitTs,
				UpdatedAt:    commitTs,
			})
		}
		_ = e.Store.UpdateWALIntent(ctx, intentID, "APPLIED", "", commitTs)

		liveMu.Lock()
		if pa.Action == "DELETE" {
			delete(liveStates, nid)
		} else {
			liveStates[nid] = finalState
		}
		appliedNodes = append(appliedNodes, CommittedNode{
			NodeID:       nid,
			Action:       pa.Action,
			FencingToken: tok,
			LiveState:    MaskMap(finalState, pa.sensAttrs),
		})
		appliedOracleViews[nid] = oracle.PlannedNodeView{
			NodeID:       nid,
			ProviderKey:  pa.ProviderKey,
			TypeName:     pa.TypeName,
			Action:       pa.Action,
			PlannedState: finalState,
			Private:      finalPrivate,
			Identity:     finalIdentity,
		}
		summary[pa.Action]++
		liveMu.Unlock()
		e.EmitEvent(ctx, store.AuditEvent{
			Kind:     "tx.commit.node",
			Severity: "info",
			Actor:    branch.AgentID,
			TxID:     req.TxID,
			RunID:    runID,
			NodeID:   nid,
			RiskTier: string(pa.Risk.Tier),
			Summary:  fmt.Sprintf("%s %s (token=%d)", pa.Action, nid, tok),
			Payload:  map[string]any{"action": pa.Action, "fencing_token": tok, "diffs": pa.Diffs},
		})
		return nil
	}

	for _, wave := range allWaves {
		var wg sync.WaitGroup
		sem := make(chan struct{}, e.parallelism())
		var waveErr error
		var errMu sync.Mutex
		for _, id := range wave {
			nid := id
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				if err := applyOne(nid); err != nil {
					errMu.Lock()
					if waveErr == nil {
						waveErr = err
					}
					errMu.Unlock()
				}
			}()
		}
		wg.Wait()
		if waveErr != nil {
			return nil, waveErr
		}
	}

	// 6. Post-Apply Convergence Probes + Automatic Transactional Rollback on Failure!
	var oracleRep *oracle.Report
	if len(req.Probes) > 0 {
		rep := oracle.RunPostApplyProbes(ctx, e.Providers, req.Probes, appliedOracleViews)
		oracleRep = &rep
		if !rep.Passed {
			autoRollback := true
			if req.AutoRollbackOnOracleFailure != nil {
				autoRollback = *req.AutoRollbackOnOracleFailure
			}
			var rbRes *RollbackResult
			var rbErr error
			if autoRollback {
				rbRes, rbErr = e.rollbackRunWithLease(ctx, runID, leaseTokens, true)
			}
			details := map[string]any{
				"run_id":        runID,
				"oracle_report": rep,
				"rolled_back":   autoRollback && rbErr == nil,
			}
			if rbRes != nil {
				details["rollback_result"] = rbRes
			}
			if rbErr != nil {
				details["rollback_error"] = rbErr.Error()
			}
			e.EmitEvent(ctx, store.AuditEvent{
				Kind:     "oracle.failed",
				Severity: "critical",
				Actor:    branch.AgentID,
				TxID:     req.TxID,
				RunID:    runID,
				Summary:  fmt.Sprintf("post-apply probe failed for %s (auto_rollback=%v)", runID, autoRollback && rbErr == nil),
				Payload:  details,
			})
			return nil, protocol.NewError(
				protocol.ErrOracleFailed,
				fmt.Sprintf("post-apply convergence oracle failed for run %s (auto_rollback=%v)", runID, autoRollback && rbErr == nil),
				false,
				"inspect oracle_report failures, adjust branch patches, and re-simulate",
				details,
			)
		}
	}

	// 7. Finalize Transaction Branch & Persist Cached Idempotent Result!
	sort.Slice(appliedNodes, func(i, j int) bool { return appliedNodes[i].NodeID < appliedNodes[j].NodeID })
	branch.Status = store.TxCommitted
	branch.UpdatedAt = e.now()
	if err := e.Store.UpdateTxBranch(ctx, branch); err != nil {
		return nil, err
	}
	_ = e.Store.ReleaseClaims(ctx, branch.AgentID, branch.TxID, nil)

	result := &CommitResult{
		RunID:        runID,
		TxID:         req.TxID,
		PlanDigest:   req.PlanDigest,
		Applied:      appliedNodes,
		OracleReport: oracleRep,
		Summary:      summary,
	}
	if respBytes, err := json.Marshal(result); err == nil {
		_ = e.Store.CompleteIdempotencyKey(ctx, req.IdempotencyKey, runID, store.IdemCompleted, string(respBytes), e.IdemRetentionTTLSec, e.now())
		completedIdem = true
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "tx.commit.done",
		Severity: "success",
		Actor:    branch.AgentID,
		TxID:     req.TxID,
		RunID:    runID,
		RiskTier: string(sim.Policy.MaxTier),
		Summary:  fmt.Sprintf("committed %s (+%d ~%d -%d ±%d)", runID, summary["CREATE"], summary["UPDATE"], summary["DELETE"], summary["REPLACE"]),
		Payload:  map[string]any{"summary": summary, "node_count": len(appliedNodes)},
	})
	return result, nil
}

func (e *Engine) Abort(ctx context.Context, txID, agentID string) error {
	branch, err := e.Store.GetTxBranch(ctx, txID)
	if err != nil {
		return err
	}
	if branch == nil {
		return protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("transaction %q not found", txID), false, "verify tx_id", nil)
	}
	if branch.Status == store.TxCommitted {
		return protocol.NewError(protocol.ErrTxStateInvalid, fmt.Sprintf("cannot abort already committed transaction %s; use tx.rollback", txID), false, "use tx.rollback(run_id) instead", nil)
	}
	branch.Status = store.TxAborted
	branch.UpdatedAt = e.now()
	if err := e.Store.UpdateTxBranch(ctx, branch); err != nil {
		return err
	}
	actor := agentID
	if actor == "" {
		actor = branch.AgentID
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "tx.abort",
		Severity: "warn",
		Actor:    actor,
		TxID:     txID,
		Summary:  fmt.Sprintf("aborted branch %s", txID),
	})
	return e.Store.ReleaseClaims(ctx, agentID, txID, nil)
}

type RollbackReq struct {
	RunID   string `json:"run_id"`
	AgentID string `json:"agent_id,omitempty"`
	Force   bool   `json:"force,omitempty"`
}

type RollbackResult struct {
	RunID         string   `json:"run_id"`
	RestoredNodes []string `json:"restored_nodes"`
	DeletedNodes  []string `json:"deleted_nodes,omitempty"`
}

func (e *Engine) Rollback(ctx context.Context, req RollbackReq) (*RollbackResult, error) {
	if req.RunID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "run_id is required", false, "provide run_id from tx.commit", nil)
	}
	snaps, err := e.Store.ListRunSnapshots(ctx, req.RunID)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("no snapshots found for run %q", req.RunID), false, "verify run_id", nil)
	}
	nodeIDs := make([]string, len(snaps))
	for i, s := range snaps {
		nodeIDs[i] = s.NodeID
	}
	agentID := req.AgentID
	if agentID == "" {
		agentID = "rollback-operator"
	}
	rbRunID := "rb_" + uuid.NewString()[:10]
	tokens, conflicts, err := e.Store.AcquireSubgraphLease(ctx, nodeIDs, agentID, rbRunID, e.LeaseTTLSec, e.now())
	if err != nil {
		return nil, err
	}
	if len(conflicts) > 0 {
		return nil, protocol.WithRetryAfter(protocol.NewError(
			protocol.ErrSubgraphLocked,
			"cannot rollback while another run holds leases on the snapshot nodes",
			true,
			"wait for the active lease to release and retry tx.rollback",
			map[string]any{"conflicts": conflicts},
		), conflicts[0].RetryAfter)
	}
	defer func() {
		_ = e.Store.ReleaseLease(ctx, nodeIDs, agentID, rbRunID)
	}()

	rbRes, err := e.rollbackRunWithLease(ctx, req.RunID, tokens, req.Force)
	if err != nil {
		return nil, err
	}
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:     "tx.rollback",
		Severity: "warn",
		Actor:    agentID,
		RunID:    req.RunID,
		Summary:  fmt.Sprintf("rolled back %s (restored=%d deleted=%d)", req.RunID, len(rbRes.RestoredNodes), len(rbRes.DeletedNodes)),
		Payload:  map[string]any{"restored": rbRes.RestoredNodes, "deleted": rbRes.DeletedNodes, "force": req.Force},
	})
	return rbRes, nil
}

func (e *Engine) rollbackRunWithLease(ctx context.Context, runID string, leaseTokens map[string]int64, force bool) (*RollbackResult, error) {
	snaps, err := e.Store.ListRunSnapshots(ctx, runID)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("no snapshots found for run %q", runID), false, "verify run_id", nil)
	}

	// 1. Verify fencing safety: refuse rollback if a newer run mutated any snapshot node (unless force=true).
	if !force {
		for _, snap := range snaps {
			cur, err := e.Store.GetNode(ctx, snap.NodeID)
			if err != nil {
				return nil, err
			}
			if snap.Action == "DELETE" {
				if cur != nil {
					return nil, protocol.NewError(
						protocol.ErrRollbackConflict,
						fmt.Sprintf("node %s was recreated after run %s (current fencing_token=%d)", snap.NodeID, runID, cur.FencingToken),
						false,
						"inspect current state or pass force=true to override",
						map[string]any{"node_id": snap.NodeID, "current_token": cur.FencingToken, "snapshot_committed_token": snap.CommittedFencingToken},
					)
				}
			} else {
				if cur != nil && cur.FencingToken != snap.CommittedFencingToken {
					return nil, protocol.NewError(
						protocol.ErrRollbackConflict,
						fmt.Sprintf("node %s was mutated by a newer run (current fencing_token=%d != snapshot token=%d)", snap.NodeID, cur.FencingToken, snap.CommittedFencingToken),
						false,
						"inspect newer commits before rolling back or pass force=true",
						map[string]any{"node_id": snap.NodeID, "current_token": cur.FencingToken, "snapshot_committed_token": snap.CommittedFencingToken},
					)
				}
			}
		}
	}

	// 2. Partition rollback operations:
	// - Nodes that were CREATEd in runID must be DELETEd in reverse DAG order.
	// - Nodes that were UPDATEd / DELETEd / REPLACEd must be restored in forward DAG order.
	snapByID := make(map[string]store.RunSnapshot, len(snaps))
	var toDelete, toRestore []string
	var allEdges []store.Edge
	for _, snap := range snaps {
		snapByID[snap.NodeID] = snap
		if snap.Action == "CREATE" {
			toDelete = append(toDelete, snap.NodeID)
		} else {
			toRestore = append(toRestore, snap.NodeID)
			if snap.PriorDesired != nil {
				allEdges = append(allEdges, graph.ExtractRefs(snap.NodeID, snap.PriorDesired, nil)...)
			}
		}
	}
	curEdges, _ := e.Store.ListEdges(ctx)
	allEdges = append(allEdges, curEdges...)

	delWavesRaw, err := graph.ComputeWaves(toDelete, allEdges)
	if err != nil {
		return nil, err
	}
	delWaves := graph.ReverseWaves(delWavesRaw)
	restoreWaves, err := graph.ComputeWaves(toRestore, allEdges)
	if err != nil {
		return nil, err
	}

	res := &RollbackResult{RunID: runID}

	// First delete newly created nodes (children before parents).
	for _, wave := range delWaves {
		for _, nid := range wave {
			snap := snapByID[nid]
			cur, err := e.Store.GetNode(ctx, nid)
			if err != nil {
				return nil, err
			}
			if cur != nil && cur.LiveState != nil {
				delPlan, err := e.Providers.Plan(ctx, provider.PlanRequest{
					ProviderKey:   snap.ProviderKey,
					TypeName:      snap.TypeName,
					PriorState:    cur.LiveState,
					Config:        nil,
					PriorPrivate:  cur.PrivateState,
					PriorIdentity: cur.Identity,
				})
				if err != nil {
					return nil, err
				}
				if hasErr, d := provider.HasErrorDiag(delPlan.Diagnostics); hasErr {
					return nil, protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("rollback delete-plan %s failed: %s (%s)", nid, d.Summary, d.Detail), false, "inspect provider diagnostics", d)
				}
				delResp, err := e.Providers.Apply(ctx, provider.ApplyRequest{
					ProviderKey:     snap.ProviderKey,
					TypeName:        snap.TypeName,
					PriorState:      cur.LiveState,
					PlannedState:    nil,
					Config:          nil,
					PlannedPrivate:  delPlan.PlannedPrivate,
					PlannedIdentity: delPlan.PlannedIdentity,
				})
				if err != nil {
					return nil, err
				}
				if hasErr, d := provider.HasErrorDiag(delResp.Diagnostics); hasErr {
					return nil, protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("rollback delete %s failed: %s (%s)", nid, d.Summary, d.Detail), false, "inspect provider diagnostics", d)
				}
			}
			if err := e.Store.DeleteNode(ctx, nid); err != nil {
				return nil, err
			}
			res.DeletedNodes = append(res.DeletedNodes, nid)
		}
	}

	// Then restore updated/deleted/replaced nodes to their exact prior desired config (parents before children).
	allNodes, _ := e.Store.ListNodes(ctx, store.NodeFilter{})
	liveMap := make(map[string]map[string]any, len(allNodes))
	for _, n := range allNodes {
		if n.LiveState != nil {
			liveMap[n.NodeID] = n.LiveState
		}
	}
	for _, wave := range restoreWaves {
		for _, nid := range wave {
			snap := snapByID[nid]
			cur, err := e.Store.GetNode(ctx, nid)
			if err != nil {
				return nil, err
			}
			var curLive map[string]any
			var curPriv []byte
			var curIdent map[string]any
			if cur != nil {
				curLive = cur.LiveState
				curPriv = cur.PrivateState
				curIdent = cur.Identity
			}
			resolvedPrior := resolveRefs(snap.PriorDesired, liveMap)
			planResp, err := e.Providers.Plan(ctx, provider.PlanRequest{
				ProviderKey:   snap.ProviderKey,
				TypeName:      snap.TypeName,
				PriorState:    curLive,
				Config:        resolvedPrior,
				PriorPrivate:  curPriv,
				PriorIdentity: curIdent,
			})
			if err != nil {
				return nil, err
			}
			if hasErr, d := provider.HasErrorDiag(planResp.Diagnostics); hasErr {
				return nil, protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("rollback restore-plan %s failed: %s (%s)", nid, d.Summary, d.Detail), false, "inspect provider diagnostics", d)
			}
			applyResp, err := e.Providers.Apply(ctx, provider.ApplyRequest{
				ProviderKey:     snap.ProviderKey,
				TypeName:        snap.TypeName,
				PriorState:      curLive,
				PlannedState:    planResp.PlannedState,
				Config:          resolvedPrior,
				PlannedPrivate:  planResp.PlannedPrivate,
				PlannedIdentity: planResp.PlannedIdentity,
			})
			if err != nil {
				return nil, err
			}
			if hasErr, d := provider.HasErrorDiag(applyResp.Diagnostics); hasErr {
				return nil, protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("rollback restore %s failed: %s (%s)", nid, d.Summary, d.Detail), false, "inspect provider diagnostics", d)
			}
			nowTs := e.now()
			tok := leaseTokens[nid]
			restoredNode := &store.Node{
				NodeID:         nid,
				AccountID:      snap.AccountID,
				Region:         snap.Region,
				ProviderKey:    snap.ProviderKey,
				TypeName:       snap.TypeName,
				SchemaVersion:  planResp.SchemaVersion,
				DesiredConfig:  snap.PriorDesired,
				LiveState:      applyResp.NewState,
				PrivateState:   applyResp.Private,
				Identity:       applyResp.NewIdentity,
				Status:         store.StatusClean,
				FencingToken:   tok,
				LastObservedAt: nowTs,
				UpdatedAt:      nowTs,
			}
			if err := e.Store.CommitNodeStateFenced(ctx, restoredNode, tok); err != nil {
				return nil, err
			}
			if err := e.Store.ReplaceNodeEdges(ctx, nid, graph.ExtractRefs(nid, snap.PriorDesired, nil)); err != nil {
				return nil, err
			}
			liveMap[nid] = applyResp.NewState
			res.RestoredNodes = append(res.RestoredNodes, nid)
		}
	}

	sort.Strings(res.RestoredNodes)
	sort.Strings(res.DeletedNodes)
	return res, nil
}

// --- Internal CoW Overlay & Helper Functions ---

type overlayNode struct {
	NodeID            string
	AccountID         string
	Region            string
	ProviderKey       string
	ProviderVersion   string
	TypeName          string
	DesiredConfig     map[string]any
	Edges             []store.Edge
	Deleted           bool
	Persisted         *store.Node
	EffectiveLive     map[string]any
	EffectivePrivate  []byte
	EffectiveIdentity map[string]any
}

func (e *Engine) buildBranchOverlay(ctx context.Context, txID string) (map[string]*overlayNode, map[string]bool, error) {
	nodes, err := e.Store.ListNodes(ctx, store.NodeFilter{})
	if err != nil {
		return nil, nil, err
	}
	edges, err := e.Store.ListEdges(ctx)
	if err != nil {
		return nil, nil, err
	}
	edgesByFrom := make(map[string][]store.Edge)
	for _, ed := range edges {
		edgesByFrom[ed.FromNodeID] = append(edgesByFrom[ed.FromNodeID], ed)
	}

	overlay := make(map[string]*overlayNode, len(nodes))
	for _, n := range nodes {
		nc := n
		overlay[n.NodeID] = &overlayNode{
			NodeID:            n.NodeID,
			AccountID:         n.AccountID,
			Region:            n.Region,
			ProviderKey:       n.ProviderKey,
			ProviderVersion:   n.ProviderVersion,
			TypeName:          n.TypeName,
			DesiredConfig:     provider.DeepCloneMap(n.DesiredConfig),
			Edges:             edgesByFrom[n.NodeID],
			Persisted:         nc,
			EffectiveLive:     provider.DeepCloneMap(n.LiveState),
			EffectivePrivate:  n.PrivateState,
			EffectiveIdentity: provider.DeepCloneMap(n.Identity),
		}
	}

	patches, err := e.Store.ListTxPatches(ctx, txID)
	if err != nil {
		return nil, nil, err
	}
	touched := make(map[string]bool, len(patches))
	for _, p := range patches {
		touched[p.NodeID] = true
		on := overlay[p.NodeID]
		switch p.Op {
		case store.PatchDelete:
			if on != nil {
				on.Deleted = true
				on.DesiredConfig = nil
			}
		case store.PatchAttrs:
			if on == nil {
				continue
			}
			on.Deleted = false
			if on.DesiredConfig == nil {
				on.DesiredConfig = map[string]any{}
			}
			for k, v := range p.ConfigPatch {
				on.DesiredConfig[k] = v
			}
			for _, rem := range p.RemoveAttrs {
				delete(on.DesiredConfig, rem)
			}
			if p.ProviderVersion != "" {
				on.ProviderVersion = p.ProviderVersion
			}
			on.Edges = graph.ExtractRefs(p.NodeID, on.DesiredConfig, p.ExplicitDeps)
		case store.PatchUpsert, store.PatchImportNode:
			if on == nil {
				on = &overlayNode{NodeID: p.NodeID}
				overlay[p.NodeID] = on
			}
			on.Deleted = false
			if p.AccountID != "" {
				on.AccountID = p.AccountID
			}
			if p.Region != "" {
				on.Region = p.Region
			}
			if p.ProviderKey != "" {
				on.ProviderKey = p.ProviderKey
			}
			if p.ProviderVersion != "" {
				on.ProviderVersion = p.ProviderVersion
			}
			if p.TypeName != "" {
				on.TypeName = p.TypeName
			}
			on.DesiredConfig = provider.DeepCloneMap(p.ConfigPatch)
			if on.DesiredConfig == nil {
				on.DesiredConfig = map[string]any{}
			}
			on.Edges = graph.ExtractRefs(p.NodeID, on.DesiredConfig, p.ExplicitDeps)
		}
	}
	return overlay, touched, nil
}

func (e *Engine) observerCoversNode(n *store.Node, hbs []store.ObserverHeartbeat, now int64) (covered bool, eventOnly bool) {
	eventOnly = true
	for _, hb := range hbs {
		if !strings.EqualFold(hb.Status, "HEALTHY") {
			continue
		}
		if now-hb.LastHeartbeatAt > e.ObserverHeartbeatTTLSec {
			continue
		}
		if !scopeMatch(hb.ScopeProvider, n.ProviderKey) || !scopeMatch(hb.ScopeAccount, n.AccountID) || !scopeMatch(hb.ScopeRegion, n.Region) {
			continue
		}
		covered = true
		if !strings.EqualFold(hb.Mode, "event") {
			eventOnly = false
		}
	}
	return covered, eventOnly
}

func scopeMatch(scope, actual string) bool {
	if scope == "" || scope == "*" {
		return true
	}
	return scope == actual
}

func resolveRefs(cfg map[string]any, states map[string]map[string]any) map[string]any {
	if cfg == nil {
		return nil
	}
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		out[k] = resolveVal(v, states)
	}
	return out
}

func resolveVal(v any, states map[string]map[string]any) any {
	switch tv := v.(type) {
	case map[string]any:
		if refNode, ok := tv["$ref"].(string); ok && refNode != "" {
			attr, _ := tv["attr"].(string)
			if attr == "" {
				attr = "id"
			}
			if st, exists := states[refNode]; exists && st != nil {
				if val, found := st[attr]; found && val != nil {
					return val
				}
			}
			return map[string]any{provider.UnknownSentinelKey: true}
		}
		if parts, ok := tv["$concat"].([]any); ok {
			var sb strings.Builder
			for _, part := range parts {
				rv := resolveVal(part, states)
				if isUnknownVal(rv) {
					return map[string]any{provider.UnknownSentinelKey: true}
				}
				sb.WriteString(fmt.Sprint(rv))
			}
			return sb.String()
		}
		m := make(map[string]any, len(tv))
		for k, val := range tv {
			m[k] = resolveVal(val, states)
		}
		return m
	case []any:
		arr := make([]any, len(tv))
		for i, item := range tv {
			arr[i] = resolveVal(item, states)
		}
		return arr
	default:
		return v
	}
}

func computePlanDigest(txID string, actions []PlannedAction) string {
	type canonicalAction struct {
		NodeID            string         `json:"node_id"`
		ProviderKey       string         `json:"provider_key"`
		TypeName          string         `json:"type_name"`
		Action            string         `json:"action"`
		RequiresReplace   []string       `json:"requires_replace,omitempty"`
		PriorFencingToken int64          `json:"prior_fencing_token"`
		DesiredConfig     map[string]any `json:"desired_config,omitempty"`
		PriorState        map[string]any `json:"prior_state,omitempty"`
	}
	canon := make([]canonicalAction, 0, len(actions))
	for _, a := range actions {
		rr := append([]string(nil), a.RequiresReplace...)
		sort.Strings(rr)
		canon = append(canon, canonicalAction{
			NodeID:            a.NodeID,
			ProviderKey:       a.ProviderKey,
			TypeName:          a.TypeName,
			Action:            a.Action,
			RequiresReplace:   rr,
			PriorFencingToken: a.priorFencingToken,
			DesiredConfig:     a.rawDesired,
			PriorState:        a.rawPrior,
		})
	}
	sort.Slice(canon, func(i, j int) bool { return canon[i].NodeID < canon[j].NodeID })
	b, _ := json.Marshal(struct {
		TxID    string            `json:"tx_id"`
		Actions []canonicalAction `json:"actions"`
	}{TxID: txID, Actions: canon})
	return "sha256:" + sha256Hex(string(b))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func groupAnnotations(anns []store.NodeAnnotation) map[string][]store.NodeAnnotation {
	m := make(map[string][]store.NodeAnnotation)
	for _, a := range anns {
		m[a.NodeID] = append(m[a.NodeID], a)
	}
	return m
}

func indexClaims(claims []store.SubgraphClaim) map[string]store.SubgraphClaim {
	m := make(map[string]store.SubgraphClaim, len(claims))
	for _, c := range claims {
		m[c.NodeID] = c
	}
	return m
}

func unionStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func reflectDeepEqualMap(a, b map[string]any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

var _ = errors.Is
