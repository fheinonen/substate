package tx

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/fheinonen/substate/v2/internal/graph"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/store"
)

// PatchWhereReq applies a schema-validated bulk attribute patch across all nodes matching Filter
// (and optionally restricted to the transitive downstream cone of DownstreamOf).
// Replaces brittle HCL2 `for_each`/`count` fleet loops with zero address-renaming risk.
type PatchWhereReq struct {
	TxID         string           `json:"tx_id"`
	Filter       store.NodeFilter `json:"filter,omitempty"`
	DownstreamOf string           `json:"downstream_of,omitempty"`
	Config       map[string]any   `json:"config,omitempty"`
	RemoveAttrs  []string         `json:"remove_attrs,omitempty"`
	MergeMaps    *bool            `json:"merge_maps,omitempty"` // default true: deep-merge top-level map attrs like tags
}

type PatchWhereResult struct {
	TxID           string   `json:"tx_id"`
	MatchedNodes   []string `json:"matched_nodes"`
	PatchesApplied int      `json:"patches_applied"`
}

func (e *Engine) PatchWhere(ctx context.Context, req PatchWhereReq) (*PatchWhereResult, error) {
	if req.TxID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tx_id is required", false, "provide tx_id", nil)
	}
	if len(req.Config) == 0 && len(req.RemoveAttrs) == 0 {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "config or remove_attrs is required", false, "provide attributes to patch or remove", nil)
	}
	overlay, _, err := e.buildBranchOverlay(ctx, req.TxID)
	if err != nil {
		return nil, err
	}

	var allowedDownstream map[string]bool
	if req.DownstreamOf != "" {
		var edges []store.Edge
		for _, on := range overlay {
			if !on.Deleted {
				edges = append(edges, on.Edges...)
			}
		}
		ds := graph.TransitiveDownstream([]string{req.DownstreamOf}, edges)
		allowedDownstream = toStringSet(ds)
	}

	var matched []string
	for id, on := range overlay {
		if on.Deleted {
			continue
		}
		if allowedDownstream != nil && !allowedDownstream[id] {
			continue
		}
		if !matchesOverlayFilter(on, req.Filter) {
			continue
		}
		matched = append(matched, id)
	}
	sort.Strings(matched)

	mergeMaps := true
	if req.MergeMaps != nil {
		mergeMaps = *req.MergeMaps
	}

	res := &PatchWhereResult{
		TxID:         req.TxID,
		MatchedNodes: matched,
	}
	for _, nid := range matched {
		on := overlay[nid]
		patchCfg := provider.DeepCloneMap(req.Config)
		if mergeMaps && patchCfg != nil && on.DesiredConfig != nil {
			for k, newVal := range patchCfg {
				newMap, newIsMap := newVal.(map[string]any)
				oldMap, oldIsMap := on.DesiredConfig[k].(map[string]any)
				if newIsMap && oldIsMap {
					merged := provider.DeepCloneMap(oldMap)
					for mk, mv := range newMap {
						merged[mk] = mv
					}
					patchCfg[k] = merged
				}
			}
		}
		if _, err := e.Patch(ctx, PatchReq{
			TxID:        req.TxID,
			Op:          store.PatchAttrs,
			NodeID:      nid,
			Config:      patchCfg,
			RemoveAttrs: req.RemoveAttrs,
		}); err != nil {
			return nil, err
		}
		res.PatchesApplied++
	}
	return res, nil
}

func matchesOverlayFilter(on *overlayNode, f store.NodeFilter) bool {
	if f.Prefix != "" && !strings.HasPrefix(on.NodeID, f.Prefix) {
		return false
	}
	if f.TypeName != "" && on.TypeName != f.TypeName {
		return false
	}
	if f.ProviderKey != "" && on.ProviderKey != f.ProviderKey {
		return false
	}
	if f.AccountID != "" && on.AccountID != f.AccountID {
		return false
	}
	if f.Region != "" && on.Region != f.Region {
		return false
	}
	if f.Status != "" {
		if on.Persisted == nil || on.Persisted.Status != f.Status {
			return false
		}
	}
	return true
}

// RebaseConflict describes an attribute-level conflict detected when rebasing a CoW branch.
type RebaseConflict struct {
	NodeID string `json:"node_id"`
	Attr   string `json:"attr,omitempty"`
	Ours   any    `json:"ours,omitempty"`
	Theirs any    `json:"theirs,omitempty"`
	Reason string `json:"reason"`
}

// RebaseReq replays a CoW branch's typed patches onto the latest GraphStore fencing head,
// performing 3-way attribute-level commutativity checks against concurrent commits.
type RebaseReq struct {
	TxID        string `json:"tx_id"`
	Strategy    string `json:"strategy,omitempty"` // "fail_on_conflict" (default) | "ours"
	RefreshMode string `json:"refresh_mode,omitempty"`
}

type RebaseResult struct {
	TxID          string            `json:"tx_id"`
	Rebased       bool              `json:"rebased"`
	OldBaseToken  int64             `json:"old_base_token"`
	NewBaseToken  int64             `json:"new_base_token"`
	CommutedNodes []string          `json:"commuted_nodes,omitempty"`
	Simulation    *SimulationResult `json:"simulation"`
}

func (e *Engine) Rebase(ctx context.Context, req RebaseReq) (*RebaseResult, error) {
	if req.TxID == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "tx_id is required", false, "provide tx_id", nil)
	}
	branch, err := e.Store.GetTxBranch(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	if branch == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("transaction %q not found", req.TxID), false, "verify tx_id", nil)
	}
	if branch.Status == store.TxCommitted || branch.Status == store.TxAborted {
		return nil, protocol.NewError(protocol.ErrTxStateInvalid, fmt.Sprintf("cannot rebase transaction %s in status %s", req.TxID, branch.Status), false, "open a new branch via tx.begin", nil)
	}

	patches, err := e.Store.ListTxPatches(ctx, req.TxID)
	if err != nil {
		return nil, err
	}
	curMaxTok, err := e.Store.MaxFencingToken(ctx)
	if err != nil {
		return nil, err
	}
	oldBase := branch.BaseSnapshotToken
	strategy := strings.ToLower(strings.TrimSpace(req.Strategy))
	if strategy == "" {
		strategy = "fail_on_conflict"
	}

	// Group our touched attributes per node.
	ourAttrsByNode := make(map[string]map[string]any)
	ourOpByNode := make(map[string]store.PatchOpType)
	for _, p := range patches {
		ourOpByNode[p.NodeID] = p.Op
		if ourAttrsByNode[p.NodeID] == nil {
			ourAttrsByNode[p.NodeID] = make(map[string]any)
		}
		for k, v := range p.ConfigPatch {
			ourAttrsByNode[p.NodeID][k] = v
		}
		for _, rem := range p.RemoveAttrs {
			ourAttrsByNode[p.NodeID][rem] = nil
		}
	}

	var conflicts []RebaseConflict
	var commuted []string

	if curMaxTok > oldBase {
		nodeIDs := make([]string, 0, len(ourOpByNode))
		for id := range ourOpByNode {
			nodeIDs = append(nodeIDs, id)
		}
		sort.Strings(nodeIDs)

		for _, nid := range nodeIDs {
			curNode, err := e.Store.GetNode(ctx, nid)
			if err != nil {
				return nil, err
			}
			op := ourOpByNode[nid]
			if curNode == nil {
				if op == store.PatchAttrs {
					conflicts = append(conflicts, RebaseConflict{
						NodeID: nid,
						Reason: "node was deleted concurrently after this branch opened",
					})
				}
				continue
			}
			if curNode.FencingToken <= oldBase {
				continue
			}

			// Node was concurrently mutated after our branch opened!
			// Perform 3-way attribute-level commutativity check using the latest commit's RunSnapshot.
			if op == store.PatchDelete {
				conflicts = append(conflicts, RebaseConflict{
					NodeID: nid,
					Reason: fmt.Sprintf("node was concurrently updated (fencing_token=%d > base=%d) while this branch deletes it", curNode.FencingToken, oldBase),
				})
				continue
			}

			concurrentChanged := e.concurrentlyChangedAttrs(ctx, curNode, oldBase)
			nodeConflicted := false
			ourAttrs := ourAttrsByNode[nid]
			attrKeys := make([]string, 0, len(ourAttrs))
			for k := range ourAttrs {
				attrKeys = append(attrKeys, k)
			}
			sort.Strings(attrKeys)

			for _, k := range attrKeys {
				if !concurrentChanged[k] {
					continue
				}
				theirVal := curNode.DesiredConfig[k]
				ourVal := ourAttrs[k]
				if jsonEqual(ourVal, theirVal) {
					continue
				}
				nodeConflicted = true
				conflicts = append(conflicts, RebaseConflict{
					NodeID: nid,
					Attr:   k,
					Ours:   ourVal,
					Theirs: theirVal,
					Reason: fmt.Sprintf("attribute %q was modified concurrently by another commit", k),
				})
			}
			if !nodeConflicted {
				commuted = append(commuted, nid)
			}
		}
	}

	if len(conflicts) > 0 && strategy != "ours" {
		return nil, protocol.NewError(
			protocol.ErrRebaseConflict,
			fmt.Sprintf("rebase detected %d attribute-level conflict(s) against concurrent commits", len(conflicts)),
			false,
			"inspect conflicts, adjust conflicting patches or re-run tx.rebase with strategy='ours' if intentional",
			map[string]any{"tx_id": req.TxID, "old_base_token": oldBase, "current_head_token": curMaxTok, "conflicts": conflicts},
		)
	}

	// Advance branch base snapshot token and re-simulate against the latest GraphStore head.
	branch.BaseSnapshotToken = curMaxTok
	branch.Status = store.TxOpen
	branch.PlanDigest = ""
	branch.UpdatedAt = e.now()
	if err := e.Store.UpdateTxBranch(ctx, branch); err != nil {
		return nil, err
	}

	refMode := req.RefreshMode
	if refMode == "" {
		refMode = "none"
	}
	sim, err := e.Simulate(ctx, SimulateReq{TxID: req.TxID, RefreshMode: refMode})
	if err != nil {
		return nil, err
	}
	sort.Strings(commuted)
	e.EmitEvent(ctx, store.AuditEvent{
		Kind:    "tx.rebase",
		Actor:   branch.AgentID,
		TxID:    req.TxID,
		Summary: fmt.Sprintf("rebased %s from token %d -> %d (%d commuted node(s), digest %s)", req.TxID, oldBase, curMaxTok, len(commuted), shortDigest(sim.PlanDigest)),
		Payload: map[string]any{"old_base_token": oldBase, "new_base_token": curMaxTok, "commuted_nodes": commuted, "plan_digest": sim.PlanDigest},
	})
	return &RebaseResult{
		TxID:          req.TxID,
		Rebased:       true,
		OldBaseToken:  oldBase,
		NewBaseToken:  curMaxTok,
		CommutedNodes: commuted,
		Simulation:    sim,
	}, nil
}

// concurrentlyChangedAttrs determines which attribute keys on curNode changed since baseToken
// by inspecting the last_commit annotation and its RunSnapshot.PriorDesired.
func (e *Engine) concurrentlyChangedAttrs(ctx context.Context, curNode *store.Node, baseToken int64) map[string]bool {
	changed := make(map[string]bool)
	anns, err := e.Store.ListAnnotations(ctx, []string{curNode.NodeID})
	if err == nil {
		var runID string
		for _, a := range anns {
			if a.Key == "last_commit" {
				for _, tok := range strings.Fields(a.Value) {
					if strings.HasPrefix(tok, "run=") {
						runID = strings.TrimPrefix(tok, "run=")
					}
				}
			}
		}
		if runID != "" {
			if snaps, err := e.Store.ListRunSnapshots(ctx, runID); err == nil {
				for _, s := range snaps {
					if s.NodeID == curNode.NodeID && s.PriorFencingToken <= baseToken {
						for k, v := range curNode.DesiredConfig {
							if !jsonEqual(s.PriorDesired[k], v) {
								changed[k] = true
							}
						}
						for k := range s.PriorDesired {
							if _, exists := curNode.DesiredConfig[k]; !exists {
								changed[k] = true
							}
						}
						return changed
					}
				}
			}
		}
	}
	// Fallback conservative behavior: if snapshot chain spans multiple unseen runs, treat all current keys as changed.
	for k := range curNode.DesiredConfig {
		changed[k] = true
	}
	return changed
}

func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}
