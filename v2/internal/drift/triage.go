package drift

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/fheinonen/substate/v2/internal/oracle"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/provider"
	"github.com/fheinonen/substate/v2/internal/risk"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

// IngestReq triggers causal drift triage from either a CloudTrail/EventBridge JSON payload
// or an explicit node + actor metadata record.
type IngestReq struct {
	NodeID                string                 `json:"node_id,omitempty"`
	ActorPrincipal        string                 `json:"actor_principal,omitempty"`
	UserAgent             string                 `json:"user_agent,omitempty"`
	EventName             string                 `json:"event_name,omitempty"`
	EventTime             int64                  `json:"event_time,omitempty"`
	CloudTrailEvent       map[string]any         `json:"cloudtrail_event,omitempty"`
	AutoRemediateSecurity *bool                  `json:"auto_remediate_security,omitempty"` // default true
	Invariants            []oracle.InvariantSpec `json:"invariants,omitempty"`
}

// IngestResult summarizes the triaged drift tickets, causal classification, and dual CoW proposals.
type IngestResult struct {
	MatchedNodes    []string             `json:"matched_nodes"`
	DroppedEchoes   []string             `json:"dropped_echoes,omitempty"`
	SkippedInFlight []string             `json:"skipped_in_flight,omitempty"`
	Tickets         []*store.DriftTicket `json:"tickets,omitempty"`
}

// IngestEvent reads live cloud state for affected tracked nodes, classifies drift causality
// (SELF_ECHO, AWS_MANAGED, SECURITY_REGRESSION, HUMAN_BREAKGLASS), opens dual pre-simulated
// CoW proposals (REVERT vs ADOPT), and optionally auto-remediates reversible security regressions.
func IngestEvent(ctx context.Context, eng *tx.Engine, req IngestReq) (*IngestResult, error) {
	actor := req.ActorPrincipal
	ua := req.UserAgent
	eventName := req.EventName
	eventTime := req.EventTime
	var targetNodeIDs []string

	if req.CloudTrailEvent != nil {
		detail := req.CloudTrailEvent
		if d, ok := req.CloudTrailEvent["detail"].(map[string]any); ok {
			detail = d
		}
		if actor == "" {
			if ui, ok := detail["userIdentity"].(map[string]any); ok {
				if arn, ok := ui["arn"].(string); ok {
					actor = arn
				} else if p, ok := ui["principalId"].(string); ok {
					actor = p
				}
			}
		}
		if ua == "" {
			ua, _ = detail["userAgent"].(string)
		}
		if eventName == "" {
			eventName, _ = detail["eventName"].(string)
		}
		if eventTime == 0 {
			if tsStr, ok := detail["eventTime"].(string); ok {
				if parsed, err := time.Parse(time.RFC3339, tsStr); err == nil {
					eventTime = parsed.Unix()
				}
			}
		}
		if req.NodeID == "" {
			ids := extractCloudTrailIdentifiers(detail)
			if len(ids) > 0 {
				allNodes, err := eng.Store.ListNodes(ctx, store.NodeFilter{})
				if err != nil {
					return nil, err
				}
				for _, n := range allNodes {
					if nodeMatchesAnyID(n, ids) {
						targetNodeIDs = append(targetNodeIDs, n.NodeID)
					}
				}
			}
		}
	}
	if req.NodeID != "" {
		targetNodeIDs = append(targetNodeIDs, req.NodeID)
	}
	targetNodeIDs = dedupSorted(targetNodeIDs)
	if len(targetNodeIDs) == 0 {
		return &IngestResult{MatchedNodes: nil}, nil
	}

	autoRemediate := true
	if req.AutoRemediateSecurity != nil {
		autoRemediate = *req.AutoRemediateSecurity
	}
	now := eng.Now()
	if eventTime == 0 {
		eventTime = now
	}

	res := &IngestResult{MatchedNodes: targetNodeIDs}

	for _, nid := range targetNodeIDs {
		node, err := eng.Store.GetNode(ctx, nid)
		if err != nil {
			return nil, err
		}
		if node == nil {
			continue
		}
		if node.Status == store.StatusInFlight {
			res.SkippedInFlight = append(res.SkippedInFlight, nid)
			continue
		}

		// Live read from provider.
		readResp, err := eng.Providers.Read(ctx, provider.ReadRequest{
			ProviderKey:     node.ProviderKey,
			TypeName:        node.TypeName,
			CurrentState:    node.LiveState,
			Private:         node.PrivateState,
			CurrentIdentity: node.Identity,
		})
		if err != nil {
			return nil, err
		}
		if hasErr, d := provider.HasErrorDiag(readResp.Diagnostics); hasErr {
			return nil, protocol.NewError(protocol.ErrProviderDiagnostic, fmt.Sprintf("drift read %s failed: %s", nid, d.Summary), true, "retry drift ingest", d)
		}

		// Check self-echo / zero diff.
		sc, _ := eng.DescribeSchema(ctx, node.ProviderKey, node.TypeName)
		var sensAttrs []string
		if sc != nil {
			sensAttrs = sc.Sensitive
		}
		diffs, _, _ := tx.ComputeDiff(node.LiveState, readResp.NewState, nil, sensAttrs)
		if len(diffs) == 0 || (strings.Contains(strings.ToLower(ua), "substate") && eventTime <= node.LastObservedAt+2) {
			res.DroppedEchoes = append(res.DroppedEchoes, nid)
			continue
		}

		// Record observed drifted live state safely (never overwrites IN_FLIGHT).
		_ = eng.Store.MarkNodeObserved(ctx, nid, readResp.NewState, readResp.Private, readResp.NewIdentity, store.StatusDrifted, now)

		// Classify causality using built-in security invariants + pinned node constraints + actor attribution.
		anns, _ := eng.Store.ListAnnotations(ctx, []string{nid})
		cause := classifyDriftCause(node, readResp.NewState, actor, ua, anns, req.Invariants)

		diffBytes, _ := json.Marshal(diffs)
		ticketID := "drift_" + uuid.NewString()[:10]
		ticket := &store.DriftTicket{
			TicketID:       ticketID,
			NodeID:         nid,
			Cause:          cause,
			ActorPrincipal: actor,
			UserAgent:      ua,
			EventName:      eventName,
			EventTime:      eventTime,
			DiffJSON:       string(diffBytes),
			Status:         store.DriftTicketOpen,
			CreatedAt:      now,
			UpdatedAt:      now,
		}

		// Open & pre-simulate Branch A: REVERT_TO_DESIRED
		var revertSim *tx.SimulationResult
		if node.DesiredConfig != nil {
			begRev, err := eng.Begin(ctx, tx.BeginReq{
				AgentID:     "drift-remediator",
				Description: fmt.Sprintf("drift %s: revert %s to desired state", ticketID, nid),
			})
			if err == nil {
				if _, perr := eng.Patch(ctx, tx.PatchReq{
					TxID:        begRev.Branch.TxID,
					Op:          store.PatchUpsert,
					NodeID:      nid,
					AccountID:   node.AccountID,
					Region:      node.Region,
					ProviderKey: node.ProviderKey,
					TypeName:    node.TypeName,
					Config:      node.DesiredConfig,
				}); perr == nil {
					if sim, serr := eng.Simulate(ctx, tx.SimulateReq{TxID: begRev.Branch.TxID, RefreshMode: "none"}); serr == nil {
						revertSim = sim
						ticket.RevertTxID = begRev.Branch.TxID
						ticket.RevertPlanDigest = sim.PlanDigest
					}
				}
			}
		}

		// Open & pre-simulate Branch B: ADOPT_LIVE_INTO_GRAPH (if resource still exists live)
		if readResp.NewState != nil {
			adoptedCfg := buildAdoptedConfig(node.DesiredConfig, readResp.NewState, diffs, sc)
			begAdopt, err := eng.Begin(ctx, tx.BeginReq{
				AgentID:     "drift-adopter",
				Description: fmt.Sprintf("drift %s: adopt live state of %s from %s", ticketID, nid, actor),
			})
			if err == nil {
				if _, perr := eng.Patch(ctx, tx.PatchReq{
					TxID:        begAdopt.Branch.TxID,
					Op:          store.PatchUpsert,
					NodeID:      nid,
					AccountID:   node.AccountID,
					Region:      node.Region,
					ProviderKey: node.ProviderKey,
					TypeName:    node.TypeName,
					Config:      adoptedCfg,
				}); perr == nil {
					if sim, serr := eng.Simulate(ctx, tx.SimulateReq{TxID: begAdopt.Branch.TxID, RefreshMode: "none"}); serr == nil {
						ticket.AdoptTxID = begAdopt.Branch.TxID
						ticket.AdoptPlanDigest = sim.PlanDigest
					}
				}
			}
		}

		// Closed-loop policy decision: auto-remediate reversible SECURITY_REGRESSION if permitted by agent_policies!
		if autoRemediate && cause == store.DriftCauseSecurityRegression && revertSim != nil &&
			revertSim.Policy.Allowed && !revertSim.Policy.ApprovalRequired && revertSim.Policy.MaxTier == risk.TierReversible {
			commitRes, cerr := eng.Commit(ctx, tx.CommitReq{
				TxID:           ticket.RevertTxID,
				PlanDigest:     ticket.RevertPlanDigest,
				IdempotencyKey: "drift-auto-" + ticketID,
			})
			if cerr == nil {
				if ticket.AdoptTxID != "" {
					_ = eng.Abort(ctx, ticket.AdoptTxID, "drift-adopter")
				}
				ticket.Status = store.DriftTicketAutoRemediated
				ticket.AutoRunID = commitRes.RunID
				ticket.ResolutionNote = fmt.Sprintf("automatically reverted security regression caused by %s (%s)", actor, eventName)
				ticket.UpdatedAt = eng.Now()
				_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
					NodeID: nid, Key: "last_drift_remediation",
					Value:  fmt.Sprintf("ticket=%s cause=SECURITY_REGRESSION auto_run=%s actor=%s", ticketID, commitRes.RunID, actor),
					Author: "drift-remediator",
				})
			}
		}

		if err := eng.Store.UpsertDriftTicket(ctx, ticket); err != nil {
			return nil, err
		}
		evKind := "drift.detected"
		evSev := "warn"
		evSummary := fmt.Sprintf("%s drift on %s (%s by %s) — revert/adopt proposals ready", cause, nid, eventName, actor)
		if ticket.Status == store.DriftTicketAutoRemediated {
			evKind = "drift.auto_remediated"
			evSev = "success"
			evSummary = fmt.Sprintf("auto-remediated %s on %s (run %s, caused by %s)", cause, nid, ticket.AutoRunID, actor)
		}
		eng.EmitEvent(ctx, store.AuditEvent{
			Kind:     evKind,
			Severity: evSev,
			Actor:    actor,
			NodeID:   nid,
			RunID:    ticket.AutoRunID,
			Summary:  evSummary,
			Payload: map[string]any{
				"ticket_id":       ticket.TicketID,
				"cause":           string(ticket.Cause),
				"status":          string(ticket.Status),
				"event_name":      ticket.EventName,
				"revert_tx_id":    ticket.RevertTxID,
				"adopt_tx_id":     ticket.AdoptTxID,
				"diffs":           diffs,
				"resolution_note": ticket.ResolutionNote,
			},
		})
		res.Tickets = append(res.Tickets, ticket)
	}

	return res, nil
}

// ResolveReq resolves an OPEN DriftTicket in a single agent/human call.
type ResolveReq struct {
	TicketID string `json:"ticket_id"`
	Choice   string `json:"choice"` // "revert" | "adopt" | "dismiss"
	Actor    string `json:"actor,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type ResolveResult struct {
	Ticket *store.DriftTicket `json:"ticket"`
	Commit *tx.CommitResult   `json:"commit,omitempty"`
}

func ResolveTicket(ctx context.Context, eng *tx.Engine, req ResolveReq) (*ResolveResult, error) {
	if req.TicketID == "" || req.Choice == "" {
		return nil, protocol.NewError(protocol.ErrInvalidArgument, "ticket_id and choice (revert|adopt|dismiss) are required", false, "provide ticket_id and choice", nil)
	}
	ticket, err := eng.Store.GetDriftTicket(ctx, req.TicketID)
	if err != nil {
		return nil, err
	}
	if ticket == nil {
		return nil, protocol.NewError(protocol.ErrNotFound, fmt.Sprintf("drift ticket %q not found", req.TicketID), false, "call drift.list to see active tickets", nil)
	}
	if ticket.Status != store.DriftTicketOpen {
		return nil, protocol.NewError(protocol.ErrTxStateInvalid, fmt.Sprintf("drift ticket %s is already %s", req.TicketID, ticket.Status), false, "no action needed", ticket)
	}

	actor := req.Actor
	if actor == "" {
		actor = "drift-resolver"
	}
	choice := strings.ToLower(strings.TrimSpace(req.Choice))

	switch choice {
	case "revert":
		if ticket.RevertTxID == "" {
			return nil, protocol.NewError(protocol.ErrTxStateInvalid, "ticket has no revert proposal branch", false, "inspect ticket", ticket)
		}
		cRes, err := eng.Commit(ctx, tx.CommitReq{
			TxID:           ticket.RevertTxID,
			PlanDigest:     ticket.RevertPlanDigest,
			IdempotencyKey: "drift-resolve-revert-" + ticket.TicketID,
		})
		if err != nil {
			return nil, err
		}
		if ticket.AdoptTxID != "" {
			_ = eng.Abort(ctx, ticket.AdoptTxID, "drift-adopter")
		}
		ticket.Status = store.DriftTicketResolvedRevert
		ticket.AutoRunID = cRes.RunID
		ticket.ResolutionNote = fmt.Sprintf("reverted by %s: %s", actor, req.Reason)
		ticket.UpdatedAt = eng.Now()
		if err := eng.Store.UpsertDriftTicket(ctx, ticket); err != nil {
			return nil, err
		}
		eng.EmitEvent(ctx, store.AuditEvent{
			Kind:     "drift.resolved",
			Severity: "success",
			Actor:    actor,
			NodeID:   ticket.NodeID,
			RunID:    cRes.RunID,
			TxID:     ticket.RevertTxID,
			Summary:  fmt.Sprintf("resolved drift %s on %s via REVERT (run %s): %s", ticket.TicketID, ticket.NodeID, cRes.RunID, req.Reason),
			Payload:  map[string]any{"ticket_id": ticket.TicketID, "choice": "revert", "status": string(ticket.Status), "reason": req.Reason},
		})
		return &ResolveResult{Ticket: ticket, Commit: cRes}, nil

	case "adopt":
		if ticket.AdoptTxID == "" {
			return nil, protocol.NewError(protocol.ErrTxStateInvalid, "ticket has no adopt proposal branch (resource may have been deleted)", false, "use choice='revert' or 'dismiss'", ticket)
		}
		// Persist adopted desired config directly via the pre-simulated Adopt CoW branch!
		// Even if live state already matches (NOOP cloud apply), we ensure DesiredConfig in GraphStore is updated cleanly.
		adoptPatches, err := eng.Store.ListTxPatches(ctx, ticket.AdoptTxID)
		if err != nil {
			return nil, err
		}
		cRes, err := eng.Commit(ctx, tx.CommitReq{
			TxID:           ticket.AdoptTxID,
			PlanDigest:     ticket.AdoptPlanDigest,
			IdempotencyKey: "drift-resolve-adopt-" + ticket.TicketID,
		})
		if err != nil {
			return nil, err
		}
		// If the adopt plan was a cloud NOOP (because live already matches!), update desired_config & status=CLEAN in GraphStore.
		if len(adoptPatches) > 0 {
			if curNode, err := eng.Store.GetNode(ctx, ticket.NodeID); err == nil && curNode != nil {
				curNode.DesiredConfig = adoptPatches[len(adoptPatches)-1].ConfigPatch
				curNode.Status = store.StatusClean
				curNode.UpdatedAt = eng.Now()
				_ = eng.Store.UpsertNode(ctx, curNode)
			}
		}
		if ticket.RevertTxID != "" {
			_ = eng.Abort(ctx, ticket.RevertTxID, "drift-remediator")
		}
		_, _ = eng.AnnotateNode(ctx, tx.AnnotateReq{
			NodeID: ticket.NodeID, Key: "adopted_breakglass",
			Value:  fmt.Sprintf("ticket=%s from=%s resolved_by=%s reason=%s", ticket.TicketID, ticket.ActorPrincipal, actor, req.Reason),
			Author: actor,
		})
		ticket.Status = store.DriftTicketResolvedAdopt
		ticket.AutoRunID = cRes.RunID
		ticket.ResolutionNote = fmt.Sprintf("adopted live state by %s: %s", actor, req.Reason)
		ticket.UpdatedAt = eng.Now()
		if err := eng.Store.UpsertDriftTicket(ctx, ticket); err != nil {
			return nil, err
		}
		eng.EmitEvent(ctx, store.AuditEvent{
			Kind:     "drift.resolved",
			Severity: "success",
			Actor:    actor,
			NodeID:   ticket.NodeID,
			RunID:    cRes.RunID,
			TxID:     ticket.AdoptTxID,
			Summary:  fmt.Sprintf("resolved drift %s on %s via ADOPT (from %s): %s", ticket.TicketID, ticket.NodeID, ticket.ActorPrincipal, req.Reason),
			Payload:  map[string]any{"ticket_id": ticket.TicketID, "choice": "adopt", "status": string(ticket.Status), "reason": req.Reason},
		})
		return &ResolveResult{Ticket: ticket, Commit: cRes}, nil

	case "dismiss":
		if ticket.RevertTxID != "" {
			_ = eng.Abort(ctx, ticket.RevertTxID, "drift-remediator")
		}
		if ticket.AdoptTxID != "" {
			_ = eng.Abort(ctx, ticket.AdoptTxID, "drift-adopter")
		}
		ticket.Status = store.DriftTicketDismissed
		ticket.ResolutionNote = fmt.Sprintf("dismissed by %s: %s", actor, req.Reason)
		ticket.UpdatedAt = eng.Now()
		if err := eng.Store.UpsertDriftTicket(ctx, ticket); err != nil {
			return nil, err
		}
		eng.EmitEvent(ctx, store.AuditEvent{
			Kind:     "drift.resolved",
			Severity: "info",
			Actor:    actor,
			NodeID:   ticket.NodeID,
			Summary:  fmt.Sprintf("dismissed drift %s on %s: %s", ticket.TicketID, ticket.NodeID, req.Reason),
			Payload:  map[string]any{"ticket_id": ticket.TicketID, "choice": "dismiss", "status": string(ticket.Status), "reason": req.Reason},
		})
		return &ResolveResult{Ticket: ticket}, nil

	default:
		return nil, protocol.NewError(protocol.ErrInvalidArgument, fmt.Sprintf("unknown choice %q (expected revert, adopt, or dismiss)", req.Choice), false, "use revert, adopt, or dismiss", nil)
	}
}

func classifyDriftCause(node *store.Node, newLive map[string]any, actor, userAgent string, anns []store.NodeAnnotation, extraInvs []oracle.InvariantSpec) store.DriftCause {
	// 1. Check built-in security invariants + caller invariants + pinned `require:<attr>=<val>` constraints!
	invs := []oracle.InvariantSpec{
		{Name: "no-public-buckets", Kind: "builtin:no_public_buckets"},
		{Name: "no-public-rds", Kind: "builtin:no_public_rds"},
		{Name: "no-unrestricted-ingress", Kind: "builtin:no_unrestricted_ingress"},
	}
	invs = append(invs, extraInvs...)
	for _, a := range anns {
		if a.Pinned && strings.HasPrefix(a.Key, "require:") {
			attr := strings.TrimPrefix(a.Key, "require:")
			invs = append(invs, oracle.InvariantSpec{
				Name:     "pinned:" + a.Key,
				Kind:     "attr_equals",
				NodeID:   node.NodeID,
				Attr:     attr,
				Expected: a.Value,
			})
		}
	}
	if newLive != nil {
		rep := oracle.EvaluateInvariants(invs, map[string]oracle.PlannedNodeView{
			node.NodeID: {
				NodeID:       node.NodeID,
				ProviderKey:  node.ProviderKey,
				TypeName:     node.TypeName,
				Action:       "UPDATE",
				PlannedState: newLive,
			},
		})
		if !rep.Passed {
			return store.DriftCauseSecurityRegression
		}
	}

	// 2. Check actor / userAgent causality (human console/CLI/SSO principals take precedence over .amazonaws.com suffix).
	lowActor := strings.ToLower(actor)
	lowUA := strings.ToLower(userAgent)
	if strings.Contains(lowActor, ":user/") || strings.Contains(lowActor, ":assumed-role/") ||
		strings.Contains(lowUA, "console") || strings.Contains(lowUA, "aws-cli") {
		if !strings.Contains(lowActor, "awsservicerole") {
			return store.DriftCauseHumanBreakglass
		}
	}
	if strings.Contains(lowUA, ".amazonaws.com") || strings.Contains(lowUA, "aws internal") || strings.Contains(lowActor, "awsservicerole") {
		return store.DriftCauseAWSManaged
	}
	return store.DriftCauseUnknown
}

func buildAdoptedConfig(priorDesired, newLive map[string]any, diffs []tx.AttrDiff, sc *provider.ResourceSchema) map[string]any {
	out := provider.DeepCloneMap(priorDesired)
	if out == nil {
		out = make(map[string]any)
	}
	changedKeys := make(map[string]bool, len(diffs))
	for _, d := range diffs {
		changedKeys[d.Path] = true
	}
	for k, v := range newLive {
		if v == nil {
			continue
		}
		// Only copy keys that are already in desired config OR actually drifted, and are writable per schema!
		_, inDesired := out[k]
		if !inDesired && !changedKeys[k] {
			continue
		}
		if sc != nil {
			attr, known := sc.Attributes[k]
			if !known || (attr.Computed && !attr.Optional && !attr.Required) {
				continue
			}
		}
		out[k] = v
	}
	return out
}

func extractCloudTrailIdentifiers(detail map[string]any) []string {
	seen := make(map[string]bool)
	var walk func(v any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for k, val := range tv {
				lk := strings.ToLower(k)
				if s, ok := val.(string); ok && len(s) >= 4 {
					if strings.Contains(lk, "id") || strings.Contains(lk, "arn") || strings.Contains(lk, "name") || strings.Contains(lk, "bucket") || strings.Contains(lk, "url") {
						seen[s] = true
					}
				}
				walk(val)
			}
		case []any:
			for _, item := range tv {
				walk(item)
			}
		}
	}
	walk(detail["requestParameters"])
	walk(detail["responseElements"])
	walk(detail["resources"])
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func nodeMatchesAnyID(n *store.Node, ids []string) bool {
	if n == nil || n.LiveState == nil {
		return false
	}
	raw, err := json.Marshal(n.LiveState)
	if err != nil {
		return false
	}
	s := string(raw)
	for _, id := range ids {
		if strings.Contains(s, id) {
			return true
		}
	}
	return false
}

func dedupSorted(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
