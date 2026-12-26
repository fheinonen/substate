package ui

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fheinonen/substate/v2/internal/blueprint"
	"github.com/fheinonen/substate/v2/internal/drift"
	"github.com/fheinonen/substate/v2/internal/graph"
	"github.com/fheinonen/substate/v2/internal/protocol"
	"github.com/fheinonen/substate/v2/internal/store"
	"github.com/fheinonen/substate/v2/internal/tx"
)

//go:embed index.html
var indexHTML []byte

// OperatorFreezePolicyID is the well-known AgentPolicy ID toggled by the Mission Control
// emergency kill-switch to immediately halt all agent mutations without affecting human rollbacks.
const OperatorFreezePolicyID = "__operator_freeze__"

// Server serves the real-time Mission Control web dashboard, SSE event stream, and
// human-in-the-loop control APIs directly out of the single substate binary.
type Server struct {
	Engine       *tx.Engine
	PollInterval time.Duration
}

// NewServer constructs a Mission Control HTTP server backed by eng.
func NewServer(eng *tx.Engine) *Server {
	return &Server{
		Engine:       eng,
		PollInterval: 250 * time.Millisecond,
	}
}

// BranchView enriches a store.TxBranch with its parsed sensitive-masked PlanSummaryJSON preview.
type BranchView struct {
	*store.TxBranch
	PlanPreview map[string]any `json:"plan_preview,omitempty"`
}

// DriftTicketView enriches a store.DriftTicket with its parsed sensitive-masked Diffs array.
type DriftTicketView struct {
	store.DriftTicket
	Diffs []any `json:"diffs,omitempty"`
}

// SnapshotResponse is the full sensitive-masked state snapshot returned by GET /api/snapshot.
type SnapshotResponse struct {
	ServerTime         int64                    `json:"server_time"`
	Frozen             bool                     `json:"frozen"`
	LatestSeq          int64                    `json:"latest_seq"`
	Nodes              []*graph.NodeView        `json:"nodes"`
	Edges              []store.Edge             `json:"edges"`
	Branches           []BranchView             `json:"branches"`
	DriftTickets       []DriftTicketView        `json:"drift_tickets"`
	BlueprintInstances []blueprint.InstanceView `json:"blueprint_instances"`
	ActiveLeases       []store.Lease            `json:"active_leases"`
	ActiveClaims       []store.SubgraphClaim    `json:"active_claims"`
	Policies           []store.AgentPolicy      `json:"policies"`
	RecentRuns         []store.RunSummary       `json:"recent_runs"`
	Events             []store.AuditEvent       `json:"events"`
	Counts             map[string]int           `json:"counts"`
}

// Handler returns the HTTP handler for the Mission Control UI and APIs.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/snapshot", s.handleSnapshot)
	mux.HandleFunc("/api/events", s.handleEventsSSE)
	mux.HandleFunc("/api/tx/approve", s.handleApprove)
	mux.HandleFunc("/api/tx/abort", s.handleAbort)
	mux.HandleFunc("/api/tx/rollback", s.handleRollback)
	mux.HandleFunc("/api/drift/resolve", s.handleDriftResolve)
	mux.HandleFunc("/api/policy/freeze", s.handleFreeze)
	mux.HandleFunc("/api/blueprint/upgrade", s.handleBlueprintUpgrade)
	mux.HandleFunc("/api/blueprint/destroy", s.handleBlueprintDestroy)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET")
		return
	}
	ctx := r.Context()
	now := s.Engine.Now()

	nodes, err := s.Engine.QueryNodes(ctx, store.NodeFilter{})
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if nodes == nil {
		nodes = []*graph.NodeView{}
	}

	edges, err := s.Engine.Store.ListEdges(ctx)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if edges == nil {
		edges = []store.Edge{}
	}

	rawBranches, err := s.Engine.Store.ListTxBranches(ctx, "")
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	sort.Slice(rawBranches, func(i, j int) bool {
		if rawBranches[i].UpdatedAt != rawBranches[j].UpdatedAt {
			return rawBranches[i].UpdatedAt > rawBranches[j].UpdatedAt
		}
		return rawBranches[i].TxID > rawBranches[j].TxID
	})
	branches := make([]BranchView, 0, len(rawBranches))
	historicalCount := 0
	pendingApprovals := 0
	activeBranches := 0
	for _, b := range rawBranches {
		isActive := b.Status == store.TxOpen || b.Status == store.TxSimulated || b.Status == store.TxApproved
		if !isActive {
			if historicalCount >= 12 {
				continue
			}
			historicalCount++
		} else {
			activeBranches++
		}
		var preview map[string]any
		if strings.TrimSpace(b.PlanSummaryJSON) != "" {
			_ = json.Unmarshal([]byte(b.PlanSummaryJSON), &preview)
		}
		if b.Status == store.TxSimulated && preview != nil {
			if reqApp, ok := preview["approval_required"].(bool); ok && reqApp {
				pendingApprovals++
			}
		}
		branches = append(branches, BranchView{
			TxBranch:    b,
			PlanPreview: preview,
		})
	}

	rawTickets, err := s.Engine.Store.ListDriftTickets(ctx, "")
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	sort.Slice(rawTickets, func(i, j int) bool {
		io := rawTickets[i].Status == store.DriftTicketOpen
		jo := rawTickets[j].Status == store.DriftTicketOpen
		if io != jo {
			return io
		}
		return rawTickets[i].UpdatedAt > rawTickets[j].UpdatedAt
	})
	tickets := make([]DriftTicketView, 0, len(rawTickets))
	openTickets := 0
	for _, t := range rawTickets {
		if t.Status == store.DriftTicketOpen {
			openTickets++
		}
		var diffs []any
		if strings.TrimSpace(t.DiffJSON) != "" {
			_ = json.Unmarshal([]byte(t.DiffJSON), &diffs)
		}
		tickets = append(tickets, DriftTicketView{
			DriftTicket: t,
			Diffs:       diffs,
		})
	}

	leases, err := s.Engine.Store.ListActiveLeases(ctx, now)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if leases == nil {
		leases = []store.Lease{}
	}

	claims, err := s.Engine.Store.ListActiveClaims(ctx, nil, now)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if claims == nil {
		claims = []store.SubgraphClaim{}
	}

	policies, err := s.Engine.Store.ListPolicies(ctx)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if policies == nil {
		policies = []store.AgentPolicy{}
	}
	frozen := false
	for _, p := range policies {
		if p.PolicyID == OperatorFreezePolicyID && p.Enabled {
			frozen = true
			break
		}
	}

	recentRuns, err := s.Engine.Store.ListRecentRuns(ctx, 25)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if recentRuns == nil {
		recentRuns = []store.RunSummary{}
	}

	// Fetch recent events (tail up to last 150 events).
	allEvents, err := s.Engine.Store.ListAuditEventsSince(ctx, 0, 500)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if len(allEvents) > 150 {
		allEvents = allEvents[len(allEvents)-150:]
	}
	if allEvents == nil {
		allEvents = []store.AuditEvent{}
	}
	var latestSeq int64
	for _, ev := range allEvents {
		if ev.Seq > latestSeq {
			latestSeq = ev.Seq
		}
	}

	bpInstances, err := blueprint.ListInstances(ctx, s.Engine, "")
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	if bpInstances == nil {
		bpInstances = []blueprint.InstanceView{}
	}
	outdatedBlueprints := 0
	for _, bi := range bpInstances {
		if bi.Outdated {
			outdatedBlueprints++
		}
	}

	cleanCount, driftedCount, inFlightCount := 0, 0, 0
	for _, n := range nodes {
		switch n.Status {
		case store.StatusClean:
			cleanCount++
		case store.StatusDrifted:
			driftedCount++
		case store.StatusInFlight:
			inFlightCount++
		}
	}

	writeJSON(w, http.StatusOK, SnapshotResponse{
		ServerTime:         now,
		Frozen:             frozen,
		LatestSeq:          latestSeq,
		Nodes:              nodes,
		Edges:              edges,
		Branches:           branches,
		DriftTickets:       tickets,
		BlueprintInstances: bpInstances,
		ActiveLeases:       leases,
		ActiveClaims:       claims,
		Policies:           policies,
		RecentRuns:         recentRuns,
		Events:             allEvents,
		Counts: map[string]int{
			"nodes_total":         len(nodes),
			"nodes_clean":         cleanCount,
			"nodes_drifted":       driftedCount,
			"nodes_in_flight":     inFlightCount,
			"pending_approvals":   pendingApprovals,
			"active_branches":     activeBranches,
			"open_drift":          openTickets,
			"active_leases":       len(leases),
			"active_claims":       len(claims),
			"blueprint_instances": len(bpInstances),
			"outdated_blueprints": outdatedBlueprints,
		},
	})
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErrorJSON(w, http.StatusInternalServerError, "STREAMING_UNSUPPORTED", "HTTP streaming unsupported")
		return
	}

	var lastSeq int64
	if q := r.URL.Query().Get("after_seq"); q != "" {
		if parsed, err := strconv.ParseInt(q, 10, 64); err == nil && parsed >= 0 {
			lastSeq = parsed
		}
	} else if lid := r.Header.Get("Last-Event-ID"); lid != "" {
		if parsed, err := strconv.ParseInt(lid, 10, 64); err == nil && parsed >= 0 {
			lastSeq = parsed
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Subscribe BEFORE initial catch-up so we never miss an in-process event during startup.
	subCh, unsub := s.Engine.Subscribe()
	defer unsub()

	sendEvent := func(ev store.AuditEvent) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "id: %d\nevent: audit\ndata: %s\n\n", ev.Seq, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	drainFromStore := func(ctx context.Context) bool {
		for {
			evs, err := s.Engine.Store.ListAuditEventsSince(ctx, lastSeq, 100)
			if err != nil || len(evs) == 0 {
				return true
			}
			for _, ev := range evs {
				if ev.Seq <= lastSeq {
					continue
				}
				if !sendEvent(ev) {
					return false
				}
				lastSeq = ev.Seq
			}
			if len(evs) < 100 {
				return true
			}
		}
	}

	// Initial hello comment + immediate flush so clients receive headers right away.
	if _, err := fmt.Fprintf(w, ": connected after_seq=%d\n\n", lastSeq); err != nil {
		return
	}
	flusher.Flush()

	ctx := r.Context()
	if !drainFromStore(ctx) {
		return
	}

	pollInterval := s.PollInterval
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	pollTicker := time.NewTicker(pollInterval)
	defer pollTicker.Stop()

	pingTicker := time.NewTicker(15 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-subCh:
			// Instant wakeup on in-process event; drain from store for strict monotonic seq ordering.
			if !drainFromStore(ctx) {
				return
			}
		case <-pollTicker.C:
			// Cross-process DB tailing (e.g., separate `substate mcp` or CLI processes).
			if !drainFromStore(ctx) {
				return
			}
		case <-pingTicker.C:
			if _, err := fmt.Fprintf(w, ": ping %d\n\n", time.Now().Unix()); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req tx.ApproveReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Approver) == "" {
		req.Approver = "human-operator"
	}
	app, err := s.Engine.Approve(r.Context(), req)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (s *Server) handleAbort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req struct {
		TxID  string `json:"tx_id"`
		Actor string `json:"actor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Actor) == "" {
		req.Actor = "human-operator"
	}
	if err := s.Engine.Abort(r.Context(), req.TxID, req.Actor); err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"aborted": true, "tx_id": req.TxID})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req struct {
		RunID string `json:"run_id"`
		Actor string `json:"actor"`
		Force bool   `json:"force"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Actor) == "" {
		req.Actor = "human-operator"
	}
	res, err := s.Engine.Rollback(r.Context(), tx.RollbackReq{
		RunID:   req.RunID,
		AgentID: req.Actor,
		Force:   req.Force,
	})
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDriftResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req drift.ResolveReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Actor) == "" {
		req.Actor = "human-operator"
	}
	res, err := drift.ResolveTicket(r.Context(), s.Engine, req)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFreeze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req struct {
		Frozen bool   `json:"frozen"`
		Actor  string `json:"actor"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "human-operator"
	}
	pol := &store.AgentPolicy{
		PolicyID:     OperatorFreezePolicyID,
		AgentPattern: "*",
		DenyTiers:    []string{"REVERSIBLE", "DISRUPTIVE", "IRREVERSIBLE"},
		Enabled:      req.Frozen,
		UpdatedBy:    actor,
	}
	saved, err := s.Engine.SetPolicy(r.Context(), pol)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"frozen": req.Frozen,
		"policy": saved,
	})
}

func (s *Server) handleBlueprintUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req struct {
		BlueprintID string   `json:"blueprint_id"`
		FromVersion string   `json:"from_version"`
		ToVersion   string   `json:"to_version"`
		Instances   []string `json:"instances"`
		Actor       string   `json:"actor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "human-operator"
	}
	upg, err := blueprint.Upgrade(r.Context(), s.Engine, blueprint.UpgradeReq{
		AgentID:     actor,
		BlueprintID: req.BlueprintID,
		FromVersion: req.FromVersion,
		ToVersion:   req.ToVersion,
		Instances:   req.Instances,
	})
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	sim, err := s.Engine.Simulate(r.Context(), tx.SimulateReq{TxID: upg.TxID, RefreshMode: "none"})
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"upgrade":    upg,
		"simulation": sim,
	})
}

func (s *Server) handleBlueprintDestroy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST")
		return
	}
	var req struct {
		BlueprintID string `json:"blueprint_id"`
		Instance    string `json:"instance"`
		Actor       string `json:"actor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "human-operator"
	}
	des, err := blueprint.Destroy(r.Context(), s.Engine, blueprint.DestroyReq{
		AgentID:     actor,
		BlueprintID: req.BlueprintID,
		Instance:    req.Instance,
	})
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	sim, err := s.Engine.Simulate(r.Context(), tx.SimulateReq{TxID: des.TxID, RefreshMode: "none"})
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"destroy":    des,
		"simulation": sim,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErrorJSON(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}

func writeEngineErr(w http.ResponseWriter, err error) {
	var ae *protocol.AgentError
	if errors.As(err, &ae) {
		status := http.StatusBadRequest
		switch ae.Code {
		case protocol.ErrNotFound:
			status = http.StatusNotFound
		case protocol.ErrSubgraphLocked, protocol.ErrClaimConflict, protocol.ErrPlanDigestMismatch, protocol.ErrRollbackConflict, protocol.ErrTxStateInvalid:
			status = http.StatusConflict
		case protocol.ErrPolicyBlocked, protocol.ErrApprovalRequired:
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": ae})
		return
	}
	writeErrorJSON(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
}
