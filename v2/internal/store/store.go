package store

import (
	"context"
	"encoding/json"
	"strings"
)

// NodeStatus represents the persisted lifecycle state of a graph node.
type NodeStatus string

const (
	StatusClean    NodeStatus = "CLEAN"
	StatusDrifted  NodeStatus = "DRIFTED"
	StatusInFlight NodeStatus = "IN_FLIGHT"
	StatusOrphaned NodeStatus = "ORPHANED"
	StatusDeleted  NodeStatus = "DELETED"
)

// TxStatus represents the lifecycle state of a Copy-on-Write transaction branch.
type TxStatus string

const (
	TxOpen      TxStatus = "OPEN"
	TxSimulated TxStatus = "SIMULATED"
	TxApproved  TxStatus = "APPROVED"
	TxCommitted TxStatus = "COMMITTED"
	TxAborted   TxStatus = "ABORTED"
)

// PatchOpType identifies the mutation operation stored in a transaction branch.
type PatchOpType string

const (
	PatchUpsert     PatchOpType = "UPSERT"
	PatchAttrs      PatchOpType = "PATCH_ATTRS"
	PatchDelete     PatchOpType = "DELETE"
	PatchImportNode PatchOpType = "IMPORT"
)

// Node is a managed infrastructure resource in the persisted GraphStore.
type Node struct {
	NodeID          string         `json:"node_id"`
	AccountID       string         `json:"account_id"`
	Region          string         `json:"region"`
	ProviderKey     string         `json:"provider_key"`
	ProviderVersion string         `json:"provider_version,omitempty"`
	TypeName        string         `json:"type_name"`
	SchemaVersion   int64          `json:"schema_version"`
	DesiredConfig   map[string]any `json:"desired_config,omitempty"`
	LiveState       map[string]any `json:"live_state,omitempty"`
	PrivateState    []byte         `json:"private_state,omitempty"`
	Identity        map[string]any `json:"identity,omitempty"`
	Status          NodeStatus     `json:"status"`
	FencingToken    int64          `json:"fencing_token"`
	LastObservedAt  int64          `json:"last_observed_at"`
	UpdatedAt       int64          `json:"updated_at"`
}

// Edge represents a directed dependency: FromNodeID depends on ToNodeID.
type Edge struct {
	FromNodeID string `json:"from_node_id"`
	ToNodeID   string `json:"to_node_id"`
	AttrPath   string `json:"attr_path,omitempty"`
	Kind       string `json:"kind,omitempty"` // "ref" | "explicit"
}

// Lease is a fencing-token-protected write lock on a single node.
type Lease struct {
	NodeID       string `json:"node_id"`
	HolderID     string `json:"holder_id"`
	RunID        string `json:"run_id"`
	FencingToken int64  `json:"fencing_token"`
	AcquiredAt   int64  `json:"acquired_at"`
	ExpiresAt    int64  `json:"expires_at"`
}

// LeaseConflict describes an existing non-expired lease blocking acquisition.
type LeaseConflict struct {
	NodeID     string `json:"node_id"`
	HolderID   string `json:"holder_id"`
	RunID      string `json:"run_id"`
	ExpiresAt  int64  `json:"expires_at"`
	RetryAfter int64  `json:"retry_after_sec"`
}

// WALIntent records a write-ahead intent before issuing a cloud mutation.
type WALIntent struct {
	IntentID     string         `json:"intent_id"`
	RunID        string         `json:"run_id"`
	NodeID       string         `json:"node_id"`
	Action       string         `json:"action"`
	FencingToken int64          `json:"fencing_token"`
	PlannedState map[string]any `json:"planned_state,omitempty"`
	Status       string         `json:"status"` // PENDING | APPLIED | FAILED | ROLLED_BACK
	ErrorMessage string         `json:"error_message,omitempty"`
	CreatedAt    int64          `json:"created_at"`
	UpdatedAt    int64          `json:"updated_at"`
}

// IdempotencyStatus tracks Stripe-style idempotency key execution state.
type IdempotencyStatus string

const (
	IdemInProgress IdempotencyStatus = "IN_PROGRESS"
	IdemCompleted  IdempotencyStatus = "COMPLETED"
	IdemFailed     IdempotencyStatus = "FAILED"
)

// IdempotencyRecord persists an idempotency key and its cached commit outcome.
type IdempotencyRecord struct {
	Key          string            `json:"key"`
	RequestHash  string            `json:"request_hash"`
	Status       IdempotencyStatus `json:"status"`
	RunID        string            `json:"run_id,omitempty"`
	ResponseJSON string            `json:"response_json,omitempty"`
	CreatedAt    int64             `json:"created_at"`
	ExpiresAt    int64             `json:"expires_at"`
	UpdatedAt    int64             `json:"updated_at"`
}

// IdempotencyBeginOutcome classifies the atomic result of BeginIdempotencyKey.
type IdempotencyBeginOutcome string

const (
	IdemOutcomeAcquired   IdempotencyBeginOutcome = "ACQUIRED"
	IdemOutcomeReplay     IdempotencyBeginOutcome = "REPLAY"
	IdemOutcomeInProgress IdempotencyBeginOutcome = "IN_PROGRESS"
	IdemOutcomeConflict   IdempotencyBeginOutcome = "CONFLICT"
)

type IdempotencyBeginResult struct {
	Outcome  IdempotencyBeginOutcome `json:"outcome"`
	Existing *IdempotencyRecord      `json:"existing,omitempty"`
}

// ObserverHeartbeat records scoped background observer liveness.
type ObserverHeartbeat struct {
	ObserverID      string `json:"observer_id"`
	Mode            string `json:"mode"` // "event" | "sweep" | "hybrid"
	ScopeProvider   string `json:"scope_provider"`
	ScopeAccount    string `json:"scope_account"`
	ScopeRegion     string `json:"scope_region"`
	LastHeartbeatAt int64  `json:"last_heartbeat_at"`
	LastSweepAt     int64  `json:"last_sweep_at"`
	Status          string `json:"status"`
}

// TxBranch represents an isolated Copy-on-Write speculative state branch.
type TxBranch struct {
	TxID              string   `json:"tx_id"`
	AgentID           string   `json:"agent_id"`
	BaseSnapshotToken int64    `json:"base_snapshot_token"`
	Status            TxStatus `json:"status"`
	Description       string   `json:"description,omitempty"`
	PlanDigest        string   `json:"plan_digest,omitempty"`
	PlanSummaryJSON   string   `json:"plan_summary_json,omitempty"`
	CreatedAt         int64    `json:"created_at"`
	UpdatedAt         int64    `json:"updated_at"`
	ExpiresAt         int64    `json:"expires_at"`
}

// TxPatch is a single typed delta recorded on a Copy-on-Write branch.
type TxPatch struct {
	PatchID         int64          `json:"patch_id"`
	TxID            string         `json:"tx_id"`
	Seq             int64          `json:"seq"`
	Op              PatchOpType    `json:"op"`
	NodeID          string         `json:"node_id"`
	AccountID       string         `json:"account_id,omitempty"`
	Region          string         `json:"region,omitempty"`
	ProviderKey     string         `json:"provider_key,omitempty"`
	ProviderVersion string         `json:"provider_version,omitempty"`
	TypeName        string         `json:"type_name,omitempty"`
	ConfigPatch     map[string]any `json:"config_patch,omitempty"`
	RemoveAttrs     []string       `json:"remove_attrs,omitempty"`
	ExplicitDeps    []string       `json:"explicit_deps,omitempty"`
	CreatedAt       int64          `json:"created_at"`
}

// SubgraphClaim is an advisory pre-edit claim so concurrent agents coordinate before planning.
type SubgraphClaim struct {
	ClaimID    string `json:"claim_id"`
	AgentID    string `json:"agent_id"`
	TxID       string `json:"tx_id,omitempty"`
	NodeID     string `json:"node_id"`
	Intent     string `json:"intent,omitempty"`
	AcquiredAt int64  `json:"acquired_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

// NodeAnnotation stores institutional memory, ownership, and pinned safety constraints on a node.
type NodeAnnotation struct {
	AnnotationID string `json:"annotation_id"`
	NodeID       string `json:"node_id"`
	Key          string `json:"key"`
	Value        string `json:"value"`
	Pinned       bool   `json:"pinned"`
	Author       string `json:"author"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// AgentPolicy is a DB-enforced, non-overridable capability policy bound to agent identities.
type AgentPolicy struct {
	PolicyID             string   `json:"policy_id"`
	AgentPattern         string   `json:"agent_pattern"`
	AllowedNodePrefixes  []string `json:"allowed_node_prefixes,omitempty"`
	DeniedNodePrefixes   []string `json:"denied_node_prefixes,omitempty"`
	ProtectedTypes       []string `json:"protected_types,omitempty"`
	MaxMutations         int      `json:"max_mutations,omitempty"`
	MaxReversibilityAuto string   `json:"max_reversibility_auto,omitempty"` // REVERSIBLE | DISRUPTIVE | IRREVERSIBLE
	RequireApprovalTiers []string `json:"require_approval_tiers,omitempty"`
	DenyTiers            []string `json:"deny_tiers,omitempty"`
	Enabled              bool     `json:"enabled"`
	UpdatedBy            string   `json:"updated_by,omitempty"`
	UpdatedAt            int64    `json:"updated_at"`
}

// TxApproval binds a human/policy approver's sign-off to an exact (tx_id, plan_digest).
type TxApproval struct {
	ApprovalID string `json:"approval_id"`
	TxID       string `json:"tx_id"`
	PlanDigest string `json:"plan_digest"`
	Approver   string `json:"approver"`
	Reason     string `json:"reason,omitempty"`
	ApprovedAt int64  `json:"approved_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

// RunSnapshot records the pre-commit and post-commit fencing state of each node in a run for rollback.
type RunSnapshot struct {
	RunID                 string         `json:"run_id"`
	TxID                  string         `json:"tx_id"`
	NodeID                string         `json:"node_id"`
	Action                string         `json:"action"` // CREATE | UPDATE | DELETE | REPLACE
	ProviderKey           string         `json:"provider_key"`
	TypeName              string         `json:"type_name"`
	AccountID             string         `json:"account_id"`
	Region                string         `json:"region"`
	PriorDesired          map[string]any `json:"prior_desired,omitempty"`
	PriorLive             map[string]any `json:"prior_live,omitempty"`
	PriorPrivate          []byte         `json:"prior_private,omitempty"`
	PriorIdentity         map[string]any `json:"prior_identity,omitempty"`
	PriorFencingToken     int64          `json:"prior_fencing_token"`
	CommittedFencingToken int64          `json:"committed_fencing_token"`
	CreatedAt             int64          `json:"created_at"`
}

// DriftCause classifies the root cause and actor behind live cloud drift.
type DriftCause string

const (
	DriftCauseSelfEcho           DriftCause = "SELF_ECHO"
	DriftCauseAWSManaged         DriftCause = "AWS_MANAGED"
	DriftCauseSecurityRegression DriftCause = "SECURITY_REGRESSION"
	DriftCauseHumanBreakglass    DriftCause = "HUMAN_BREAKGLASS"
	DriftCauseUnknown            DriftCause = "UNKNOWN"
)

// DriftTicketStatus tracks the lifecycle of a causal drift triage ticket.
type DriftTicketStatus string

const (
	DriftTicketOpen           DriftTicketStatus = "OPEN"
	DriftTicketAutoRemediated DriftTicketStatus = "AUTO_REMEDIATED"
	DriftTicketResolvedRevert DriftTicketStatus = "RESOLVED_REVERT"
	DriftTicketResolvedAdopt  DriftTicketStatus = "RESOLVED_ADOPT"
	DriftTicketDismissed      DriftTicketStatus = "DISMISSED"
)

// DriftTicket represents a triaged drift event paired with pre-simulated REVERT and ADOPT CoW branches.
type DriftTicket struct {
	TicketID         string            `json:"ticket_id"`
	NodeID           string            `json:"node_id"`
	Cause            DriftCause        `json:"cause"`
	ActorPrincipal   string            `json:"actor_principal,omitempty"`
	UserAgent        string            `json:"user_agent,omitempty"`
	EventName        string            `json:"event_name,omitempty"`
	EventTime        int64             `json:"event_time"`
	DiffJSON         string            `json:"diff_json,omitempty"`
	RevertTxID       string            `json:"revert_tx_id,omitempty"`
	RevertPlanDigest string            `json:"revert_plan_digest,omitempty"`
	AdoptTxID        string            `json:"adopt_tx_id,omitempty"`
	AdoptPlanDigest  string            `json:"adopt_plan_digest,omitempty"`
	Status           DriftTicketStatus `json:"status"`
	AutoRunID        string            `json:"auto_run_id,omitempty"`
	ResolutionNote   string            `json:"resolution_note,omitempty"`
	CreatedAt        int64             `json:"created_at"`
	UpdatedAt        int64             `json:"updated_at"`
}

// BlueprintRecord stores a versioned, typed Infrastructure Graph Blueprint in the GraphStore.
type BlueprintRecord struct {
	BlueprintID string `json:"blueprint_id"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	SpecJSON    string `json:"spec_json"`
	UpdatedBy   string `json:"updated_by,omitempty"`
	UpdatedAt   int64  `json:"updated_at"`
}

// BlueprintInstance tracks a deployed instance of a Typed Graph Blueprint (native or tfmodule-backed),
// storing its parameters, member node IDs, typed outputs, locked attributes, and rendered base config
// for 3-way override-preserving reconfigurations and fleet upgrades.
type BlueprintInstance struct {
	InstanceKey  string                    `json:"instance_key"` // "<blueprint_id>/<instance>"
	BlueprintID  string                    `json:"blueprint_id"`
	Instance     string                    `json:"instance"`
	Version      string                    `json:"version"`
	Params       map[string]any            `json:"params,omitempty"`
	NodeIDs      []string                  `json:"node_ids,omitempty"`
	Outputs      map[string]any            `json:"outputs,omitempty"`
	RenderedBase map[string]map[string]any `json:"rendered_base,omitempty"`
	LockedAttrs  map[string][]string       `json:"locked_attrs,omitempty"`
	Status       string                    `json:"status"` // ACTIVE | DESTROYING | DESTROYED
	UpdatedBy    string                    `json:"updated_by,omitempty"`
	CreatedAt    int64                     `json:"created_at"`
	UpdatedAt    int64                     `json:"updated_at"`
}

// NodeFilter filters ListNodes / QueryNodes results.
type NodeFilter struct {
	Prefix      string     `json:"prefix,omitempty"`
	TypeName    string     `json:"type_name,omitempty"`
	ProviderKey string     `json:"provider_key,omitempty"`
	AccountID   string     `json:"account_id,omitempty"`
	Region      string     `json:"region,omitempty"`
	Status      NodeStatus `json:"status,omitempty"`
}

// Store is the transactional GraphStore contract implemented by both SQLite and Postgres.
type Store interface {
	Close() error

	// Core Nodes & Edges
	UpsertNode(ctx context.Context, node *Node) error
	GetNode(ctx context.Context, nodeID string) (*Node, error)
	GetNodesByIDs(ctx context.Context, nodeIDs []string) ([]*Node, error)
	ListNodes(ctx context.Context, filter NodeFilter) ([]*Node, error)
	DeleteNode(ctx context.Context, nodeID string) error
	CommitNodeStateFenced(ctx context.Context, node *Node, expectedFencingToken int64) error
	MarkNodeObserved(ctx context.Context, nodeID string, live map[string]any, private []byte, identity map[string]any, status NodeStatus, observedAt int64) error
	ReplaceNodeEdges(ctx context.Context, fromNodeID string, edges []Edge) error
	ListEdges(ctx context.Context) ([]Edge, error)
	MaxFencingToken(ctx context.Context) (int64, error)

	// Subgraph Leases (Fenced)
	AcquireSubgraphLease(ctx context.Context, nodeIDs []string, holderID, runID string, ttlSec, nowSec int64) (map[string]int64, []LeaseConflict, error)
	RenewLease(ctx context.Context, nodeIDs []string, holderID, runID string, ttlSec, nowSec int64) error
	ReleaseLease(ctx context.Context, nodeIDs []string, holderID, runID string) error
	ListActiveLeases(ctx context.Context, nowSec int64) ([]Lease, error)

	// WAL Intents
	RecordWALIntent(ctx context.Context, intent *WALIntent) error
	UpdateWALIntent(ctx context.Context, intentID, status, errMsg string, updatedAt int64) error
	ListWALIntents(ctx context.Context, runID string) ([]WALIntent, error)

	// Stripe-style Idempotency Keys
	BeginIdempotencyKey(ctx context.Context, key, reqHash, runID string, lockTTLSec, nowSec int64) (*IdempotencyBeginResult, error)
	RenewIdempotencyKey(ctx context.Context, key, runID string, lockTTLSec, nowSec int64) error
	CompleteIdempotencyKey(ctx context.Context, key, runID string, status IdempotencyStatus, responseJSON string, retentionTTLSec, nowSec int64) error
	GetIdempotencyKey(ctx context.Context, key string) (*IdempotencyRecord, error)

	// Scoped Observer Heartbeats
	UpsertObserverHeartbeat(ctx context.Context, hb *ObserverHeartbeat) error
	ListObserverHeartbeats(ctx context.Context) ([]ObserverHeartbeat, error)

	// Copy-on-Write Transaction Branches & Patches
	CreateTxBranch(ctx context.Context, branch *TxBranch) error
	GetTxBranch(ctx context.Context, txID string) (*TxBranch, error)
	ListTxBranches(ctx context.Context, status TxStatus) ([]*TxBranch, error)
	UpdateTxBranch(ctx context.Context, branch *TxBranch) error
	AppendTxPatch(ctx context.Context, patch *TxPatch) error
	ListTxPatches(ctx context.Context, txID string) ([]*TxPatch, error)

	// Pre-Edit Advisory Subgraph Claims
	AcquireClaims(ctx context.Context, agentID, txID, intent string, nodeIDs []string, ttlSec, nowSec int64) ([]SubgraphClaim, []SubgraphClaim, error)
	ReleaseClaims(ctx context.Context, agentID, txID string, nodeIDs []string) error
	ListActiveClaims(ctx context.Context, nodeIDs []string, nowSec int64) ([]SubgraphClaim, error)

	// Node Provenance & Institutional Memory Annotations
	UpsertAnnotation(ctx context.Context, ann *NodeAnnotation) error
	ListAnnotations(ctx context.Context, nodeIDs []string) ([]NodeAnnotation, error)

	// Non-Overridable Agent Capability Policies
	UpsertPolicy(ctx context.Context, pol *AgentPolicy) error
	ListPolicies(ctx context.Context) ([]AgentPolicy, error)

	// Cryptographic / Digest-Bound Human Approvals
	RecordApproval(ctx context.Context, app *TxApproval) error
	GetApproval(ctx context.Context, txID, planDigest string, nowSec int64) (*TxApproval, error)

	// Fenced Transactional Rollback Snapshots
	SaveRunSnapshot(ctx context.Context, snap *RunSnapshot) error
	UpdateRunSnapshotCommittedToken(ctx context.Context, runID, nodeID string, committedToken int64) error
	ListRunSnapshots(ctx context.Context, runID string) ([]RunSnapshot, error)

	// Causal Drift Triage Tickets
	UpsertDriftTicket(ctx context.Context, ticket *DriftTicket) error
	GetDriftTicket(ctx context.Context, ticketID string) (*DriftTicket, error)
	ListDriftTickets(ctx context.Context, status DriftTicketStatus) ([]DriftTicket, error)

	// Versioned Typed Graph Blueprints & First-Class Instances
	UpsertBlueprint(ctx context.Context, bp *BlueprintRecord) error
	GetBlueprint(ctx context.Context, blueprintID, version string) (*BlueprintRecord, error)
	ListBlueprints(ctx context.Context) ([]BlueprintRecord, error)
	UpsertBlueprintInstance(ctx context.Context, inst *BlueprintInstance) error
	GetBlueprintInstance(ctx context.Context, blueprintID, instance string) (*BlueprintInstance, error)
	ListBlueprintInstances(ctx context.Context, blueprintID string) ([]BlueprintInstance, error)
	DeleteBlueprintInstance(ctx context.Context, blueprintID, instance string) error

	// Persistent Real-Time Audit Event Log (cross-process SSE / watch tailing)
	AppendAuditEvent(ctx context.Context, ev *AuditEvent) error
	ListAuditEventsSince(ctx context.Context, afterSeq int64, limit int) ([]AuditEvent, error)
	ListRecentRuns(ctx context.Context, limit int) ([]RunSummary, error)
}

// AuditEvent is an append-only, sensitive-masked real-time event persisted in the GraphStore
// so `substate ui` (SSE) and `substate watch` stream live activity across all agent processes.
type AuditEvent struct {
	Seq       int64          `json:"seq"`
	EventID   string         `json:"event_id"`
	Timestamp int64          `json:"timestamp"`
	Kind      string         `json:"kind"`     // tx.begin | tx.patch | tx.simulate | tx.approve | tx.commit.start | tx.commit.node | tx.commit.done | tx.rollback | tx.abort | tx.rebase | claim.acquire | oracle.failed | drift.detected | drift.auto_remediated | drift.resolved | policy.updated
	Severity  string         `json:"severity"` // info | warn | critical | success
	Actor     string         `json:"actor,omitempty"`
	TxID      string         `json:"tx_id,omitempty"`
	RunID     string         `json:"run_id,omitempty"`
	NodeID    string         `json:"node_id,omitempty"`
	RiskTier  string         `json:"risk_tier,omitempty"`
	Summary   string         `json:"summary"`
	Payload   map[string]any `json:"payload,omitempty"`
}

// RunSummary summarizes a committed run from run_snapshots for live operator rollback UI.
type RunSummary struct {
	RunID     string   `json:"run_id"`
	TxID      string   `json:"tx_id"`
	NodeCount int      `json:"node_count"`
	Nodes     []string `json:"nodes"`
	CreatedAt int64    `json:"created_at"`
}

// OpenStore dispatches a DSN to Postgres (`postgres://` or `postgresql://`) or SQLite.
func OpenStore(ctx context.Context, dsn string) (Store, error) {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return OpenPostgres(ctx, dsn)
	}
	return OpenSQLite(dsn)
}

func marshalJSONNullable(v any) (string, error) {
	if v == nil {
		return "", nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalMapNullable(raw string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	return m, nil
}

func unmarshalStringsNullable(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var s []string
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, err
	}
	return s, nil
}
