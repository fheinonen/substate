package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	_ "modernc.org/sqlite"

	"github.com/fheinonen/substate/v2/internal/protocol"
)

const sqliteSchemaSQL = `
CREATE TABLE IF NOT EXISTS nodes (
	node_id TEXT PRIMARY KEY,
	account_id TEXT NOT NULL DEFAULT '',
	region TEXT NOT NULL DEFAULT '',
	provider_key TEXT NOT NULL DEFAULT '',
	provider_version TEXT NOT NULL DEFAULT '',
	type_name TEXT NOT NULL DEFAULT '',
	schema_version INTEGER NOT NULL DEFAULT 0,
	desired_config_json TEXT NOT NULL DEFAULT '',
	live_state_json TEXT NOT NULL DEFAULT '',
	private_state_blob BLOB,
	identity_json TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'CLEAN',
	fencing_token INTEGER NOT NULL DEFAULT 0,
	last_observed_at INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_nodes_type_region ON nodes(type_name, region);
CREATE INDEX IF NOT EXISTS idx_nodes_provider_account ON nodes(provider_key, account_id, region);

CREATE TABLE IF NOT EXISTS edges (
	from_node_id TEXT NOT NULL,
	to_node_id TEXT NOT NULL,
	attr_path TEXT NOT NULL DEFAULT '',
	kind TEXT NOT NULL DEFAULT 'ref',
	PRIMARY KEY (from_node_id, to_node_id, attr_path)
);
CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_node_id);

CREATE TABLE IF NOT EXISTS leases (
	node_id TEXT PRIMARY KEY,
	holder_id TEXT NOT NULL,
	run_id TEXT NOT NULL,
	fencing_token INTEGER NOT NULL,
	acquired_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fencing_seq (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	last_token INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO fencing_seq (id, last_token) VALUES (1, 0);

CREATE TABLE IF NOT EXISTS wal_intents (
	intent_id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	action TEXT NOT NULL,
	fencing_token INTEGER NOT NULL,
	planned_state_json TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	error_message TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wal_run ON wal_intents(run_id);

CREATE TABLE IF NOT EXISTS idempotency_keys (
	key TEXT PRIMARY KEY,
	request_hash TEXT NOT NULL,
	status TEXT NOT NULL,
	run_id TEXT NOT NULL DEFAULT '',
	response_json TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS observer_heartbeats (
	observer_id TEXT PRIMARY KEY,
	mode TEXT NOT NULL DEFAULT 'event',
	scope_provider TEXT NOT NULL DEFAULT '*',
	scope_account TEXT NOT NULL DEFAULT '*',
	scope_region TEXT NOT NULL DEFAULT '*',
	last_heartbeat_at INTEGER NOT NULL DEFAULT 0,
	last_sweep_at INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'HEALTHY'
);

CREATE TABLE IF NOT EXISTS tx_branches (
	tx_id TEXT PRIMARY KEY,
	agent_id TEXT NOT NULL,
	base_snapshot_token INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	plan_digest TEXT NOT NULL DEFAULT '',
	plan_summary_json TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tx_patches (
	patch_id INTEGER PRIMARY KEY AUTOINCREMENT,
	tx_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	op TEXT NOT NULL,
	node_id TEXT NOT NULL,
	account_id TEXT NOT NULL DEFAULT '',
	region TEXT NOT NULL DEFAULT '',
	provider_key TEXT NOT NULL DEFAULT '',
	provider_version TEXT NOT NULL DEFAULT '',
	type_name TEXT NOT NULL DEFAULT '',
	config_patch_json TEXT NOT NULL DEFAULT '',
	remove_attrs_json TEXT NOT NULL DEFAULT '',
	explicit_deps_json TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tx_patches_tx ON tx_patches(tx_id, seq);

CREATE TABLE IF NOT EXISTS subgraph_claims (
	claim_id TEXT NOT NULL,
	agent_id TEXT NOT NULL,
	tx_id TEXT NOT NULL DEFAULT '',
	node_id TEXT PRIMARY KEY,
	intent TEXT NOT NULL DEFAULT '',
	acquired_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_annotations (
	annotation_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	ann_key TEXT NOT NULL,
	ann_value TEXT NOT NULL,
	pinned INTEGER NOT NULL DEFAULT 0,
	author TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (node_id, ann_key)
);
CREATE INDEX IF NOT EXISTS idx_annotations_node ON node_annotations(node_id);

CREATE TABLE IF NOT EXISTS agent_policies (
	policy_id TEXT PRIMARY KEY,
	agent_pattern TEXT NOT NULL,
	allowed_node_prefixes_json TEXT NOT NULL DEFAULT '',
	denied_node_prefixes_json TEXT NOT NULL DEFAULT '',
	protected_types_json TEXT NOT NULL DEFAULT '',
	max_mutations INTEGER NOT NULL DEFAULT 0,
	max_reversibility_auto TEXT NOT NULL DEFAULT 'REVERSIBLE',
	require_approval_tiers_json TEXT NOT NULL DEFAULT '',
	deny_tiers_json TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_by TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tx_approvals (
	approval_id TEXT PRIMARY KEY,
	tx_id TEXT NOT NULL,
	plan_digest TEXT NOT NULL,
	approver TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	approved_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_tx_digest ON tx_approvals(tx_id, plan_digest);

CREATE TABLE IF NOT EXISTS run_snapshots (
	run_id TEXT NOT NULL,
	tx_id TEXT NOT NULL DEFAULT '',
	node_id TEXT NOT NULL,
	action TEXT NOT NULL,
	provider_key TEXT NOT NULL DEFAULT '',
	type_name TEXT NOT NULL DEFAULT '',
	account_id TEXT NOT NULL DEFAULT '',
	region TEXT NOT NULL DEFAULT '',
	prior_desired_json TEXT NOT NULL DEFAULT '',
	prior_live_json TEXT NOT NULL DEFAULT '',
	prior_private_blob BLOB,
	prior_identity_json TEXT NOT NULL DEFAULT '',
	prior_fencing_token INTEGER NOT NULL DEFAULT 0,
	committed_fencing_token INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (run_id, node_id)
);

CREATE TABLE IF NOT EXISTS drift_tickets (
	ticket_id TEXT PRIMARY KEY,
	node_id TEXT NOT NULL,
	cause TEXT NOT NULL,
	actor_principal TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	event_name TEXT NOT NULL DEFAULT '',
	event_time INTEGER NOT NULL DEFAULT 0,
	diff_json TEXT NOT NULL DEFAULT '',
	revert_tx_id TEXT NOT NULL DEFAULT '',
	revert_plan_digest TEXT NOT NULL DEFAULT '',
	adopt_tx_id TEXT NOT NULL DEFAULT '',
	adopt_plan_digest TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'OPEN',
	auto_run_id TEXT NOT NULL DEFAULT '',
	resolution_note TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_drift_tickets_status ON drift_tickets(status, updated_at);

CREATE TABLE IF NOT EXISTS blueprints (
	blueprint_id TEXT NOT NULL,
	version TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	spec_json TEXT NOT NULL,
	updated_by TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (blueprint_id, version)
);

CREATE TABLE IF NOT EXISTS blueprint_instances (
	instance_key TEXT PRIMARY KEY,
	blueprint_id TEXT NOT NULL,
	instance TEXT NOT NULL,
	version TEXT NOT NULL,
	params_json TEXT NOT NULL DEFAULT '',
	node_ids_json TEXT NOT NULL DEFAULT '',
	outputs_json TEXT NOT NULL DEFAULT '',
	rendered_base_json TEXT NOT NULL DEFAULT '',
	locked_attrs_json TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'ACTIVE',
	updated_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bp_instances_bp ON blueprint_instances(blueprint_id, version);

CREATE TABLE IF NOT EXISTS audit_events (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT NOT NULL,
	ts INTEGER NOT NULL,
	kind TEXT NOT NULL,
	severity TEXT NOT NULL DEFAULT 'info',
	actor TEXT NOT NULL DEFAULT '',
	tx_id TEXT NOT NULL DEFAULT '',
	run_id TEXT NOT NULL DEFAULT '',
	node_id TEXT NOT NULL DEFAULT '',
	risk_tier TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events(ts DESC);
`

// SQLiteStore implements Store backed by pure-Go SQLite (modernc.org/sqlite).
type SQLiteStore struct {
	db *sql.DB
}

func OpenSQLite(dsn string) (*SQLiteStore, error) {
	if strings.TrimSpace(dsn) == "" {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dsn, err)
	}
	// Single connection serializes SQLite writes cleanly under -race and preserves :memory: DBs.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite pragmas: %w", err)
	}
	if _, err := db.Exec(sqliteSchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite schema init: %w", err)
	}
	return &SQLiteStore{db: db}, nil
}

func (s *SQLiteStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLiteStore) UpsertNode(ctx context.Context, n *Node) error {
	desiredJSON, err := marshalJSONNullable(n.DesiredConfig)
	if err != nil {
		return err
	}
	liveJSON, err := marshalJSONNullable(n.LiveState)
	if err != nil {
		return err
	}
	identJSON, err := marshalJSONNullable(n.Identity)
	if err != nil {
		return err
	}
	status := n.Status
	if status == "" {
		status = StatusClean
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO nodes (
	node_id, account_id, region, provider_key, provider_version, type_name,
	schema_version, desired_config_json, live_state_json, private_state_blob,
	identity_json, status, fencing_token, last_observed_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id) DO UPDATE SET
	account_id = excluded.account_id,
	region = excluded.region,
	provider_key = excluded.provider_key,
	provider_version = excluded.provider_version,
	type_name = excluded.type_name,
	schema_version = excluded.schema_version,
	desired_config_json = excluded.desired_config_json,
	live_state_json = excluded.live_state_json,
	private_state_blob = excluded.private_state_blob,
	identity_json = excluded.identity_json,
	status = excluded.status,
	fencing_token = excluded.fencing_token,
	last_observed_at = excluded.last_observed_at,
	updated_at = excluded.updated_at
`, n.NodeID, n.AccountID, n.Region, n.ProviderKey, n.ProviderVersion, n.TypeName,
		n.SchemaVersion, desiredJSON, liveJSON, n.PrivateState, identJSON,
		string(status), n.FencingToken, n.LastObservedAt, n.UpdatedAt)
	return err
}

func scanNodeRow(scanner interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var desiredRaw, liveRaw, identRaw, statusRaw string
	if err := scanner.Scan(
		&n.NodeID, &n.AccountID, &n.Region, &n.ProviderKey, &n.ProviderVersion,
		&n.TypeName, &n.SchemaVersion, &desiredRaw, &liveRaw, &n.PrivateState,
		&identRaw, &statusRaw, &n.FencingToken, &n.LastObservedAt, &n.UpdatedAt,
	); err != nil {
		return nil, err
	}
	var err error
	if n.DesiredConfig, err = unmarshalMapNullable(desiredRaw); err != nil {
		return nil, err
	}
	if n.LiveState, err = unmarshalMapNullable(liveRaw); err != nil {
		return nil, err
	}
	if n.Identity, err = unmarshalMapNullable(identRaw); err != nil {
		return nil, err
	}
	n.Status = NodeStatus(statusRaw)
	return &n, nil
}

const selectNodeCols = `node_id, account_id, region, provider_key, provider_version, type_name, schema_version, desired_config_json, live_state_json, private_state_blob, identity_json, status, fencing_token, last_observed_at, updated_at`

func (s *SQLiteStore) GetNode(ctx context.Context, nodeID string) (*Node, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+selectNodeCols+` FROM nodes WHERE node_id = ?`, nodeID)
	n, err := scanNodeRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return n, err
}

func (s *SQLiteStore) GetNodesByIDs(ctx context.Context, nodeIDs []string) ([]*Node, error) {
	if len(nodeIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(nodeIDs))
	args := make([]any, len(nodeIDs))
	for i, id := range nodeIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	q := `SELECT ` + selectNodeCols + ` FROM nodes WHERE node_id IN (` + strings.Join(placeholders, ",") + `) ORDER BY node_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNodeRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListNodes(ctx context.Context, f NodeFilter) ([]*Node, error) {
	var where []string
	var args []any
	if f.Prefix != "" {
		where = append(where, "node_id LIKE ?")
		args = append(args, f.Prefix+"%")
	}
	if f.TypeName != "" {
		where = append(where, "type_name = ?")
		args = append(args, f.TypeName)
	}
	if f.ProviderKey != "" {
		where = append(where, "provider_key = ?")
		args = append(args, f.ProviderKey)
	}
	if f.AccountID != "" {
		where = append(where, "account_id = ?")
		args = append(args, f.AccountID)
	}
	if f.Region != "" {
		where = append(where, "region = ?")
		args = append(args, f.Region)
	}
	if f.Status != "" {
		where = append(where, "status = ?")
		args = append(args, string(f.Status))
	}
	q := `SELECT ` + selectNodeCols + ` FROM nodes`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY node_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNodeRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteNode(ctx context.Context, nodeID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM edges WHERE from_node_id = ? OR to_node_id = ?`, nodeID, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE node_id = ?`, nodeID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) CommitNodeStateFenced(ctx context.Context, n *Node, expectedFencingToken int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var leaseToken int64
	err = tx.QueryRowContext(ctx, `SELECT fencing_token FROM leases WHERE node_id = ?`, n.NodeID).Scan(&leaseToken)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && leaseToken != expectedFencingToken) {
		return protocol.NewError(
			protocol.ErrFencingMismatch,
			fmt.Sprintf("fencing token mismatch for node %s (expected %d, active lease token %d)", n.NodeID, expectedFencingToken, leaseToken),
			true,
			"re-simulate and retry commit with a fresh subgraph lease",
			map[string]any{"node_id": n.NodeID, "expected_token": expectedFencingToken, "active_lease_token": leaseToken},
		)
	}
	if err != nil {
		return err
	}

	var curToken int64
	err = tx.QueryRowContext(ctx, `SELECT fencing_token FROM nodes WHERE node_id = ?`, n.NodeID).Scan(&curToken)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && curToken > expectedFencingToken {
		return protocol.NewError(
			protocol.ErrFencingMismatch,
			fmt.Sprintf("node %s already committed with newer fencing token %d > %d", n.NodeID, curToken, expectedFencingToken),
			true,
			"re-simulate and retry commit",
			map[string]any{"node_id": n.NodeID, "current_token": curToken, "expected_token": expectedFencingToken},
		)
	}

	desiredJSON, err := marshalJSONNullable(n.DesiredConfig)
	if err != nil {
		return err
	}
	liveJSON, err := marshalJSONNullable(n.LiveState)
	if err != nil {
		return err
	}
	identJSON, err := marshalJSONNullable(n.Identity)
	if err != nil {
		return err
	}
	status := n.Status
	if status == "" {
		status = StatusClean
	}
	n.FencingToken = expectedFencingToken

	_, err = tx.ExecContext(ctx, `
INSERT INTO nodes (
	node_id, account_id, region, provider_key, provider_version, type_name,
	schema_version, desired_config_json, live_state_json, private_state_blob,
	identity_json, status, fencing_token, last_observed_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id) DO UPDATE SET
	account_id = excluded.account_id,
	region = excluded.region,
	provider_key = excluded.provider_key,
	provider_version = excluded.provider_version,
	type_name = excluded.type_name,
	schema_version = excluded.schema_version,
	desired_config_json = excluded.desired_config_json,
	live_state_json = excluded.live_state_json,
	private_state_blob = excluded.private_state_blob,
	identity_json = excluded.identity_json,
	status = excluded.status,
	fencing_token = excluded.fencing_token,
	last_observed_at = excluded.last_observed_at,
	updated_at = excluded.updated_at
`, n.NodeID, n.AccountID, n.Region, n.ProviderKey, n.ProviderVersion, n.TypeName,
		n.SchemaVersion, desiredJSON, liveJSON, n.PrivateState, identJSON,
		string(status), expectedFencingToken, n.LastObservedAt, n.UpdatedAt)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// MarkNodeObserved updates live state only if the node is NOT currently IN_FLIGHT.
func (s *SQLiteStore) MarkNodeObserved(ctx context.Context, nodeID string, live map[string]any, private []byte, identity map[string]any, status NodeStatus, observedAt int64) error {
	liveJSON, err := marshalJSONNullable(live)
	if err != nil {
		return err
	}
	identJSON, err := marshalJSONNullable(identity)
	if err != nil {
		return err
	}
	if status == "" {
		status = StatusClean
	}
	_, err = s.db.ExecContext(ctx, `
UPDATE nodes
SET live_state_json = ?,
    private_state_blob = COALESCE(?, private_state_blob),
    identity_json = CASE WHEN ? != '' THEN ? ELSE identity_json END,
    status = ?,
    last_observed_at = ?,
    updated_at = ?
WHERE node_id = ? AND status != 'IN_FLIGHT'
`, liveJSON, private, identJSON, identJSON, string(status), observedAt, observedAt, nodeID)
	return err
}

func (s *SQLiteStore) ReplaceNodeEdges(ctx context.Context, fromNodeID string, edges []Edge) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM edges WHERE from_node_id = ?`, fromNodeID); err != nil {
		return err
	}
	for _, e := range edges {
		kind := e.Kind
		if kind == "" {
			kind = "ref"
		}
		if _, err := tx.ExecContext(ctx, `
INSERT OR REPLACE INTO edges (from_node_id, to_node_id, attr_path, kind) VALUES (?, ?, ?, ?)
`, fromNodeID, e.ToNodeID, e.AttrPath, kind); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) ListEdges(ctx context.Context) ([]Edge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT from_node_id, to_node_id, attr_path, kind FROM edges ORDER BY from_node_id, to_node_id, attr_path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.FromNodeID, &e.ToNodeID, &e.AttrPath, &e.Kind); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) MaxFencingToken(ctx context.Context) (int64, error) {
	var tok int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(last_token), 0) FROM fencing_seq`).Scan(&tok)
	return tok, err
}

func (s *SQLiteStore) AcquireSubgraphLease(ctx context.Context, nodeIDs []string, holderID, runID string, ttlSec, nowSec int64) (map[string]int64, []LeaseConflict, error) {
	sorted := dedupSorted(nodeIDs)
	if len(sorted) == 0 {
		return map[string]int64{}, nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	// Evict expired leases first.
	if _, err := tx.ExecContext(ctx, `DELETE FROM leases WHERE expires_at <= ?`, nowSec); err != nil {
		return nil, nil, err
	}

	var conflicts []LeaseConflict
	existingSelf := make(map[string]int64)
	for _, nid := range sorted {
		var h, r string
		var tok, exp int64
		err := tx.QueryRowContext(ctx, `SELECT holder_id, run_id, fencing_token, expires_at FROM leases WHERE node_id = ?`, nid).Scan(&h, &r, &tok, &exp)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if h == holderID && r == runID {
			existingSelf[nid] = tok
			continue
		}
		retryAfter := exp - nowSec
		if retryAfter < 1 {
			retryAfter = 1
		}
		conflicts = append(conflicts, LeaseConflict{
			NodeID:     nid,
			HolderID:   h,
			RunID:      r,
			ExpiresAt:  exp,
			RetryAfter: retryAfter,
		})
	}
	if len(conflicts) > 0 {
		return nil, conflicts, nil
	}

	tokens := make(map[string]int64, len(sorted))
	expiresAt := nowSec + ttlSec
	for _, nid := range sorted {
		if tok, ok := existingSelf[nid]; ok {
			if _, err := tx.ExecContext(ctx, `UPDATE leases SET expires_at = ? WHERE node_id = ? AND holder_id = ? AND run_id = ?`, expiresAt, nid, holderID, runID); err != nil {
				return nil, nil, err
			}
			tokens[nid] = tok
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE fencing_seq SET last_token = last_token + 1 WHERE id = 1`); err != nil {
			return nil, nil, err
		}
		var nextTok int64
		if err := tx.QueryRowContext(ctx, `SELECT last_token FROM fencing_seq WHERE id = 1`).Scan(&nextTok); err != nil {
			return nil, nil, err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO leases (node_id, holder_id, run_id, fencing_token, acquired_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?)
`, nid, holderID, runID, nextTok, nowSec, expiresAt); err != nil {
			return nil, nil, err
		}
		tokens[nid] = nextTok
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return tokens, nil, nil
}

func (s *SQLiteStore) RenewLease(ctx context.Context, nodeIDs []string, holderID, runID string, ttlSec, nowSec int64) error {
	sorted := dedupSorted(nodeIDs)
	if len(sorted) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	expiresAt := nowSec + ttlSec
	for _, nid := range sorted {
		res, err := tx.ExecContext(ctx, `
UPDATE leases SET expires_at = ?
WHERE node_id = ? AND holder_id = ? AND run_id = ? AND expires_at > ?
`, expiresAt, nid, holderID, runID, nowSec)
		if err != nil {
			return err
		}
		aff, _ := res.RowsAffected()
		if aff == 0 {
			return protocol.NewError(
				protocol.ErrFencingMismatch,
				fmt.Sprintf("lease lost or expired for node %s (run %s)", nid, runID),
				true,
				"abort and re-acquire lease",
				map[string]any{"node_id": nid, "run_id": runID},
			)
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) ReleaseLease(ctx context.Context, nodeIDs []string, holderID, runID string) error {
	sorted := dedupSorted(nodeIDs)
	if len(sorted) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, nid := range sorted {
		if _, err := tx.ExecContext(ctx, `DELETE FROM leases WHERE node_id = ? AND holder_id = ? AND run_id = ?`, nid, holderID, runID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) ListActiveLeases(ctx context.Context, nowSec int64) ([]Lease, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id, holder_id, run_id, fencing_token, acquired_at, expires_at FROM leases WHERE expires_at > ? ORDER BY node_id`, nowSec)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Lease
	for rows.Next() {
		var l Lease
		if err := rows.Scan(&l.NodeID, &l.HolderID, &l.RunID, &l.FencingToken, &l.AcquiredAt, &l.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordWALIntent(ctx context.Context, intent *WALIntent) error {
	plannedRaw, err := marshalJSONNullable(intent.PlannedState)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO wal_intents (intent_id, run_id, node_id, action, fencing_token, planned_state_json, status, error_message, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, intent.IntentID, intent.RunID, intent.NodeID, intent.Action, intent.FencingToken, plannedRaw, intent.Status, intent.ErrorMessage, intent.CreatedAt, intent.UpdatedAt)
	return err
}

func (s *SQLiteStore) UpdateWALIntent(ctx context.Context, intentID, status, errMsg string, updatedAt int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE wal_intents SET status = ?, error_message = ?, updated_at = ? WHERE intent_id = ?`, status, errMsg, updatedAt, intentID)
	return err
}

func (s *SQLiteStore) ListWALIntents(ctx context.Context, runID string) ([]WALIntent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT intent_id, run_id, node_id, action, fencing_token, planned_state_json, status, error_message, created_at, updated_at FROM wal_intents WHERE run_id = ? ORDER BY created_at, intent_id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WALIntent
	for rows.Next() {
		var w WALIntent
		var plannedRaw string
		if err := rows.Scan(&w.IntentID, &w.RunID, &w.NodeID, &w.Action, &w.FencingToken, &plannedRaw, &w.Status, &w.ErrorMessage, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		if w.PlannedState, err = unmarshalMapNullable(plannedRaw); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) BeginIdempotencyKey(ctx context.Context, key, reqHash, runID string, lockTTLSec, nowSec int64) (*IdempotencyBeginResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var rec IdempotencyRecord
	var statusRaw string
	err = tx.QueryRowContext(ctx, `SELECT key, request_hash, status, run_id, response_json, created_at, expires_at, updated_at FROM idempotency_keys WHERE key = ?`, key).
		Scan(&rec.Key, &rec.RequestHash, &statusRaw, &rec.RunID, &rec.ResponseJSON, &rec.CreatedAt, &rec.ExpiresAt, &rec.UpdatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		rec.Status = IdempotencyStatus(statusRaw)
		if rec.ExpiresAt <= nowSec {
			// Expired record: clean up and re-acquire cleanly.
			if _, err := tx.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE key = ?`, key); err != nil {
				return nil, err
			}
		} else {
			if rec.RequestHash != reqHash {
				return &IdempotencyBeginResult{Outcome: IdemOutcomeConflict, Existing: &rec}, nil
			}
			if rec.Status == IdemCompleted {
				return &IdempotencyBeginResult{Outcome: IdemOutcomeReplay, Existing: &rec}, nil
			}
			if rec.Status == IdemInProgress {
				return &IdempotencyBeginResult{Outcome: IdemOutcomeInProgress, Existing: &rec}, nil
			}
			// Previous FAILED attempt: allow retry by overwriting.
			if _, err := tx.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE key = ?`, key); err != nil {
				return nil, err
			}
		}
	}

	if lockTTLSec <= 0 {
		lockTTLSec = 60
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO idempotency_keys (key, request_hash, status, run_id, response_json, created_at, expires_at, updated_at)
VALUES (?, ?, ?, ?, '', ?, ?, ?)
`, key, reqHash, string(IdemInProgress), runID, nowSec, nowSec+lockTTLSec, nowSec)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &IdempotencyBeginResult{Outcome: IdemOutcomeAcquired}, nil
}

func (s *SQLiteStore) RenewIdempotencyKey(ctx context.Context, key, runID string, lockTTLSec, nowSec int64) error {
	if lockTTLSec <= 0 {
		lockTTLSec = 60
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE idempotency_keys SET expires_at = ?, updated_at = ?
WHERE key = ? AND run_id = ? AND status = 'IN_PROGRESS'
`, nowSec+lockTTLSec, nowSec, key, runID)
	return err
}

func (s *SQLiteStore) CompleteIdempotencyKey(ctx context.Context, key, runID string, status IdempotencyStatus, responseJSON string, retentionTTLSec, nowSec int64) error {
	if retentionTTLSec <= 0 {
		retentionTTLSec = 86400
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE idempotency_keys
SET status = ?, response_json = ?, expires_at = ?, updated_at = ?
WHERE key = ? AND run_id = ?
`, string(status), responseJSON, nowSec+retentionTTLSec, nowSec, key, runID)
	return err
}

func (s *SQLiteStore) GetIdempotencyKey(ctx context.Context, key string) (*IdempotencyRecord, error) {
	var rec IdempotencyRecord
	var statusRaw string
	err := s.db.QueryRowContext(ctx, `SELECT key, request_hash, status, run_id, response_json, created_at, expires_at, updated_at FROM idempotency_keys WHERE key = ?`, key).
		Scan(&rec.Key, &rec.RequestHash, &statusRaw, &rec.RunID, &rec.ResponseJSON, &rec.CreatedAt, &rec.ExpiresAt, &rec.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.Status = IdempotencyStatus(statusRaw)
	return &rec, nil
}

func (s *SQLiteStore) UpsertObserverHeartbeat(ctx context.Context, hb *ObserverHeartbeat) error {
	sp, sa, sr := hb.ScopeProvider, hb.ScopeAccount, hb.ScopeRegion
	if sp == "" {
		sp = "*"
	}
	if sa == "" {
		sa = "*"
	}
	if sr == "" {
		sr = "*"
	}
	status := hb.Status
	if status == "" {
		status = "HEALTHY"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO observer_heartbeats (observer_id, mode, scope_provider, scope_account, scope_region, last_heartbeat_at, last_sweep_at, status)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(observer_id) DO UPDATE SET
	mode = excluded.mode,
	scope_provider = excluded.scope_provider,
	scope_account = excluded.scope_account,
	scope_region = excluded.scope_region,
	last_heartbeat_at = excluded.last_heartbeat_at,
	last_sweep_at = excluded.last_sweep_at,
	status = excluded.status
`, hb.ObserverID, hb.Mode, sp, sa, sr, hb.LastHeartbeatAt, hb.LastSweepAt, status)
	return err
}

func (s *SQLiteStore) ListObserverHeartbeats(ctx context.Context) ([]ObserverHeartbeat, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT observer_id, mode, scope_provider, scope_account, scope_region, last_heartbeat_at, last_sweep_at, status FROM observer_heartbeats ORDER BY observer_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ObserverHeartbeat
	for rows.Next() {
		var hb ObserverHeartbeat
		if err := rows.Scan(&hb.ObserverID, &hb.Mode, &hb.ScopeProvider, &hb.ScopeAccount, &hb.ScopeRegion, &hb.LastHeartbeatAt, &hb.LastSweepAt, &hb.Status); err != nil {
			return nil, err
		}
		out = append(out, hb)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateTxBranch(ctx context.Context, b *TxBranch) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO tx_branches (tx_id, agent_id, base_snapshot_token, status, description, plan_digest, plan_summary_json, created_at, updated_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, b.TxID, b.AgentID, b.BaseSnapshotToken, string(b.Status), b.Description, b.PlanDigest, b.PlanSummaryJSON, b.CreatedAt, b.UpdatedAt, b.ExpiresAt)
	return err
}

func (s *SQLiteStore) GetTxBranch(ctx context.Context, txID string) (*TxBranch, error) {
	var b TxBranch
	var statusRaw string
	err := s.db.QueryRowContext(ctx, `SELECT tx_id, agent_id, base_snapshot_token, status, description, plan_digest, plan_summary_json, created_at, updated_at, expires_at FROM tx_branches WHERE tx_id = ?`, txID).
		Scan(&b.TxID, &b.AgentID, &b.BaseSnapshotToken, &statusRaw, &b.Description, &b.PlanDigest, &b.PlanSummaryJSON, &b.CreatedAt, &b.UpdatedAt, &b.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b.Status = TxStatus(statusRaw)
	return &b, nil
}

func (s *SQLiteStore) ListTxBranches(ctx context.Context, status TxStatus) ([]*TxBranch, error) {
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT tx_id, agent_id, base_snapshot_token, status, description, plan_digest, plan_summary_json, created_at, updated_at, expires_at FROM tx_branches WHERE status = ? ORDER BY created_at DESC`, string(status))
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT tx_id, agent_id, base_snapshot_token, status, description, plan_digest, plan_summary_json, created_at, updated_at, expires_at FROM tx_branches ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TxBranch
	for rows.Next() {
		var b TxBranch
		var st string
		if err := rows.Scan(&b.TxID, &b.AgentID, &b.BaseSnapshotToken, &st, &b.Description, &b.PlanDigest, &b.PlanSummaryJSON, &b.CreatedAt, &b.UpdatedAt, &b.ExpiresAt); err != nil {
			return nil, err
		}
		b.Status = TxStatus(st)
		out = append(out, &b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateTxBranch(ctx context.Context, b *TxBranch) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE tx_branches
SET base_snapshot_token = ?, status = ?, description = ?, plan_digest = ?, plan_summary_json = ?, updated_at = ?, expires_at = ?
WHERE tx_id = ?
`, b.BaseSnapshotToken, string(b.Status), b.Description, b.PlanDigest, b.PlanSummaryJSON, b.UpdatedAt, b.ExpiresAt, b.TxID)
	return err
}

func (s *SQLiteStore) AppendTxPatch(ctx context.Context, p *TxPatch) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if p.Seq <= 0 {
		var maxSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM tx_patches WHERE tx_id = ?`, p.TxID).Scan(&maxSeq); err != nil {
			return err
		}
		p.Seq = maxSeq + 1
	}
	cfgJSON, err := marshalJSONNullable(p.ConfigPatch)
	if err != nil {
		return err
	}
	remJSON, err := marshalJSONNullable(p.RemoveAttrs)
	if err != nil {
		return err
	}
	depsJSON, err := marshalJSONNullable(p.ExplicitDeps)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO tx_patches (tx_id, seq, op, node_id, account_id, region, provider_key, provider_version, type_name, config_patch_json, remove_attrs_json, explicit_deps_json, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, p.TxID, p.Seq, string(p.Op), p.NodeID, p.AccountID, p.Region, p.ProviderKey, p.ProviderVersion, p.TypeName, cfgJSON, remJSON, depsJSON, p.CreatedAt)
	if err != nil {
		return err
	}
	p.PatchID, _ = res.LastInsertId()
	return tx.Commit()
}

func (s *SQLiteStore) ListTxPatches(ctx context.Context, txID string) ([]*TxPatch, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT patch_id, tx_id, seq, op, node_id, account_id, region, provider_key, provider_version, type_name, config_patch_json, remove_attrs_json, explicit_deps_json, created_at
FROM tx_patches WHERE tx_id = ? ORDER BY seq ASC, patch_id ASC
`, txID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TxPatch
	for rows.Next() {
		var p TxPatch
		var opRaw, cfgRaw, remRaw, depsRaw string
		if err := rows.Scan(&p.PatchID, &p.TxID, &p.Seq, &opRaw, &p.NodeID, &p.AccountID, &p.Region, &p.ProviderKey, &p.ProviderVersion, &p.TypeName, &cfgRaw, &remRaw, &depsRaw, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.Op = PatchOpType(opRaw)
		if p.ConfigPatch, err = unmarshalMapNullable(cfgRaw); err != nil {
			return nil, err
		}
		if p.RemoveAttrs, err = unmarshalStringsNullable(remRaw); err != nil {
			return nil, err
		}
		if p.ExplicitDeps, err = unmarshalStringsNullable(depsRaw); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) AcquireClaims(ctx context.Context, agentID, txID, intent string, nodeIDs []string, ttlSec, nowSec int64) ([]SubgraphClaim, []SubgraphClaim, error) {
	sorted := dedupSorted(nodeIDs)
	if len(sorted) == 0 {
		return nil, nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM subgraph_claims WHERE expires_at <= ?`, nowSec); err != nil {
		return nil, nil, err
	}

	var conflicts []SubgraphClaim
	for _, nid := range sorted {
		var c SubgraphClaim
		err := tx.QueryRowContext(ctx, `SELECT claim_id, agent_id, tx_id, node_id, intent, acquired_at, expires_at FROM subgraph_claims WHERE node_id = ?`, nid).
			Scan(&c.ClaimID, &c.AgentID, &c.TxID, &c.NodeID, &c.Intent, &c.AcquiredAt, &c.ExpiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if c.AgentID != agentID {
			conflicts = append(conflicts, c)
		}
	}
	if len(conflicts) > 0 {
		return nil, conflicts, nil
	}

	if ttlSec <= 0 {
		ttlSec = 300
	}
	var acquired []SubgraphClaim
	for _, nid := range sorted {
		c := SubgraphClaim{
			ClaimID:    fmt.Sprintf("claim_%s_%d", nid, nowSec),
			AgentID:    agentID,
			TxID:       txID,
			NodeID:     nid,
			Intent:     intent,
			AcquiredAt: nowSec,
			ExpiresAt:  nowSec + ttlSec,
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO subgraph_claims (claim_id, agent_id, tx_id, node_id, intent, acquired_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id) DO UPDATE SET
	claim_id = excluded.claim_id,
	agent_id = excluded.agent_id,
	tx_id = excluded.tx_id,
	intent = excluded.intent,
	acquired_at = excluded.acquired_at,
	expires_at = excluded.expires_at
`, c.ClaimID, c.AgentID, c.TxID, c.NodeID, c.Intent, c.AcquiredAt, c.ExpiresAt); err != nil {
			return nil, nil, err
		}
		acquired = append(acquired, c)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return acquired, nil, nil
}

func (s *SQLiteStore) ReleaseClaims(ctx context.Context, agentID, txID string, nodeIDs []string) error {
	if len(nodeIDs) == 0 {
		if txID != "" {
			_, err := s.db.ExecContext(ctx, `DELETE FROM subgraph_claims WHERE tx_id = ? AND (? = '' OR agent_id = ?)`, txID, agentID, agentID)
			return err
		}
		if agentID != "" {
			_, err := s.db.ExecContext(ctx, `DELETE FROM subgraph_claims WHERE agent_id = ?`, agentID)
			return err
		}
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, nid := range dedupSorted(nodeIDs) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM subgraph_claims WHERE node_id = ? AND (? = '' OR agent_id = ?)`, nid, agentID, agentID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) ListActiveClaims(ctx context.Context, nodeIDs []string, nowSec int64) ([]SubgraphClaim, error) {
	var rows *sql.Rows
	var err error
	if len(nodeIDs) == 0 {
		rows, err = s.db.QueryContext(ctx, `SELECT claim_id, agent_id, tx_id, node_id, intent, acquired_at, expires_at FROM subgraph_claims WHERE expires_at > ? ORDER BY node_id`, nowSec)
	} else {
		placeholders := make([]string, len(nodeIDs))
		args := make([]any, 0, len(nodeIDs)+1)
		args = append(args, nowSec)
		for i, id := range nodeIDs {
			placeholders[i] = "?"
			args = append(args, id)
		}
		q := `SELECT claim_id, agent_id, tx_id, node_id, intent, acquired_at, expires_at FROM subgraph_claims WHERE expires_at > ? AND node_id IN (` + strings.Join(placeholders, ",") + `) ORDER BY node_id`
		rows, err = s.db.QueryContext(ctx, q, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SubgraphClaim
	for rows.Next() {
		var c SubgraphClaim
		if err := rows.Scan(&c.ClaimID, &c.AgentID, &c.TxID, &c.NodeID, &c.Intent, &c.AcquiredAt, &c.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertAnnotation(ctx context.Context, a *NodeAnnotation) error {
	pinned := 0
	if a.Pinned {
		pinned = 1
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO node_annotations (annotation_id, node_id, ann_key, ann_value, pinned, author, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(node_id, ann_key) DO UPDATE SET
	annotation_id = excluded.annotation_id,
	ann_value = excluded.ann_value,
	pinned = excluded.pinned,
	author = excluded.author,
	updated_at = excluded.updated_at
`, a.AnnotationID, a.NodeID, a.Key, a.Value, pinned, a.Author, a.CreatedAt, a.UpdatedAt)
	return err
}

func (s *SQLiteStore) ListAnnotations(ctx context.Context, nodeIDs []string) ([]NodeAnnotation, error) {
	var rows *sql.Rows
	var err error
	if len(nodeIDs) == 0 {
		rows, err = s.db.QueryContext(ctx, `SELECT annotation_id, node_id, ann_key, ann_value, pinned, author, created_at, updated_at FROM node_annotations ORDER BY node_id, pinned DESC, ann_key`)
	} else {
		placeholders := make([]string, len(nodeIDs))
		args := make([]any, len(nodeIDs))
		for i, id := range nodeIDs {
			placeholders[i] = "?"
			args[i] = id
		}
		q := `SELECT annotation_id, node_id, ann_key, ann_value, pinned, author, created_at, updated_at FROM node_annotations WHERE node_id IN (` + strings.Join(placeholders, ",") + `) ORDER BY node_id, pinned DESC, ann_key`
		rows, err = s.db.QueryContext(ctx, q, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeAnnotation
	for rows.Next() {
		var a NodeAnnotation
		var pinned int
		if err := rows.Scan(&a.AnnotationID, &a.NodeID, &a.Key, &a.Value, &pinned, &a.Author, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.Pinned = pinned != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertPolicy(ctx context.Context, p *AgentPolicy) error {
	allowedRaw, err := marshalJSONNullable(p.AllowedNodePrefixes)
	if err != nil {
		return err
	}
	deniedRaw, err := marshalJSONNullable(p.DeniedNodePrefixes)
	if err != nil {
		return err
	}
	protRaw, err := marshalJSONNullable(p.ProtectedTypes)
	if err != nil {
		return err
	}
	reqRaw, err := marshalJSONNullable(p.RequireApprovalTiers)
	if err != nil {
		return err
	}
	denyRaw, err := marshalJSONNullable(p.DenyTiers)
	if err != nil {
		return err
	}
	enabled := 0
	if p.Enabled {
		enabled = 1
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO agent_policies (
	policy_id, agent_pattern, allowed_node_prefixes_json, denied_node_prefixes_json,
	protected_types_json, max_mutations, max_reversibility_auto,
	require_approval_tiers_json, deny_tiers_json, enabled, updated_by, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(policy_id) DO UPDATE SET
	agent_pattern = excluded.agent_pattern,
	allowed_node_prefixes_json = excluded.allowed_node_prefixes_json,
	denied_node_prefixes_json = excluded.denied_node_prefixes_json,
	protected_types_json = excluded.protected_types_json,
	max_mutations = excluded.max_mutations,
	max_reversibility_auto = excluded.max_reversibility_auto,
	require_approval_tiers_json = excluded.require_approval_tiers_json,
	deny_tiers_json = excluded.deny_tiers_json,
	enabled = excluded.enabled,
	updated_by = excluded.updated_by,
	updated_at = excluded.updated_at
`, p.PolicyID, p.AgentPattern, allowedRaw, deniedRaw, protRaw, p.MaxMutations, p.MaxReversibilityAuto, reqRaw, denyRaw, enabled, p.UpdatedBy, p.UpdatedAt)
	return err
}

func (s *SQLiteStore) ListPolicies(ctx context.Context) ([]AgentPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT policy_id, agent_pattern, allowed_node_prefixes_json, denied_node_prefixes_json,
       protected_types_json, max_mutations, max_reversibility_auto,
       require_approval_tiers_json, deny_tiers_json, enabled, updated_by, updated_at
FROM agent_policies ORDER BY policy_id
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentPolicy
	for rows.Next() {
		var p AgentPolicy
		var allowedRaw, deniedRaw, protRaw, reqRaw, denyRaw string
		var enabled int
		if err := rows.Scan(&p.PolicyID, &p.AgentPattern, &allowedRaw, &deniedRaw, &protRaw, &p.MaxMutations, &p.MaxReversibilityAuto, &reqRaw, &denyRaw, &enabled, &p.UpdatedBy, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.Enabled = enabled != 0
		if p.AllowedNodePrefixes, err = unmarshalStringsNullable(allowedRaw); err != nil {
			return nil, err
		}
		if p.DeniedNodePrefixes, err = unmarshalStringsNullable(deniedRaw); err != nil {
			return nil, err
		}
		if p.ProtectedTypes, err = unmarshalStringsNullable(protRaw); err != nil {
			return nil, err
		}
		if p.RequireApprovalTiers, err = unmarshalStringsNullable(reqRaw); err != nil {
			return nil, err
		}
		if p.DenyTiers, err = unmarshalStringsNullable(denyRaw); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordApproval(ctx context.Context, a *TxApproval) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO tx_approvals (approval_id, tx_id, plan_digest, approver, reason, approved_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(approval_id) DO UPDATE SET
	approver = excluded.approver,
	reason = excluded.reason,
	approved_at = excluded.approved_at,
	expires_at = excluded.expires_at
`, a.ApprovalID, a.TxID, a.PlanDigest, a.Approver, a.Reason, a.ApprovedAt, a.ExpiresAt)
	return err
}

func (s *SQLiteStore) GetApproval(ctx context.Context, txID, planDigest string, nowSec int64) (*TxApproval, error) {
	var a TxApproval
	err := s.db.QueryRowContext(ctx, `
SELECT approval_id, tx_id, plan_digest, approver, reason, approved_at, expires_at
FROM tx_approvals
WHERE tx_id = ? AND plan_digest = ? AND (expires_at = 0 OR expires_at > ?)
ORDER BY approved_at DESC LIMIT 1
`, txID, planDigest, nowSec).Scan(&a.ApprovalID, &a.TxID, &a.PlanDigest, &a.Approver, &a.Reason, &a.ApprovedAt, &a.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &a, err
}

func (s *SQLiteStore) SaveRunSnapshot(ctx context.Context, snap *RunSnapshot) error {
	priorDesired, err := marshalJSONNullable(snap.PriorDesired)
	if err != nil {
		return err
	}
	priorLive, err := marshalJSONNullable(snap.PriorLive)
	if err != nil {
		return err
	}
	priorIdent, err := marshalJSONNullable(snap.PriorIdentity)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO run_snapshots (
	run_id, tx_id, node_id, action, provider_key, type_name, account_id, region,
	prior_desired_json, prior_live_json, prior_private_blob, prior_identity_json,
	prior_fencing_token, committed_fencing_token, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(run_id, node_id) DO UPDATE SET
	action = excluded.action,
	prior_desired_json = excluded.prior_desired_json,
	prior_live_json = excluded.prior_live_json,
	prior_private_blob = excluded.prior_private_blob,
	prior_identity_json = excluded.prior_identity_json,
	prior_fencing_token = excluded.prior_fencing_token,
	committed_fencing_token = excluded.committed_fencing_token
`, snap.RunID, snap.TxID, snap.NodeID, snap.Action, snap.ProviderKey, snap.TypeName, snap.AccountID, snap.Region,
		priorDesired, priorLive, snap.PriorPrivate, priorIdent, snap.PriorFencingToken, snap.CommittedFencingToken, snap.CreatedAt)
	return err
}

func (s *SQLiteStore) UpdateRunSnapshotCommittedToken(ctx context.Context, runID, nodeID string, committedToken int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE run_snapshots SET committed_fencing_token = ? WHERE run_id = ? AND node_id = ?`, committedToken, runID, nodeID)
	return err
}

func (s *SQLiteStore) ListRunSnapshots(ctx context.Context, runID string) ([]RunSnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT run_id, tx_id, node_id, action, provider_key, type_name, account_id, region,
       prior_desired_json, prior_live_json, prior_private_blob, prior_identity_json,
       prior_fencing_token, committed_fencing_token, created_at
FROM run_snapshots WHERE run_id = ? ORDER BY node_id
`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunSnapshot
	for rows.Next() {
		var rs RunSnapshot
		var pdRaw, plRaw, piRaw string
		if err := rows.Scan(&rs.RunID, &rs.TxID, &rs.NodeID, &rs.Action, &rs.ProviderKey, &rs.TypeName, &rs.AccountID, &rs.Region,
			&pdRaw, &plRaw, &rs.PriorPrivate, &piRaw, &rs.PriorFencingToken, &rs.CommittedFencingToken, &rs.CreatedAt); err != nil {
			return nil, err
		}
		if rs.PriorDesired, err = unmarshalMapNullable(pdRaw); err != nil {
			return nil, err
		}
		if rs.PriorLive, err = unmarshalMapNullable(plRaw); err != nil {
			return nil, err
		}
		if rs.PriorIdentity, err = unmarshalMapNullable(piRaw); err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertDriftTicket(ctx context.Context, t *DriftTicket) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO drift_tickets (
	ticket_id, node_id, cause, actor_principal, user_agent, event_name, event_time,
	diff_json, revert_tx_id, revert_plan_digest, adopt_tx_id, adopt_plan_digest,
	status, auto_run_id, resolution_note, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(ticket_id) DO UPDATE SET
	cause = excluded.cause,
	actor_principal = excluded.actor_principal,
	user_agent = excluded.user_agent,
	event_name = excluded.event_name,
	event_time = excluded.event_time,
	diff_json = excluded.diff_json,
	revert_tx_id = excluded.revert_tx_id,
	revert_plan_digest = excluded.revert_plan_digest,
	adopt_tx_id = excluded.adopt_tx_id,
	adopt_plan_digest = excluded.adopt_plan_digest,
	status = excluded.status,
	auto_run_id = excluded.auto_run_id,
	resolution_note = excluded.resolution_note,
	updated_at = excluded.updated_at
`, t.TicketID, t.NodeID, string(t.Cause), t.ActorPrincipal, t.UserAgent, t.EventName, t.EventTime,
		t.DiffJSON, t.RevertTxID, t.RevertPlanDigest, t.AdoptTxID, t.AdoptPlanDigest,
		string(t.Status), t.AutoRunID, t.ResolutionNote, t.CreatedAt, t.UpdatedAt)
	return err
}

func (s *SQLiteStore) GetDriftTicket(ctx context.Context, ticketID string) (*DriftTicket, error) {
	var t DriftTicket
	var causeRaw, statusRaw string
	err := s.db.QueryRowContext(ctx, `
SELECT ticket_id, node_id, cause, actor_principal, user_agent, event_name, event_time,
       diff_json, revert_tx_id, revert_plan_digest, adopt_tx_id, adopt_plan_digest,
       status, auto_run_id, resolution_note, created_at, updated_at
FROM drift_tickets WHERE ticket_id = ?
`, ticketID).Scan(
		&t.TicketID, &t.NodeID, &causeRaw, &t.ActorPrincipal, &t.UserAgent, &t.EventName, &t.EventTime,
		&t.DiffJSON, &t.RevertTxID, &t.RevertPlanDigest, &t.AdoptTxID, &t.AdoptPlanDigest,
		&statusRaw, &t.AutoRunID, &t.ResolutionNote, &t.CreatedAt, &t.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.Cause = DriftCause(causeRaw)
	t.Status = DriftTicketStatus(statusRaw)
	return &t, nil
}

func (s *SQLiteStore) ListDriftTickets(ctx context.Context, status DriftTicketStatus) ([]DriftTicket, error) {
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT ticket_id, node_id, cause, actor_principal, user_agent, event_name, event_time,
       diff_json, revert_tx_id, revert_plan_digest, adopt_tx_id, adopt_plan_digest,
       status, auto_run_id, resolution_note, created_at, updated_at
FROM drift_tickets WHERE status = ? ORDER BY updated_at DESC, ticket_id
`, string(status))
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT ticket_id, node_id, cause, actor_principal, user_agent, event_name, event_time,
       diff_json, revert_tx_id, revert_plan_digest, adopt_tx_id, adopt_plan_digest,
       status, auto_run_id, resolution_note, created_at, updated_at
FROM drift_tickets ORDER BY updated_at DESC, ticket_id
`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DriftTicket
	for rows.Next() {
		var t DriftTicket
		var causeRaw, statusRaw string
		if err := rows.Scan(
			&t.TicketID, &t.NodeID, &causeRaw, &t.ActorPrincipal, &t.UserAgent, &t.EventName, &t.EventTime,
			&t.DiffJSON, &t.RevertTxID, &t.RevertPlanDigest, &t.AdoptTxID, &t.AdoptPlanDigest,
			&statusRaw, &t.AutoRunID, &t.ResolutionNote, &t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, err
		}
		t.Cause = DriftCause(causeRaw)
		t.Status = DriftTicketStatus(statusRaw)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertBlueprint(ctx context.Context, bp *BlueprintRecord) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO blueprints (blueprint_id, version, description, spec_json, updated_by, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(blueprint_id, version) DO UPDATE SET
	description = excluded.description,
	spec_json = excluded.spec_json,
	updated_by = excluded.updated_by,
	updated_at = excluded.updated_at
`, bp.BlueprintID, bp.Version, bp.Description, bp.SpecJSON, bp.UpdatedBy, bp.UpdatedAt)
	return err
}

func (s *SQLiteStore) GetBlueprint(ctx context.Context, blueprintID, version string) (*BlueprintRecord, error) {
	var bp BlueprintRecord
	err := s.db.QueryRowContext(ctx, `
SELECT blueprint_id, version, description, spec_json, updated_by, updated_at
FROM blueprints WHERE blueprint_id = ? AND version = ?
`, blueprintID, version).Scan(&bp.BlueprintID, &bp.Version, &bp.Description, &bp.SpecJSON, &bp.UpdatedBy, &bp.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &bp, err
}

func (s *SQLiteStore) ListBlueprints(ctx context.Context) ([]BlueprintRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT blueprint_id, version, description, spec_json, updated_by, updated_at FROM blueprints ORDER BY blueprint_id, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlueprintRecord
	for rows.Next() {
		var bp BlueprintRecord
		if err := rows.Scan(&bp.BlueprintID, &bp.Version, &bp.Description, &bp.SpecJSON, &bp.UpdatedBy, &bp.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, bp)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertBlueprintInstance(ctx context.Context, inst *BlueprintInstance) error {
	if inst.InstanceKey == "" {
		inst.InstanceKey = inst.BlueprintID + "/" + inst.Instance
	}
	if inst.Status == "" {
		inst.Status = "ACTIVE"
	}
	paramsRaw, err := marshalJSONNullable(inst.Params)
	if err != nil {
		return err
	}
	nodesRaw, err := marshalJSONNullable(inst.NodeIDs)
	if err != nil {
		return err
	}
	outputsRaw, err := marshalJSONNullable(inst.Outputs)
	if err != nil {
		return err
	}
	baseRaw, err := marshalJSONNullable(inst.RenderedBase)
	if err != nil {
		return err
	}
	lockedRaw, err := marshalJSONNullable(inst.LockedAttrs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO blueprint_instances (instance_key, blueprint_id, instance, version, params_json, node_ids_json, outputs_json, rendered_base_json, locked_attrs_json, status, updated_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(instance_key) DO UPDATE SET
	version = excluded.version,
	params_json = excluded.params_json,
	node_ids_json = excluded.node_ids_json,
	outputs_json = excluded.outputs_json,
	rendered_base_json = excluded.rendered_base_json,
	locked_attrs_json = excluded.locked_attrs_json,
	status = excluded.status,
	updated_by = excluded.updated_by,
	updated_at = excluded.updated_at
`, inst.InstanceKey, inst.BlueprintID, inst.Instance, inst.Version, paramsRaw, nodesRaw, outputsRaw, baseRaw, lockedRaw, inst.Status, inst.UpdatedBy, inst.CreatedAt, inst.UpdatedAt)
	return err
}

func scanBlueprintInstance(scan func(dest ...any) error) (*BlueprintInstance, error) {
	var inst BlueprintInstance
	var paramsRaw, nodesRaw, outputsRaw, baseRaw, lockedRaw string
	if err := scan(&inst.InstanceKey, &inst.BlueprintID, &inst.Instance, &inst.Version, &paramsRaw, &nodesRaw, &outputsRaw, &baseRaw, &lockedRaw, &inst.Status, &inst.UpdatedBy, &inst.CreatedAt, &inst.UpdatedAt); err != nil {
		return nil, err
	}
	var err error
	if inst.Params, err = unmarshalMapNullable(paramsRaw); err != nil {
		return nil, err
	}
	if inst.NodeIDs, err = unmarshalStringsNullable(nodesRaw); err != nil {
		return nil, err
	}
	if inst.Outputs, err = unmarshalMapNullable(outputsRaw); err != nil {
		return nil, err
	}
	if strings.TrimSpace(baseRaw) != "" {
		if err := json.Unmarshal([]byte(baseRaw), &inst.RenderedBase); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(lockedRaw) != "" {
		if err := json.Unmarshal([]byte(lockedRaw), &inst.LockedAttrs); err != nil {
			return nil, err
		}
	}
	return &inst, nil
}

func (s *SQLiteStore) GetBlueprintInstance(ctx context.Context, blueprintID, instance string) (*BlueprintInstance, error) {
	key := blueprintID + "/" + instance
	row := s.db.QueryRowContext(ctx, `
SELECT instance_key, blueprint_id, instance, version, params_json, node_ids_json, outputs_json, rendered_base_json, locked_attrs_json, status, updated_by, created_at, updated_at
FROM blueprint_instances WHERE instance_key = ?
`, key)
	inst, err := scanBlueprintInstance(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return inst, err
}

func (s *SQLiteStore) ListBlueprintInstances(ctx context.Context, blueprintID string) ([]BlueprintInstance, error) {
	var rows *sql.Rows
	var err error
	if blueprintID != "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT instance_key, blueprint_id, instance, version, params_json, node_ids_json, outputs_json, rendered_base_json, locked_attrs_json, status, updated_by, created_at, updated_at
FROM blueprint_instances WHERE blueprint_id = ? ORDER BY blueprint_id, instance
`, blueprintID)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT instance_key, blueprint_id, instance, version, params_json, node_ids_json, outputs_json, rendered_base_json, locked_attrs_json, status, updated_by, created_at, updated_at
FROM blueprint_instances ORDER BY blueprint_id, instance
`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlueprintInstance
	for rows.Next() {
		inst, err := scanBlueprintInstance(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *inst)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteBlueprintInstance(ctx context.Context, blueprintID, instance string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blueprint_instances WHERE instance_key = ?`, blueprintID+"/"+instance)
	return err
}

func (s *SQLiteStore) AppendAuditEvent(ctx context.Context, ev *AuditEvent) error {
	payloadRaw, err := marshalJSONNullable(ev.Payload)
	if err != nil {
		return err
	}
	sev := ev.Severity
	if sev == "" {
		sev = "info"
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO audit_events (event_id, ts, kind, severity, actor, tx_id, run_id, node_id, risk_tier, summary, payload_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, ev.EventID, ev.Timestamp, ev.Kind, sev, ev.Actor, ev.TxID, ev.RunID, ev.NodeID, ev.RiskTier, ev.Summary, payloadRaw)
	if err != nil {
		return err
	}
	ev.Seq, _ = res.LastInsertId()
	return nil
}

func (s *SQLiteStore) ListAuditEventsSince(ctx context.Context, afterSeq int64, limit int) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, event_id, ts, kind, severity, actor, tx_id, run_id, node_id, risk_tier, summary, payload_json
FROM audit_events
WHERE seq > ?
ORDER BY seq ASC
LIMIT ?
`, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var ev AuditEvent
		var payloadRaw string
		if err := rows.Scan(&ev.Seq, &ev.EventID, &ev.Timestamp, &ev.Kind, &ev.Severity, &ev.Actor, &ev.TxID, &ev.RunID, &ev.NodeID, &ev.RiskTier, &ev.Summary, &payloadRaw); err != nil {
			return nil, err
		}
		if ev.Payload, err = unmarshalMapNullable(payloadRaw); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListRecentRuns(ctx context.Context, limit int) ([]RunSummary, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT run_id, MAX(tx_id), COUNT(*), GROUP_CONCAT(node_id, ','), MAX(created_at)
FROM run_snapshots
GROUP BY run_id
ORDER BY MAX(created_at) DESC, run_id DESC
LIMIT ?
`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunSummary
	for rows.Next() {
		var rs RunSummary
		var nodesCSV string
		if err := rows.Scan(&rs.RunID, &rs.TxID, &rs.NodeCount, &nodesCSV, &rs.CreatedAt); err != nil {
			return nil, err
		}
		if nodesCSV != "" {
			rs.Nodes = strings.Split(nodesCSV, ",")
			sort.Strings(rs.Nodes)
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Ensure json import is always referenced for helper consistency.
var _ = json.Valid
