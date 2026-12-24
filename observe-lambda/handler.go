package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	CanarySource     = "substate.observe"
	CanaryDetailType = "substate.observe.canary"
)

// CandidateNode is the minimal node metadata returned by an indexed lookup in `node_external_ids`.
type CandidateNode struct {
	NodeID         string
	AccountID      string
	Status         string
	LastObservedAt int64
}

// Store abstracts the PostgreSQL operations needed by the serverless SQS drift marker.
type Store interface {
	FindNodesByExternalIDs(ctx context.Context, accountID string, externalIDs []string) ([]CandidateNode, error)
	MarkNodesDrifted(ctx context.Context, nodeIDs []string, nowSec int64) (int64, error)
	RecordHeartbeat(ctx context.Context, observerID, mode string, sqsEnabled bool, nowSec, lastSweepSec, ttlSec int64) error
	ListManagedExternalIDs(ctx context.Context) (map[string]struct{}, error)
}

// Config configures the SQS -> DRIFTED Lambda handler.
type Config struct {
	ObserverID       string
	HeartbeatTTLSec  int64
	IgnorePrincipals []string
	CacheTTL         time.Duration
}

// Handler processes EventBridge CloudTrail & canary messages from SQS and marks
// matching GraphStore nodes DRIFTED using partial batch failure reporting.
type Handler struct {
	store Store
	cfg   Config
	nowFn func() time.Time

	cacheMu        sync.RWMutex
	managedKeys    map[string]struct{}
	cacheExpiresAt time.Time
}

func NewHandler(store Store, cfg Config) *Handler {
	if cfg.ObserverID == "" {
		cfg.ObserverID = "lambda-sqs"
	}
	if cfg.HeartbeatTTLSec <= 0 {
		cfg.HeartbeatTTLSec = 1800 // 30m TTL (paired with 15m EventBridge canary)
	}
	return &Handler{
		store: store,
		cfg:   cfg,
		nowFn: func() time.Time { return time.Now().UTC() },
	}
}

// HandleSQSEvent processes an SQS batch and returns partial batch failures so SQS
// retries / DLQs only failed records while deleting all cleanly handled messages.
func (h *Handler) HandleSQSEvent(ctx context.Context, sqsEvent events.SQSEvent) (events.SQSEventResponse, error) {
	resp := events.SQSEventResponse{
		BatchItemFailures: make([]events.SQSBatchItemFailure, 0),
	}
	if len(sqsEvent.Records) == 0 {
		return resp, nil
	}

	nowSec := h.nowFn().Unix()
	var succeeded int
	var heartbeatRecorded bool

	for _, rec := range sqsEvent.Records {
		isCanary, err := h.processRecord(ctx, rec.Body, nowSec)
		if err != nil {
			log.Printf("WARN message_id=%s ingest_failed=%v (returning for SQS retry/DLQ)", rec.MessageId, err)
			resp.BatchItemFailures = append(resp.BatchItemFailures, events.SQSBatchItemFailure{
				ItemIdentifier: rec.MessageId,
			})
			continue
		}
		succeeded++
		if isCanary {
			heartbeatRecorded = true
		}
	}

	// Keep `observer_heartbeats` fresh whenever any message in the batch succeeded,
	// unless all messages failed (fail-safe: let heartbeat expire if DB/pipeline breaks).
	if succeeded > 0 && !heartbeatRecorded {
		if err := h.store.RecordHeartbeat(ctx, h.cfg.ObserverID, "lambda-sqs", true, nowSec, 0, h.cfg.HeartbeatTTLSec); err != nil {
			log.Printf("WARN failed to refresh observer_heartbeats: %v", err)
		}
	}
	return resp, nil
}

func (h *Handler) processRecord(ctx context.Context, body string, nowSec int64) (bool, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return false, errors.New("empty SQS message body")
	}

	var root map[string]any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return false, fmt.Errorf("invalid event JSON: %w", err)
	}

	// 1. Synthetic canary event: proves EventBridge -> SQS -> Lambda -> Postgres end-to-end.
	src, _ := root["source"].(string)
	dt, _ := root["detail-type"].(string)
	if src == CanarySource && dt == CanaryDetailType {
		if err := h.store.RecordHeartbeat(ctx, h.cfg.ObserverID, "lambda-sqs", true, nowSec, 0, h.cfg.HeartbeatTTLSec); err != nil {
			return false, fmt.Errorf("canary heartbeat failed: %w", err)
		}
		return true, nil
	}

	// 2. Principal suppression (deployer self-echoes).
	if isIgnoredPrincipal(root, h.cfg.IgnorePrincipals) {
		return false, nil
	}

	// 3. Defense-in-depth: drop readOnly=true and failed/denied (errorCode != "") calls.
	if det, ok := root["detail"].(map[string]any); ok {
		if ro, ok := det["readOnly"].(bool); ok && ro {
			return false, nil
		}
		if ec, ok := det["errorCode"].(string); ok && strings.TrimSpace(ec) != "" {
			return false, nil
		}
	}

	accountID, _ := root["account"].(string)
	eventTime := extractEventTimestamp(root)

	// 4. Collect candidate external resource identifiers (skipping userIdentity & envelope metadata).
	needles := collectCandidateIDs(root)
	if len(needles) == 0 {
		return false, nil
	}

	// 5. Optional warm-Lambda in-memory fast reject: skip Postgres entirely for unmanaged resources.
	if h.cfg.CacheTTL > 0 {
		hit, err := h.anyManagedInCache(ctx, accountID, needles)
		if err != nil {
			log.Printf("WARN cache refresh failed, falling back to direct indexed lookup: %v", err)
		} else if !hit {
			return false, nil
		}
	}

	// 6. O(log N) indexed lookup in `node_external_ids JOIN nodes`.
	candidates, err := h.store.FindNodesByExternalIDs(ctx, accountID, needles)
	if err != nil {
		return false, fmt.Errorf("lookup external ids: %w", err)
	}
	if len(candidates) == 0 {
		return false, nil
	}

	var toMark []string
	for _, n := range candidates {
		if accountID != "" && n.AccountID != accountID {
			continue
		}
		if n.Status == "IN_FLIGHT" {
			continue
		}
		if eventTime != nil && n.Status == "CLEAN" && n.LastObservedAt > 0 {
			et := *eventTime
			if len(h.cfg.IgnorePrincipals) > 0 {
				if et < n.LastObservedAt {
					continue
				}
			} else {
				if et <= n.LastObservedAt {
					continue
				}
			}
		}
		toMark = append(toMark, n.NodeID)
	}

	if len(toMark) == 0 {
		return false, nil
	}
	if _, err := h.store.MarkNodesDrifted(ctx, toMark, nowSec); err != nil {
		return false, fmt.Errorf("mark nodes drifted: %w", err)
	}
	return false, nil
}

func cacheKey(accountID, extID string) string {
	return accountID + "\x00" + extID
}

func (h *Handler) anyManagedInCache(ctx context.Context, accountID string, needles []string) (bool, error) {
	now := h.nowFn()
	h.cacheMu.RLock()
	keys := h.managedKeys
	fresh := keys != nil && now.Before(h.cacheExpiresAt)
	h.cacheMu.RUnlock()

	if !fresh {
		loaded, err := h.store.ListManagedExternalIDs(ctx)
		if err != nil {
			return true, err
		}
		h.cacheMu.Lock()
		h.managedKeys = loaded
		h.cacheExpiresAt = now.Add(h.cfg.CacheTTL)
		keys = loaded
		h.cacheMu.Unlock()
	}

	for _, n := range needles {
		if accountID != "" {
			if _, ok := keys[cacheKey(accountID, n)]; ok {
				return true, nil
			}
		} else {
			if _, ok := keys[cacheKey("", n)]; ok {
				return true, nil
			}
		}
	}
	return false, nil
}

func iamRoleToAssumedRolePrefix(pref string) string {
	const iamMarker = ":iam::"
	const roleMarker = ":role/"
	iamIdx := strings.Index(pref, iamMarker)
	if iamIdx < 0 {
		return ""
	}
	afterIAM := pref[iamIdx+len(iamMarker):]
	roleIdx := strings.Index(afterIAM, roleMarker)
	if roleIdx <= 0 {
		return ""
	}
	acct := afterIAM[:roleIdx]
	roleName := afterIAM[roleIdx+len(roleMarker):]
	if roleName == "" {
		return ""
	}
	suffix := "/"
	if strings.HasSuffix(roleName, "/") {
		suffix = ""
	}
	return pref[:iamIdx] + ":sts::" + acct + ":assumed-role/" + roleName + suffix
}

func matchesPrincipalBoundary(candidate, pref string) bool {
	if pref == "" {
		return false
	}
	if strings.HasSuffix(pref, "/") {
		return strings.HasPrefix(candidate, pref)
	}
	return candidate == pref || strings.HasPrefix(candidate, pref+"/")
}

func isIgnoredPrincipal(root map[string]any, ignore []string) bool {
	if len(ignore) == 0 {
		return false
	}
	det, ok := root["detail"].(map[string]any)
	if !ok {
		return false
	}
	ui, ok := det["userIdentity"].(map[string]any)
	if !ok {
		return false
	}
	var arns []string
	if a, ok := ui["arn"].(string); ok && a != "" {
		arns = append(arns, a)
	}
	if sc, ok := ui["sessionContext"].(map[string]any); ok {
		if si, ok := sc["sessionIssuer"].(map[string]any); ok {
			if a, ok := si["arn"].(string); ok && a != "" {
				arns = append(arns, a)
			}
		}
	}
	for _, a := range arns {
		for _, pref := range ignore {
			pref = strings.TrimSpace(pref)
			if pref == "" {
				continue
			}
			if matchesPrincipalBoundary(a, pref) {
				return true
			}
			if stsPref := iamRoleToAssumedRolePrefix(pref); stsPref != "" && strings.HasPrefix(a, stsPref) {
				return true
			}
		}
	}
	return false
}

func extractEventTimestamp(root map[string]any) *int64 {
	if det, ok := root["detail"].(map[string]any); ok {
		if et, ok := det["eventTime"].(string); ok {
			if t, err := time.Parse(time.RFC3339, et); err == nil {
				u := t.Unix()
				return &u
			}
		}
	}
	if ts, ok := root["time"].(string); ok {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			u := t.Unix()
			return &u
		}
	}
	return nil
}

var skipKeys = map[string]struct{}{
	"userIdentity":       {},
	"eventName":          {},
	"eventSource":        {},
	"eventID":            {},
	"eventTime":          {},
	"eventVersion":       {},
	"eventCategory":      {},
	"requestID":          {},
	"eventType":          {},
	"userAgent":          {},
	"sourceIPAddress":    {},
	"awsRegion":          {},
	"tlsDetails":         {},
	"recipientAccountId": {},
	"accountId":          {},
}

var identifierKeyPatterns = []string{
	"id", "arn", "bucket", "name", "url", "key", "identifier",
	"domain", "alias", "cluster", "queue", "topic", "table",
	"function", "stream", "distribution", "zone", "secret",
	"policy", "group", "role", "volume", "snapshot", "vpc",
	"subnet", "instance", "target",
}

func isIdentifierKey(k string) bool {
	low := strings.ToLower(k)
	for _, pat := range identifierKeyPatterns {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func collectCandidateIDs(root map[string]any) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 4 || len(s) > 256 || s[0] == '{' || s[0] == '[' {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	var walk func(v any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for k, val := range tv {
				if _, skip := skipKeys[k]; skip {
					continue
				}
				if s, ok := val.(string); ok {
					if isIdentifierKey(k) {
						add(s)
					}
				} else {
					walk(val)
				}
			}
		case []any:
			for _, item := range tv {
				walk(item)
			}
		}
	}

	if det, ok := root["detail"]; ok {
		walk(det)
	}
	if resArr, ok := root["resources"].([]any); ok {
		for _, item := range resArr {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}
	return out
}

// PostgresStore implements Store over PostgreSQL using pgxpool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(ctx context.Context, dsn string, maxConns int32) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	// Strip substate's custom `pool_max` DSN parameter before pgx sends RuntimeParams to Postgres.
	delete(cfg.ConnConfig.RuntimeParams, "pool_max")
	if maxConns <= 0 {
		maxConns = 2
	}
	cfg.MaxConns = maxConns
	cfg.MinConns = 0
	cfg.MaxConnIdleTime = 2 * time.Minute
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

func (p *PostgresStore) Close() {
	if p.pool != nil {
		p.pool.Close()
	}
}

func (p *PostgresStore) FindNodesByExternalIDs(ctx context.Context, accountID string, externalIDs []string) ([]CandidateNode, error) {
	if len(externalIDs) == 0 {
		return nil, nil
	}
	var (
		query string
		args  []any
	)
	if accountID != "" {
		query = `
			SELECT DISTINCT n.node_id, n.account_id, n.status, n.last_observed_at
			FROM node_external_ids e
			JOIN nodes n ON n.node_id = e.node_id
			WHERE e.account_id = $1 AND e.external_id = ANY($2::text[])
			  AND n.status <> 'IN_FLIGHT'`
		args = []any{accountID, externalIDs}
	} else {
		query = `
			SELECT DISTINCT n.node_id, n.account_id, n.status, n.last_observed_at
			FROM node_external_ids e
			JOIN nodes n ON n.node_id = e.node_id
			WHERE e.external_id = ANY($1::text[])
			  AND n.status <> 'IN_FLIGHT'`
		args = []any{externalIDs}
	}

	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CandidateNode
	for rows.Next() {
		var c CandidateNode
		if err := rows.Scan(&c.NodeID, &c.AccountID, &c.Status, &c.LastObservedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) MarkNodesDrifted(ctx context.Context, nodeIDs []string, nowSec int64) (int64, error) {
	if len(nodeIDs) == 0 {
		return 0, nil
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE nodes
		SET status = 'DRIFTED', last_observed_at = $1
		WHERE node_id = ANY($2::text[])
		  AND status <> 'IN_FLIGHT'
		  AND NOT EXISTS (
		      SELECT 1 FROM leases l WHERE l.node_id = nodes.node_id AND l.expires_at > $1
		  )`, nowSec, nodeIDs)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) RecordHeartbeat(ctx context.Context, observerID, mode string, sqsEnabled bool, nowSec, lastSweepSec, ttlSec int64) error {
	sqsInt := 0
	if sqsEnabled {
		sqsInt = 1
	}
	exp := nowSec + ttlSec
	_, err := p.pool.Exec(ctx, `
		INSERT INTO observer_heartbeats (observer_id, mode, sqs_enabled, last_heartbeat_at, last_sweep_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (observer_id) DO UPDATE SET
			mode = EXCLUDED.mode,
			sqs_enabled = EXCLUDED.sqs_enabled,
			last_heartbeat_at = EXCLUDED.last_heartbeat_at,
			last_sweep_at = GREATEST(observer_heartbeats.last_sweep_at, EXCLUDED.last_sweep_at),
			expires_at = EXCLUDED.expires_at`,
		observerID, mode, sqsInt, nowSec, lastSweepSec, exp)
	return err
}

func (p *PostgresStore) ListManagedExternalIDs(ctx context.Context) (map[string]struct{}, error) {
	rows, err := p.pool.Query(ctx, `SELECT account_id, external_id FROM node_external_ids`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]struct{})
	for rows.Next() {
		var acct, ext string
		if err := rows.Scan(&acct, &ext); err != nil {
			return nil, err
		}
		out[cacheKey(acct, ext)] = struct{}{}
		out[cacheKey("", ext)] = struct{}{}
	}
	return out, rows.Err()
}
