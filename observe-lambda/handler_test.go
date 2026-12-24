package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
)

type memStore struct {
	mu          sync.Mutex
	nodes       map[string]*CandidateNode
	extIdx      map[string][]string // account\x00extID -> []nodeID
	findCalls   int
	markCalls   int
	heartbeats  int
	lastMode    string
	failOnExtID string
}

func newMemStore() *memStore {
	return &memStore{
		nodes:  make(map[string]*CandidateNode),
		extIdx: make(map[string][]string),
	}
}

func (m *memStore) addNode(n CandidateNode, extIDs ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := n
	m.nodes[n.NodeID] = &cp
	for _, eid := range extIDs {
		k := cacheKey(n.AccountID, eid)
		m.extIdx[k] = append(m.extIdx[k], n.NodeID)
	}
}

func (m *memStore) FindNodesByExternalIDs(_ context.Context, accountID string, externalIDs []string) ([]CandidateNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findCalls++
	for _, eid := range externalIDs {
		if m.failOnExtID != "" && eid == m.failOnExtID {
			return nil, errors.New("simulated transient db timeout")
		}
	}
	seen := make(map[string]struct{})
	var out []CandidateNode
	for _, eid := range externalIDs {
		for _, nid := range m.extIdx[cacheKey(accountID, eid)] {
			if _, ok := seen[nid]; ok {
				continue
			}
			seen[nid] = struct{}{}
			if node := m.nodes[nid]; node != nil && node.Status != "IN_FLIGHT" {
				out = append(out, *node)
			}
		}
	}
	return out, nil
}

func (m *memStore) MarkNodesDrifted(_ context.Context, nodeIDs []string, nowSec int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.markCalls++
	var count int64
	for _, nid := range nodeIDs {
		if node := m.nodes[nid]; node != nil && node.Status != "IN_FLIGHT" {
			node.Status = "DRIFTED"
			node.LastObservedAt = nowSec
			count++
		}
	}
	return count, nil
}

func (m *memStore) RecordHeartbeat(_ context.Context, _, mode string, _ bool, _, _, _ int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.heartbeats++
	m.lastMode = mode
	return nil
}

func (m *memStore) ListManagedExternalIDs(_ context.Context) (map[string]struct{}, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]struct{}, len(m.extIdx)*2)
	for k := range m.extIdx {
		out[k] = struct{}{}
	}
	return out, nil
}

func TestLambdaSQSHandlerPartialBatchAndFastReject(t *testing.T) {
	st := newMemStore()
	commitTS := time.Date(2026, 12, 20, 18, 0, 10, 0, time.UTC).Unix()
	st.addNode(CandidateNode{
		NodeID:         "s3/prod-logs",
		AccountID:      "111122223333",
		Status:         "CLEAN",
		LastObservedAt: commitTS,
	}, "prod-logs-bucket")
	st.addNode(CandidateNode{
		NodeID:         "iam/human-role",
		AccountID:      "111122223333",
		Status:         "CLEAN",
		LastObservedAt: commitTS,
	}, "arn:aws:iam::111122223333:role/human-admin")
	st.addNode(CandidateNode{
		NodeID:         "kms/key-fail",
		AccountID:      "111122223333",
		Status:         "CLEAN",
		LastObservedAt: commitTS,
	}, "arn:aws:kms:eu-north-1:111122223333:key/fail-1234")
	st.failOnExtID = "arn:aws:kms:eu-north-1:111122223333:key/fail-1234"

	h := NewHandler(st, Config{
		ObserverID:       "lambda-prod",
		HeartbeatTTLSec:  1800,
		IgnorePrincipals: []string{"arn:aws:iam::111122223333:role/substate-ci-deployer"},
		CacheTTL:         60 * time.Second,
	})
	h.nowFn = func() time.Time { return time.Date(2026, 12, 20, 18, 5, 0, 0, time.UTC) }

	sqsEv := events.SQSEvent{
		Records: []events.SQSMessage{
			// 1. Corrupt JSON -> must be returned in BatchItemFailures!
			{MessageId: "msg-corrupt", Body: "{bad-json"},
			// 2. Unmanaged bucket -> rejected in RAM cache with ZERO FindNodesByExternalIDs call!
			{MessageId: "msg-unmanaged", Body: `{"source":"aws.s3","account":"111122223333","detail":{"eventTime":"2026-12-20T18:01:00Z","eventName":"PutBucketTagging","readOnly":false,"requestParameters":{"bucketName":"unmanaged-scratch-bucket"}}}`},
			// 3. Deployer role echo -> ignored & acknowledged!
			{MessageId: "msg-deployer", Body: `{"source":"aws.s3","account":"111122223333","detail":{"eventTime":"2026-12-20T18:02:00Z","eventName":"PutBucketTagging","readOnly":false,"userIdentity":{"sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111122223333:role/substate-ci-deployer"}}},"requestParameters":{"bucketName":"prod-logs-bucket"}}}`},
			// 4. Same-second human edit on prod-logs-bucket -> marks s3/prod-logs DRIFTED (and NOT iam/human-role)!
			{MessageId: "msg-drift", Body: `{"source":"aws.s3","account":"111122223333","detail":{"eventTime":"2026-12-20T18:00:10Z","eventName":"PutBucketTagging","readOnly":false,"userIdentity":{"arn":"arn:aws:iam::111122223333:role/human-admin"},"requestParameters":{"bucketName":"prod-logs-bucket"}}}`},
			// 5. Transient DB failure on kms/key-fail -> must be returned in BatchItemFailures!
			{MessageId: "msg-dberr", Body: `{"source":"aws.kms","account":"111122223333","detail":{"eventTime":"2026-12-20T18:03:00Z","eventName":"DisableKey","readOnly":false,"resources":[{"ARN":"arn:aws:kms:eu-north-1:111122223333:key/fail-1234"}]}}`},
			// 6. Canary heartbeat -> records observer_heartbeats!
			{MessageId: "msg-canary", Body: `{"source":"substate.observe","detail-type":"substate.observe.canary","detail":{}}`},
		},
	}

	resp, err := h.HandleSQSEvent(context.Background(), sqsEv)
	if err != nil {
		t.Fatalf("unexpected error from HandleSQSEvent: %v", err)
	}

	if len(resp.BatchItemFailures) != 2 {
		t.Fatalf("expected 2 BatchItemFailures (corrupt + dberr), got %d: %#v", len(resp.BatchItemFailures), resp.BatchItemFailures)
	}
	failed := map[string]bool{}
	for _, f := range resp.BatchItemFailures {
		failed[f.ItemIdentifier] = true
	}
	if !failed["msg-corrupt"] || !failed["msg-dberr"] {
		t.Fatalf("expected msg-corrupt and msg-dberr in BatchItemFailures, got %#v", failed)
	}

	// Verify s3/prod-logs was marked DRIFTED and iam/human-role stayed CLEAN.
	if st.nodes["s3/prod-logs"].Status != "DRIFTED" {
		t.Fatalf("expected s3/prod-logs DRIFTED, got %s", st.nodes["s3/prod-logs"].Status)
	}
	if st.nodes["iam/human-role"].Status != "CLEAN" {
		t.Fatalf("expected iam/human-role CLEAN (userIdentity excluded), got %s", st.nodes["iam/human-role"].Status)
	}

	// Verify unmanaged message was fast-rejected in RAM: FindNodesByExternalIDs should only be called
	// for msg-drift and msg-dberr (2 calls), NOT for msg-unmanaged!
	if st.findCalls != 2 {
		t.Fatalf("expected exactly 2 indexed DB lookups (fast-rejecting msg-unmanaged), got %d", st.findCalls)
	}
	if st.heartbeats < 1 || st.lastMode != "lambda-sqs" {
		t.Fatalf("expected lambda-sqs heartbeat recorded, got count=%d mode=%q", st.heartbeats, st.lastMode)
	}
}

func TestAWSLambdaGoRuntimeSignatureCompatibility(t *testing.T) {
	st := newMemStore()
	h := NewHandler(st, Config{
		ObserverID:       "lambda-sig-check",
		IgnorePrincipals: []string{"arn:aws:iam::111122223333:role/substate-ci-deployer"},
	})
	rawPayload, err := json.Marshal(events.SQSEvent{
		Records: []events.SQSMessage{
			{MessageId: "sig-corrupt", Body: "{bad-json"},
			{MessageId: "sig-readonly", Body: `{"source":"aws.s3","account":"111122223333","detail":{"readOnly":true,"eventName":"GetBucketTagging"}}`},
		},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	lh := lambda.NewHandler(h.HandleSQSEvent)
	out, err := lh.Invoke(context.Background(), rawPayload)
	if err != nil {
		t.Fatalf("aws-lambda-go Invoke rejected handler signature or returned error: %v", err)
	}
	var resp events.SQSEventResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("unmarshal SQSEventResponse %q: %v", string(out), err)
	}
	if len(resp.BatchItemFailures) != 1 || resp.BatchItemFailures[0].ItemIdentifier != "sig-corrupt" {
		t.Fatalf("expected only sig-corrupt in BatchItemFailures, got %#v", resp.BatchItemFailures)
	}
}
