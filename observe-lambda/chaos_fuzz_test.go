package main

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
)

type chaosCorpus struct {
	CommitTimestamp  int64       `json:"commit_timestamp"`
	IgnorePrincipals []string    `json:"ignore_principals"`
	Nodes            []chaosNode `json:"nodes"`
	Cases            []chaosCase `json:"cases"`
}

type chaosNode struct {
	NodeID      string   `json:"node_id"`
	AccountID   string   `json:"account_id"`
	Type        string   `json:"type"`
	Status      string   `json:"status"`
	ExternalIDs []string `json:"external_ids"`
}

type chaosCase struct {
	Name          string          `json:"name"`
	ExpectError   bool            `json:"expect_error"`
	ExpectDrifted []string        `json:"expect_drifted"`
	Event         json.RawMessage `json:"event"`
	RawBody       string          `json:"raw_body"`
}

func loadChaosCorpus(tb testing.TB) chaosCorpus {
	tb.Helper()
	raw, err := os.ReadFile("../spec/cloudtrail_chaos_corpus.json")
	if err != nil {
		tb.Fatalf("read ../spec/cloudtrail_chaos_corpus.json: %v", err)
	}
	var c chaosCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		tb.Fatalf("parse chaos corpus: %v", err)
	}
	return c
}

func TestCloudTrailChaosCorpus(t *testing.T) {
	corpus := loadChaosCorpus(t)
	if len(corpus.Cases) < 25 {
		t.Fatalf("expected >= 25 chaos cases, got %d", len(corpus.Cases))
	}

	for _, cacheTTL := range []time.Duration{0, 60 * time.Second} {
		modeName := "direct-db"
		if cacheTTL > 0 {
			modeName = "warm-ram-cache"
		}
		t.Run(modeName, func(t *testing.T) {
			for _, tc := range corpus.Cases {
				t.Run(tc.Name, func(t *testing.T) {
					st := newMemStore()
					for _, n := range corpus.Nodes {
						st.addNode(CandidateNode{
							NodeID:         n.NodeID,
							AccountID:      n.AccountID,
							Status:         n.Status,
							LastObservedAt: corpus.CommitTimestamp,
						}, n.ExternalIDs...)
					}

					h := NewHandler(st, Config{
						ObserverID:       "lambda-chaos",
						IgnorePrincipals: corpus.IgnorePrincipals,
						CacheTTL:         cacheTTL,
					})
					h.nowFn = func() time.Time { return time.Unix(corpus.CommitTimestamp+300, 0).UTC() }

					body := tc.RawBody
					if body == "" {
						body = string(tc.Event)
					}

					resp, err := h.HandleSQSEvent(context.Background(), events.SQSEvent{
						Records: []events.SQSMessage{{MessageId: tc.Name, Body: body}},
					})
					if err != nil {
						t.Fatalf("HandleSQSEvent returned unexpected error: %v", err)
					}

					gotErr := len(resp.BatchItemFailures) > 0
					if gotErr != tc.ExpectError {
						t.Fatalf("expect_error=%v, got batchItemFailures=%#v", tc.ExpectError, resp.BatchItemFailures)
					}

					var gotDrifted []string
					for _, n := range corpus.Nodes {
						stNode := st.nodes[n.NodeID]
						if n.Status == "IN_FLIGHT" && stNode.Status != "IN_FLIGHT" {
							t.Fatalf("IN_FLIGHT node %s was clobbered to %s", n.NodeID, stNode.Status)
						}
						if stNode.Status == "DRIFTED" {
							gotDrifted = append(gotDrifted, n.NodeID)
						}
					}
					sort.Strings(gotDrifted)
					want := append([]string(nil), tc.ExpectDrifted...)
					sort.Strings(want)

					if len(gotDrifted) != len(want) {
						t.Fatalf("drifted mismatch: got=%v want=%v", gotDrifted, want)
					}
					for i := range want {
						if gotDrifted[i] != want[i] {
							t.Fatalf("drifted[%d] mismatch: got=%v want=%v", i, gotDrifted, want)
						}
					}
				})
			}
		})
	}
}

func FuzzHandleSQSEvent(f *testing.F) {
	corpus := loadChaosCorpus(f)
	for _, tc := range corpus.Cases {
		if tc.RawBody != "" {
			f.Add(tc.RawBody)
		} else if len(tc.Event) > 0 {
			f.Add(string(tc.Event))
		}
	}
	f.Add("")
	f.Add("null")
	f.Add("[]")
	f.Add(`{"detail":null}`)
	f.Add(`{"detail":{"readOnly":"not-a-bool","errorCode":123,"userIdentity":[]}}`)
	f.Add(`{"detail":{"requestParameters":{"nested":[[[[[{"bucketName":"prod-logs-bucket"}]]]]]}}}`)

	f.Fuzz(func(t *testing.T, rawBody string) {
		st := newMemStore()
		for _, n := range corpus.Nodes {
			st.addNode(CandidateNode{
				NodeID:         n.NodeID,
				AccountID:      n.AccountID,
				Status:         n.Status,
				LastObservedAt: corpus.CommitTimestamp,
			}, n.ExternalIDs...)
		}
		h := NewHandler(st, Config{
			ObserverID:       "lambda-fuzz",
			IgnorePrincipals: corpus.IgnorePrincipals,
			CacheTTL:         0,
		})
		h.nowFn = func() time.Time { return time.Unix(corpus.CommitTimestamp+300, 0).UTC() }

		// Must NEVER panic or return a top-level handler error (always partial batch failures).
		_, err := h.HandleSQSEvent(context.Background(), events.SQSEvent{
			Records: []events.SQSMessage{{MessageId: "fuzz-1", Body: rawBody}},
		})
		if err != nil {
			t.Fatalf("HandleSQSEvent returned error: %v", err)
		}
		// Invariant: IN_FLIGHT node must NEVER be clobbered regardless of payload.
		if st.nodes["s3/inflight-node"].Status != "IN_FLIGHT" {
			t.Fatalf("IN_FLIGHT invariant violated: status=%s", st.nodes["s3/inflight-node"].Status)
		}
	})
}
