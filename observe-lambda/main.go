package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
)

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt64(key string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return def
	}
	return v
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func main() {
	onceStdin := flag.Bool("once-stdin", false, "Read a single SQSEvent JSON payload from stdin, print SQSEventResponse JSON, and exit")
	flag.Parse()

	dsn := envOrDefault("SUBSTATE_DB_URL", os.Getenv("DATABASE_URL"))
	if dsn == "" {
		log.Fatal("SUBSTATE_DB_URL or DATABASE_URL environment variable is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	store, err := NewPostgresStore(ctx, dsn, int32(envInt64("SUBSTATE_PG_MAX_CONNS", 2)))
	cancel()
	if err != nil {
		log.Fatalf("init postgres store: %v", err)
	}
	defer store.Close()

	// Default to 0 (direct O(log N) indexed Postgres lookup, zero blind window on newly created resources).
	// Set SUBSTATE_CACHE_TTL_SEC > 0 to opt into warm-Lambda RAM fast-reject for high-volume unmanaged writes.
	cacheSec := envInt64("SUBSTATE_CACHE_TTL_SEC", 0)
	var cacheTTL time.Duration
	if cacheSec > 0 {
		cacheTTL = time.Duration(cacheSec) * time.Second
	}

	h := NewHandler(store, Config{
		ObserverID:       envOrDefault("SUBSTATE_OBSERVER_ID", "lambda-sqs"),
		HeartbeatTTLSec:  envInt64("SUBSTATE_HEARTBEAT_TTL_SEC", 1800),
		IgnorePrincipals: splitCSV(os.Getenv("SUBSTATE_IGNORE_PRINCIPALS")),
		CacheTTL:         cacheTTL,
	})

	if *onceStdin {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatalf("read stdin: %v", err)
		}
		var ev events.SQSEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			log.Fatalf("parse SQSEvent JSON: %v", err)
		}
		resp, err := h.HandleSQSEvent(context.Background(), ev)
		if err != nil {
			log.Fatalf("handle SQSEvent: %v", err)
		}
		enc, _ := json.MarshalIndent(resp, "", "  ")
		_, _ = os.Stdout.Write(append(enc, '\n'))
		return
	}

	lambda.Start(h.HandleSQSEvent)
}
