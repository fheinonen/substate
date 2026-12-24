# Serverless Event-Driven Drift Marking (`observe-lambda`)

This stack replaces a 24/7 SQS-polling Fargate daemon with a tiny, least-privilege **ARM64 Go Lambda** (~128 MB, ~5 ms, well within AWS Lambda's permanent free tier) that marks matching `GraphStore` nodes `DRIFTED` on EventBridge CloudTrail events, while keeping **backup sweeps** and **Mode 1 reconciliation** cleanly decoupled.

## Architecture

```text
EventBridge (readOnly=false, errorCode absent, managed eventSources, $or missing-arn / anything-but CI deployer)
   + 15m synthetic canary ──▶ SQS (4d retention) ──▶ DLQ (14d retention, maxReceiveCount=5)
                                 │  (ESM FilterCriteria + ReportBatchItemFailures)
                                 ▼
                      ARM64 observe-lambda (128 MB, concurrency ≤ 5)
                                 │  indexed `node_external_ids` (opt-in warm RAM cache)
                                 ▼
                            PostgreSQL
                                 ▲
           ┌─────────────────────┴──────────────────────┐
           │                                            │
   Scheduled Backup Sweep                       Separate Reconciler
   `substate observe --once`                    `substate observe --drifted-only --reconcile --once`
```

See [`docs/OBSERVE_IDENTITY_CONTRACT.md`](../../docs/OBSERVE_IDENTITY_CONTRACT.md) and [`spec/observe_identity_contract.json`](../../spec/observe_identity_contract.json) for the canonical identity-indexing allowlist and CloudTrail filtering contract enforced across Zig and Go.

## 1. Build the ARM64 Lambda ZIP

```bash
cd observe-lambda
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o bootstrap .
zip -j observe-lambda-arm64.zip bootstrap
rm -f bootstrap
```

## 2. Generate Minimal EventBridge Filters from Your GraphStore

Automatically derive the exact CloudTrail `eventSource` allowlist from the resource types currently tracked in your database (so resource types you don't manage never enter SQS or invoke Lambda):

```bash
# Regional rule (deploy in each active workload region)
substate observe-pattern \
  --db "$SUBSTATE_DB_URL" \
  --region-scope regional \
  --ignore-principal "arn:aws:iam::111122223333:role/substate-ci-deployer"

# Global rule (deploy in us-east-1 for IAM, CloudFront, Route 53, Organizations)
substate observe-pattern \
  --db "$SUBSTATE_DB_URL" \
  --region-scope global \
  --ignore-principal "arn:aws:iam::111122223333:role/substate-ci-deployer"

# Optional: Lambda SQS Event Source Mapping FilterCriteria (includes canary pass-through)
substate observe-pattern \
  --db "$SUBSTATE_DB_URL" \
  --esm-filter \
  --ignore-principal "arn:aws:iam::111122223333:role/substate-ci-deployer"
```

## 3. Deploy & Run Sweep/Reconcile Separately

```bash
substate apply ./examples/observe-lambda \
  --var "substate_db_url=$SUBSTATE_DB_URL" \
  --auto-approve
```

Run the slow backup sweep (catches non-CloudTrail/service-initiated changes and provider schema upgrades) and optional Mode 1 self-healing separately from CI or an EventBridge-scheduled ECS task:

```bash
# Backup sweep (every few hours)
substate observe ./infra --db "$SUBSTATE_DB_URL" --once

# Targeted Mode 1 reconciliation (only DRIFTED nodes)
substate observe ./infra --db "$SUBSTATE_DB_URL" --drifted-only --reconcile --once
```
