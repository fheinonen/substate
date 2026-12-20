# substate

Subgraph-level state locking, crash-safe WAL execution, and multi-account IaC orchestration built in **Zig 0.17.1** + **Go 1.26 (`tfshim`)** for **x86_64 Linux** using **SQLite3 / PostgreSQL** and **OpenTofu Registry** providers (`terraform-provider-aws v6.75.0`).

## Architecture

For a deep dive into how `substate` works under the hood (dataflows, subgraph locking, WAL crash recovery, fencing tokens, and the `tfshim` bridge), see **[`ARCHITECTURE.md`](ARCHITECTURE.md)**.

| Component | Target | Implementation |
|---|---|---|
| **Zig Core** | Zig `0.17.1` (`x86_64-linux`) | Uses `std.Io` and `main(init: std.process.Init)`. SQLite3 C amalgamation (`vendor/sqlite/`) and PostgreSQL `libpq` are bound via `b.addTranslateC` as regular Zig modules (`@import("sqlite3")`, `@import("libpq")`) with zero `@cImport`. |
| **Go `tfshim`** | Go `1.26+` + `terraform-plugin-go v0.31.0` + `hcl/v2` | Multiplexed JSON-RPC 2.0 server (`tfshim/main.go`, `pool.go`, `codec.go`, `hcl_compile.go`) over stdio **or** a warm `0600` Unix-socket daemon (`tfshim --listen <sock>` with LRU-bounded `SUBSTATE_MAX_OPEN_PROVIDERS`). Supports both `tfprotov5` and `tfprotov6`, schema-guided JSON ↔ cty/MessagePack encoding (including schema-free single/list block coercion), `$unknown` sentinels, `Private` bytes, optional `Identity` payloads, and a **built-in native Go HCL2 → Graph IR compiler** (`tfshim --compile-hcl`, zero `tofu`/Python dependency). |
| **Providers** | Any OpenTofu Registry Provider (`tfprotov5` & `tfprotov6`) | Fetched and SHA256-verified lazily from `registry.opentofu.org` using `required_providers` version constraints (`~>`, `>=`, exact, or latest)—works across AWS, GCP, Azure, Cloudflare, GitHub, Kubernetes, `random`, `local`, or mixed multi-provider stacks in one DAG. For `hashicorp/aws v6.75.0+`, exploits v6 per-resource `region` to keep one provider process per AWS account. |
| **Graph Store** | SQLite3 & PostgreSQL (`libpq`) | Backend-agnostic `GraphStore` interface (`src/store/graph_store.zig`) implemented on SQLite3 WAL (`src/store/sqlite.zig`) and official C `libpq` bindings (`src/store/postgres.zig` with native TLS `sslmode=verify-full`/mTLS, `SCRAM-SHA-256`, bounded connection pooling `pool_max`, server clock-skew calibration, `SERIALIZABLE` recursive CTE subgraph leases, and monotonic fencing tokens). Auto-selected via `--db postgres://...`. |
| **Authoring Frontends** | Native HCL2 · Pkl · Graph IR v1 JSON | Point `substate` directly at existing single- or multi-provider `.tf` directories (`tfshim --compile-hcl`, powered by `hashicorp/hcl/v2` + `go-cty` — supports `required_providers`, `provider` blocks with `alias`, child-module `providers = { ... }` forwarding, and compiles 504 multi-module resources across 7 regions × 3 envs in **~50 ms** with zero provider coupling), `.pkl` files, or raw Graph IR v1 JSON (`src/ir/graph_ir.zig` with `$ref`, `$concat`, and `$unknown` propagation). |

## Adopt `substate` in Your Existing Workflow (No HCL Rewrite, Zero `tofu` Runtime)

You do **not** need to rewrite existing Terraform/OpenTofu `.tf` modules, install `tofu`/`terraform` at runtime, or manage intermediate IR files. Point `substate` directly at your existing HCL directory — `substate`'s built-in Go HCL2 compiler evaluates `terraform { required_providers }`, `provider` blocks (with `alias`), `variable`, `locals`, `module` (local + `.terraform/modules/modules.json` + `providers = { ... }`), `count`, `for_each`, `dynamic` blocks, `depends_on`, standard HCL2 functions, `terraform.tfvars` / `*.auto.tfvars`, `TF_VAR_*`, `--var`, `--var-file`, and `--provider-map` in milliseconds in memory, lazily fetching any required OpenTofu Registry provider on demand (with optional `$SUBSTATE_HCL_COMPILER=scripts/tofu-to-ir.py` fallback if needed):

### Step 1: Build `substate` and fetch the AWS provider
```bash
zig build
zig-out/bin/substate provider fetch hashicorp/aws 6.75.0
```

### Step 2: Import your existing `.tfstate` (read-only on your current state)
```bash
# Merge one or more existing .tfstate v4 files into a single SQLite graph
# (preserves attributes, private bytes, identity, and cross-state edges)
zig-out/bin/substate import-tfstate terraform.tfstate \
  --account 111122223333 \
  --region eu-north-1 \
  --db substate.db
```

### Step 3: Verify zero-diff parity in strict read-only shadow mode
```bash
# Point substate directly at your existing HCL directory (never acquires locks or mutates AWS)
zig-out/bin/substate plan ./infra \
  --account 111122223333 \
  --region eu-north-1 \
  --var-file prod.tfvars \
  --db substate.db \
  --shadow
```
Once `--shadow` shows `0 mutations`, you have proven bit-for-bit parity with your existing Terraform/OpenTofu stack.

### Step 4: Use `substate` in your day-to-day PR & CI loop
```bash
# PR check: native HCL2 compile + fast dirty-only plan + guardrails + SHA-256 receipt + SLI metrics
zig-out/bin/substate plan ./infra \
  --account 111122223333 \
  --region eu-north-1 \
  --var env=prod \
  --db substate.db \
  --max-delete-ratio 20 \
  --plan-out pr.plan.json \
  --metrics-out run-sli.jsonl

# Merge/deploy: verify exact receipt, retry-safe idempotency key, staged rollout
zig-out/bin/substate apply ./infra \
  --account 111122223333 \
  --region eu-north-1 \
  --var env=prod \
  --db substate.db \
  --plan-in pr.plan.json \
  --idempotency-key "deploy-${GITHUB_RUN_ID:-local-1}" \
  --rollout by-env \
  --metrics-out run-sli.jsonl
```

### Step 5: Scale to multi-team CI or roll back anytime
- **Move from SQLite to shared PostgreSQL** (one command, SHA-256 verified across nodes, edges, WAL, and idempotency keys):
  ```bash
  zig-out/bin/substate migrate --from substate.db --to "postgres://user:pass@host:5432/substate?sslmode=verify-full&pool_max=8"
  ```
- **Need to roll back to Terraform / OpenTofu?** Export a valid v4 `.tfstate` anytime:
  ```bash
  zig-out/bin/substate export-tfstate --db substate.db --out rollback.tfstate
  ```

---

## Quick Start (Local Sandbox)

```bash
# Build substate + tfshim + testprovider and run all Zig, Go, and Verification Gate tests
zig build test --summary all

# Run the local multi-account vertical slice (dual-protocol testprovider)
zig-out/bin/substate plan examples/vertical-slice.json --db sandbox.db
zig-out/bin/substate apply examples/vertical-slice.json --db sandbox.db
zig-out/bin/substate status --db sandbox.db
zig-out/bin/substate destroy examples/vertical-slice.json --db sandbox.db
```

### Live AWS Sandbox (`hashicorp/aws v6.75.0` via OpenTofu Registry)

```bash
# Fetch and SHA256-verify terraform-provider-aws v6.75.0 (linux_amd64) from registry.opentofu.org
zig-out/bin/substate provider fetch hashicorp/aws 6.75.0

# Export short-lived STS credentials (and optional SUBSTATE_AWS_ROLE_ARN for cross-account assume_role)
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_SESSION_TOKEN=...
export AWS_REGION=eu-north-1

# Run full live create -> refresh -> tag update -> destroy vertical slice
./scripts/aws-sandbox-e2e.sh
```

### AWS Emulator (Zero-Cost Local Enterprise E2E)

`substate` also supports running the real `hashicorp/aws v6.75.0` provider locally against [AWS Emulator](https://github.com/aws/aws-emulator) (`127.0.0.1`, $0.00 cost, zero AWS credentials required), enabling fast, repeatable E2E testing of normally-expensive resources (NAT Gateway, Application Load Balancer, Route 53, Kinesis, KMS, Secrets Manager, ECS, ECR, DynamoDB, SQS, SNS, SSM, CloudWatch Logs, IAM):

```bash
# Runs an isolated ephemeral aws-emulator (-p 0 -t off), unsets real AWS creds, verifies
# Account=000000000000, and tests 27 resources across 13 services + 6 non-tag drifts + v1->v2
# cascading ForceNew REPLACE evolution (omits aws_s3_bucket while upstream aws/aws-emulator#56 is open):
./scripts/aws-emulator-e2e.sh
```

### Benchmarks: State-Handling Speedup vs. OpenTofu

```bash
# Reproducible head-to-head benchmarks (OpenTofu v1.13 vs substate on real hashicorp/aws v6.75.0, $0.00):
./scripts/bench-tofu-vs-substate.sh   # 80-resource multi-module HCL stack (2 modules, 12 for_each slices)
./scripts/bench-7region-504res.sh     # 504-resource global landing zone (7 AWS regions × 3 lifecycle envs)
./scripts/bench-25min-15k.sh          # 15,120-resource enterprise scale (7 regions × 3 envs × 30 teams; ~25-min OpenTofu estate)
```

Measured on an identical **7-region × 3-lifecycle-env (`dev`, `staging`, `prod`) = 504-resource HCL stack** (`eu-north-1`, `eu-west-1`, `eu-central-1`, `us-east-1`, `us-west-2`, `ap-southeast-1`, `ap-northeast-1`, real `hashicorp/aws v6.75.0` via v6 per-resource `region`, against local AWS Emulator):

| Workload (504 resources, 7 regions × 3 envs) | OpenTofu v1.13 | `substate` | Advantage |
|---|---|---|---|
| Zero-change plan (`0/504` dirty) | `9,523 ms` (`504` refreshed) | `339 ms` CLI / `16 ms` engine (`0` refreshed) | **28.1× faster** |
| 1-edit plan (`eu-north-1/prod`, `1/504` dirty) | `9,553 ms` (`504` refreshed) | `2,545 ms` (`1` refreshed; ~2.1s provider cold start) | **3.8× faster** |
| 1-edit apply (`1/504` dirty) | `10,120 ms` | `2,725 ms` | **3.7× faster** |
| 4-edit rollout plan (`ap-northeast-1/dev`, `4/504`) | `9,563 ms` (`504` refreshed) | `2,526 ms` (`4` refreshed) | **3.8× faster** |
| 4-edit rollout apply (`4/504` dirty) | `10,242 ms` | `2,643 ms` | **3.9× faster** |
| 4 concurrent global teams (4 regions, same state) | `3/3` concurrent teams **blocked** (`state lock`) | **All 4 succeeded in parallel** (`6,454 ms` combined) | **Zero lock contention** (~6.3× vs serialized) |

**Projected real-AWS wall time (504 resources, modeled):** Assuming ~2.5 AWS Read API calls per `ReadResource` (`~1,260` calls for OpenTofu vs `0–10` for `substate`), ~110 ms avg cross-region RTT across `eu-*`/`us-*`/`ap-*`, OpenTofu `-parallelism=10`, S3/DynamoDB remote state fetch/lock (~2–3 s), and realistic IAM/SSM/EC2 throttling backoffs (~5–15 s):

| Workload (504 resources, 7 regions — Real-AWS Projection) | OpenTofu v1.13 (est.) | `substate` (est.) | Projected Advantage |
|---|---|---|---|
| Zero-change plan (`0/504` dirty → `0` vs `~1,260` API calls) | `~20–35 s` | `~0.35 s` (`0` AWS calls) | **~60–100× faster** |
| 1-edit plan / apply (`1/504` dirty → `~3` vs `~1,260` calls) | `~20–38 s` | `~2.5–3.4 s` | **~8–12× faster** |
| 4-edit rollout plan / apply (`4/504` dirty → `~10` calls) | `~23–40 s` | `~2.8–3.6 s` | **~8–11× faster** |
| 4 concurrent global teams (serialized vs parallel) | `~90–150 s` (3 teams blocked) | `~6.5–8.0 s` (all 4 in parallel) | **~14–20× faster** |

**Measured at 25-Minute-OpenTofu Enterprise Scale (`15,120` resources = `7` regions × `3` envs × `30` teams, `10,710` edges, `./scripts/bench-25min-15k.sh`):**
On real AWS, refreshing 15,120 resources across 7 regions (`~37,800` AWS Read API calls at ~10 res/s + ~5 min local provider-plan CPU) takes **~25–30 minutes** on OpenTofu (`~7,500–10,000` resources under heavy IAM/Route 53/KMS throttling). Measured locally (`substate` `ReleaseSafe` + real `hashicorp/aws v6.75.0` on AWS Emulator):

| Workload (`15,120` resources, `10,710` edges) | OpenTofu v1.13 | `substate` (measured) | Advantage |
|---|---|---|---|
| One-time `import-tfstate` migration (`15,120` res) | — | `833 ms` | **< 1 second** |
| Zero-change plan (`0/15,120` dirty) | **`306,314 ms` (`5m 06s`)** measured *even with `-refresh=false` (0 AWS calls!)* | **`618 ms` CLI / `139 ms` engine** (`0` refreshed) | **495.7× faster** (local alone!) |
| 1-edit plan (`1/15,120` dirty, `eu-north-1/prod/t01`) | `~25 min` est. real AWS (`~37,800` API calls) | **`3,001 ms`** (`1` refreshed live) | **~500× faster** |
| 1-edit apply (`1/15,120` dirty) | `~25+ min` est. real AWS | **`3,203 ms`** (1-node subgraph lease + live apply) | **~470× faster** |
| 4-edit team rollout plan / apply (`4/15,120` dirty) | `~25+ min` est. real AWS | **`2,801 ms` plan / `3,066 ms` apply** | **~500× faster** |
| 4 concurrent global teams (4 regions, same state) | Serialized (`~100 min`, 3 teams blocked on lock) | **`6,713 ms` total** (all 4 in parallel, 0 lock waits) | **Zero lock contention** (~900× vs serialized) |
| **Warm `tfshim --listen` daemon** (`1/15,120` edit, `./scripts/bench-warm-daemon-15k.sh`) | `~25 min` est. real AWS (`306,314 ms` `-refresh=false`) | **`613 ms` plan** (`162–168 ms` engine) / **`875 ms` verified apply** (`~754 MB` RSS) | **10.7× faster vs cold `tfshim`** (**500× vs `-refresh=false`**, **~2,400× vs real AWS**) |

### Production Hardening: Warm Daemon, Guardrails & PostgreSQL Backend

Eliminate provider cold starts, guard against observer lag / TOCTOU drift / cross-team mutations, and run multi-runner teams against shared PostgreSQL:

```bash
# 1. Start a bounded warm tfshim Unix-socket daemon (reuses warm provider processes across runs)
SUBSTATE_MAX_OPEN_PROVIDERS=4 zig-out/bin/tfshim --listen /tmp/substate-tfshim.sock &
export SUBSTATE_TFSHIM_SOCKET=/tmp/substate-tfshim.sock

# 2. Plan with staleness fail-safe (--max-age), RBAC prefix scoping, blast-radius limits,
#    and deterministic SHA-256 plan receipt (--plan-out) against PostgreSQL:
zig-out/bin/substate plan landing-zone.ir.json \
  --db "postgres://substate:pass@127.0.0.1:5432/substate" \
  --max-age 3600 \
  --allow-prefix "eu-north-1/prod/team01/" \
  --max-mutations 10 --max-deletes 0 --max-replaces 0 \
  --plan-out approved.plan.json

# 3. Apply strictly verifying the approved SHA-256 plan receipt (aborts with PlanDigestMismatch on drift/edit):
zig-out/bin/substate apply landing-zone.ir.json \
  --db "postgres://substate:pass@127.0.0.1:5432/substate" \
  --plan-in approved.plan.json \
  --allow-prefix "eu-north-1/prod/team01/"

# Live end-to-end PostgreSQL 16 (SCRAM-SHA-256) + warm daemon + RBAC + receipt + Zombie Writer test ($0.00):
./scripts/postgres-e2e.sh
# Warm vs cold tfshim 15,120-resource benchmark on real hashicorp/aws v6.75.0 ($0.00):
./scripts/bench-warm-daemon-15k.sh
# Live resilience E2E (idempotency keys, staged rollouts, shrinking-graph guardrail, Chaos retries, SQLite -> Postgres migrate):
./scripts/resilience-e2e.sh
```

### Failure Resilience Primitives

Built specifically for the failure modes that actually break IaC control planes:

| Capability | What It Prevents | Flags / Commands |
|---|---|---|
| **Idempotency Keys** | Duplicate cloud mutations or silent parameter drift when CI runners retry timed-out/killed jobs (`idempotency_keys` table + SHA-256 fingerprint + cached replay; rejects altered IR with `IdempotencyKeyConflict`). | `--idempotency-key <key>`, `--idempotency-ttl <sec>` |
| **Staged Rollouts & Canary Circuit Breaker** | Bad shared-module pushes blasting all regions/envs simultaneously (`dev→staging→prod`, region-by-region, account-by-account, or canary slice; trips `CircuitBreakerTripped` on Wave 0 failure before touching prod). | `--rollout <all\|canary\|by-region\|by-account\|by-env>`, `--canary-count <n>` |
| **Shrinking-Graph Guardrail** | Broken/empty IR generators (`nodes: []`) wiping out a tracked fleet (`CatastrophicDeleteRatioExceeded`). | `--max-delete-ratio <0..100>` |
| **Chaos Monkey & Backoff Retries** | Silent rot in WAL crash recovery and transient provider/network throttling errors (exponential backoff + full jitter + deterministic PRNG fault injection). | `--chaos-seed <u64>`, `--chaos-rpc-fail-rate <pct>`, `--chaos-crash-rate <pct>`, `--chaos-latency-ms <ms>`, `--max-retries <n>` |
| **Single-Primary Postgres Hygiene & One-Shot Migration** | Lock pile-ups (`SET lock_timeout='5s'; SET statement_timeout='30s'`), poisoned idle connections (`PQTRANS_IDLE` guard), full-table observer scans (composite indexes), and risky SQLite → Postgres cutovers (`substate migrate` copies nodes, edges, WAL intents, and idempotency keys with bit-for-bit SHA-256 parity). | `substate migrate --from substate.db --to postgres://...`, `substate migrate verify` |
| **External-First SLI Metrics & Rollback Escape Hatch** | Blind error budgets in CI (append-only `O_APPEND` JSONL or atomic-rename Prometheus `.prom` export) and vendor lock-in (lossless `.tfstate` v4 export back to Terraform / OpenTofu). | `--metrics-out <path>`, `substate export-tfstate --out rollback.tfstate` |
| **Observer Health Checks (Fargate / K8s / Monitoring)** | Silent drift-observer failures (expired creds, broken SQS/DB, failed `resource.read`, or hung daemon). Immediately invalidates DB heartbeat (`substate plan` fails safe to live refresh) and flips `substate observe-health` (exit code `1`) + optional `/healthz` (`503`). | `substate observe --daemon --health-file /tmp/health.json [--health-listen 0.0.0.0:8080]`, `substate observe-health` |
| **Mode 1 Continuous Drift Self-Healing** | Out-of-band security/config drift lingering between CI runs. Opt-in `--reconcile` auto-heals drifted resources back to stored `desired_config_json` under subgraph leases (**in-place `UPDATE` only** by default; skips active CI leases, blocks `REPLACE`/`CREATE`, quarantines flapping nodes, supports DB-backed TTL break-glass pause). | `substate observe --daemon --reconcile [--reconcile-type ...]`, `substate observe-pause --ttl 7200`, `substate observe-resume` |

#### Running `substate observe` on Amazon ECS Fargate

Use the built-in `substate observe-health` command directly as your ECS container `healthCheck` (no open port or `curl` required, works in minimal/distroless containers):

```json
{
  "command": [
    "substate", "observe", "--daemon",
    "--db", "postgres://user:pass@rds-host:5432/substate?sslmode=verify-full",
    "--sqs-queue-url", "https://sqs.eu-north-1.amazonaws.com/111122223333/substate-drift",
    "--ignore-principal", "arn:aws:iam::111122223333:role/substate-ci-deployer",
    "--reconcile",
    "--reconcile-type", "aws_security_group,aws_s3_bucket_public_access_block,aws_iam_role_policy",
    "--observer-id", "fargate-observer-eu-north-1",
    "--health-file", "/tmp/substate-observe-health.json"
  ],
  "healthCheck": {
    "command": ["CMD", "substate", "observe-health", "--health-file", "/tmp/substate-observe-health.json"],
    "interval": 30,
    "timeout": 5,
    "retries": 3,
    "startPeriod": 60
  }
}
```

- **Local file check (`--health-file`)**: checks the atomic JSON status snapshot AND enforces wall-clock staleness (`now - last_success_at <= max_stale_sec`), catching hung/deadlocked daemons with zero extra DB connections per probe.
- **Direct DB check (`substate observe-health --db postgres://...`)**: checks `observer_heartbeats` directly from any monitoring script, Lambda, or laptop (exits `0` when active & healthy, `1` when missing, expired, erroring, draining, or DB unreachable).
- **Break-glass incident pause**: freeze auto-remediation across all Fargate replicas during an incident with an auto-expiring TTL (`substate observe-pause --db postgres://... --ttl 7200 --prefix prod/net/ --reason "INC-1234"`), and resume early anytime with `substate observe-resume`.
- **Optional HTTP endpoint (`--health-listen 0.0.0.0:8080`)**: exposes `/healthz` and `/readyz` (`200` / `503` JSON), `/livez`, and `/metrics` (Prometheus text) when needed for ALB target groups or Prometheus/CloudWatch Agent scraping.

### Optional: Pkl Authoring Layer & Auto-Generated AWS Schemas

Pkl is **strictly optional** — `substate` only consumes Graph IR v1 JSON, so teams can stick with existing HCL (`scripts/tofu-to-ir.py`), use TypeScript/Python/CUE, or optionally adopt [Pkl](https://pkl-lang.org/) (`pkl/substate/Core.pkl`, `pkl/substate/Stack.pkl`) with offline schema codegen:

```bash
# Export strongly-typed Pkl classes directly from hashicorp/aws v6.75.0 (offline, zero credentials)
PROVIDER_BIN=$(zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)
zig-out/bin/substate schema export-pkl "$PROVIDER_BIN" \
  --resources aws_vpc,aws_subnet,aws_security_group,aws_ecs_cluster,aws_sqs_queue \
  --out pkl/aws/Generated.pkl

# Compile reusable Pkl modules (VpcNetwork + AppService) directly to Graph IR v1 JSON
SUBSTATE_AWS_PROVIDER_BIN="$PROVIDER_BIN" pkl eval examples/pkl/landing-zone.pkl > landing-zone.ir.json

# End-to-end Pkl + schema codegen + compile-time guardrails + AWS Emulator test ($0.00):
./scripts/pkl-aws-emulator-e2e.sh
```

### Importing Existing Terraform State & Shadow-Mode Parity

```bash
# Import multiple fragmented .tfstate v4 files into one unified SQLite or PostgreSQL graph
zig-out/bin/substate import-tfstate org.tfstate net.tfstate --account 111122223333 --db unified.db

# Run strict read-only shadow-mode plan (never locks or mutates)
zig-out/bin/substate plan landing-zone.ir.json --db unified.db --shadow
```

### Continuous Drift Observer (Option B: EventBridge → SQS + Low-Rate Poller)

Option B combines zero-extra-trail EventBridge mutating-API filtering (`readOnly = false`) into a long-polled SQS queue (`WaitTimeSeconds = 20`, batch deletes) with a low-rate prioritized background sweep. See [`AGENTS.md`](AGENTS.md) for mandatory AWS cost & safety guardrails.

```bash
# Provision the EventBridge (readOnly=false) -> SQS (WaitTimeSeconds=20) template
# (edit placeholder account/region/names in examples/observe-pipeline.json first)
zig-out/bin/substate apply examples/observe-pipeline.json --db unified.db

# Run one-shot SQS long-poll + drifted-only refresh (or --daemon for continuous mode)
zig-out/bin/substate observe landing-zone.ir.json \
  --db unified.db \
  --sqs-queue-url https://sqs.eu-north-1.amazonaws.com/111122223333/substate-observe-events \
  --region eu-north-1 \
  --wait-sec 20 \
  --drifted-only \
  --once

# Or ingest a single EventBridge/CloudTrail event JSON file locally
zig-out/bin/substate ingest-event cloudtrail-event.json --db unified.db
zig-out/bin/substate observe landing-zone.ir.json --db unified.db --once

# Live AWS verification scripts (all resolve STS/profile dynamically and auto-clean on exit):
AWS_PROFILE=<your-profile> ./scripts/aws-observe-e2e.sh            # Option B SQS + EventBridge pattern check
AWS_PROFILE=<your-profile> ./scripts/aws-cloudtrail-observe-e2e.sh # Native CloudTrail -> EventBridge -> SQS auto-delivery
AWS_PROFILE=<your-profile> ./scripts/aws-multi-account-e2e.sh      # 2-account STS AssumeRole + cross-account EventBridge
AWS_PROFILE=<your-profile> ./scripts/aws-tfstate-shadow-e2e.sh     # Real OpenTofu .tfstate v4 import & --shadow parity
AWS_PROFILE=<your-profile> ./scripts/aws-spot-compute-e2e.sh       # Cheapest Spot nano EC2 + 1 GiB gp3 EBS lifecycle & drift
AWS_PROFILE=<your-profile> ./scripts/aws-dsql-e2e.sh               # Amazon Aurora DSQL (Plugin Framework, $0 Free Tier) lifecycle & drift
AWS_PROFILE=<your-profile> ./scripts/aws-always-free-stack-e2e.sh       # 14-resource 8-service Always-Free stack (DDB/Lambda/SNS/SQS/SSM/SFN/Cognito/CW)
AWS_PROFILE=<your-profile> ./scripts/aws-complex-drift-evolution-e2e.sh # 6 structural/security/delete drifts + v1->v2 cascading REPLACE & IR evolution
AWS_PROFILE=<your-profile> ./scripts/aws-cloudfront-e2e.sh              # CloudFront + OAC + S3 heavy nested-block test (major changes only; ~6-12m)
```

## Verification Gates (`zig build test`)

All eight verification gates run automatically in `zig build test` (`src/tests/verification_gates.zig`), plus optional live PostgreSQL integration via `zig build test -Dpg-url=postgres://...`:

1. **Chaos Kill Test**: Sends `SIGKILL` to `substate` mid-apply on a 10-resource VPC dependency chain and kills `tfshim` between cloud apply and DB commit; verifies automatic `IN_FLIGHT` reconciliation and zero duplicate/orphaned resources.
2. **Zombie Writer Test**: Expires Runner A's lease mid-apply, lets Runner B acquire the subgraph and commit, then confirms Runner A's stale commit is rejected by the monotonic fencing token (tested on both SQLite and live PostgreSQL 16).
3. **Zero-Diff Parity Test**: Imports 204 live resources from fragmented `.tfstate` files across both Protocol v5 and Protocol v6 providers, asserts zero unintended diffs in `--shadow` mode, and catches an injected AWS Console tag mutation.
4. **Throttle Resilience Test**: Fans out 50 concurrent operations across 10 accounts with one `(account, service)` bucket throttled and asserts unrelated accounts complete without stalling.
5. **Complex Drift & Cascading Replace Gate**: Deletes a tracked resource out-of-band (verifying `observe` → `CREATE` recreation), then evolves the IR with a cascading `ForceNew` `REPLACE` (`aws_subnet` → `aws_route_table_association`), in-place `UPDATE`, and surgical IR removal (`DELETE`) in a single apply.
6. **Production Hardening & Warm Unix Daemon Gate**: Launches a real `tfshim --listen <sock>` daemon reused across sequential clients, verifies `--max-age` staleness fail-safe auto-refresh on backdated nodes, enforces `max_mutations`/`max_deletes`/`allowed_prefixes` RBAC boundaries, and verifies SHA-256 plan receipts (`writePlanReceipt`/`verifyPlanReceipt`) reject TOCTOU drift with `PlanDigestMismatch`.
7. **Idempotency & Canary Circuit Breaker Gate**: Proves exact cached replay (`replayed=true`), rejects altered IR under same key (`IdempotencyKeyConflict`), blocks empty-IR fleet wipe (`CatastrophicDeleteRatioExceeded`), and trips `CircuitBreakerTripped` on Wave 0 (`dev`) failure leaving `prod` 100% untouched.
8. **Chaos Monkey Self-Healing Gate**: Injects `60%` transient RPC failures (converging 100% cleanly via exponential backoff + full jitter) and `100%` post-WAL crash (recovering cleanly via `reconcileInFlight` under the same idempotency key with zero duplicates).
