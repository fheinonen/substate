# substate

Subgraph-level state locking, crash-safe WAL execution, and multi-account IaC orchestration built in **Zig 0.17.1** + **Go 1.26 (`tfshim`)** for **x86_64 Linux** using **SQLite3 / PostgreSQL** and **OpenTofu Registry** providers (`terraform-provider-aws v6.75.0`).

## Architecture

| Component | Target | Implementation |
|---|---|---|
| **Zig Core** | Zig `0.17.1` (`x86_64-linux`) | Uses `std.Io` and `main(init: std.process.Init)`. SQLite3 C amalgamation (`vendor/sqlite/`) is bound via `b.addTranslateC` as a regular Zig module (`@import("sqlite3")`) with zero `@cImport`. |
| **Go `tfshim`** | Go `1.26+` + `terraform-plugin-go v0.31.0` | Multiplexed JSON-RPC 2.0 server (`tfshim/main.go`, `pool.go`, `codec.go`) over stdio **or** a warm `0600` Unix-socket daemon (`tfshim --listen <sock>` with LRU-bounded `SUBSTATE_MAX_OPEN_PROVIDERS`). Supports both `tfprotov5` and `tfprotov6`, schema-guided JSON ↔ cty/MessagePack encoding, `$unknown` sentinels, `Private` bytes, and optional `Identity` payloads. |
| **AWS Provider** | `terraform-provider-aws v6.75.0` | Fetched and SHA256-verified from the OpenTofu Registry (`registry.opentofu.org`). Keeps one provider process per AWS account by leveraging v6 per-resource `region`. |
| **Graph Store** | SQLite3 & Pure-Zig PostgreSQL (`GraphStore` interface) | Backend-agnostic `GraphStore` interface (`src/store/graph_store.zig`) implemented on SQLite3 WAL (`src/store/sqlite.zig`) and a **zero-C-dependency pure-Zig PostgreSQL v3 wire-protocol client** (`src/store/postgres.zig` with `SCRAM-SHA-256`/`MD5`/`cleartext`/`trust` auth, `SERIALIZABLE` recursive CTE subgraph leases, and globally monotonic fencing tokens). Auto-selected via `--db postgres://...`. |
| **Authoring IR** | Graph IR v1 JSON | Decoupled typed JSON manifest (`src/ir/graph_ir.zig`) with `{"$ref": "<node_id>", "attr": "<path>"}` dependency resolution and `$unknown` propagation. |

## Quick Start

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

### Zero-Rewrite HCL Migration & State-Handling Speedup

Teams do **not** need to rewrite existing Terraform/OpenTofu HCL or modules to adopt `substate`. Keep existing HCL (including external/local `module {}`, `for_each`, `count`, and `locals`), import existing `.tfstate` files, and use `scripts/tofu-to-ir.py` as a read-only HCL-to-IR compiler so `substate` owns state, subgraph locking, WAL crash-safety, and dirty-only refreshes:

```bash
# 1. Import existing .tfstate into unified SQLite graph
zig-out/bin/substate import-tfstate terraform.tfstate --account 111122223333 --region eu-north-1 --db unified.db

# 2. Compile existing HCL + modules (read-only, never mutates .tfstate) -> Graph IR v1 JSON
./scripts/tofu-to-ir.py ./infra --provider "$PROVIDER_BIN" --account 111122223333 --region eu-north-1 --out infra.ir.json

# 3. Verify zero-diff parity in read-only shadow mode, then seal baseline & run dirty-only plans
zig-out/bin/substate plan infra.ir.json --db unified.db --shadow
zig-out/bin/substate apply infra.ir.json --db unified.db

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
# Live 6-pillar resilience E2E (Stripe + Cloudflare + SRE + Chaos + Figma 2-shard Postgres + Discord live migration):
./scripts/resilience-e2e.sh
```

### 6-Pillar Failure Resilience Architecture

Hardened directly against the six canonical real-world production failure modes:

| Production Lesson | Engine Capability | Flags / Commands |
|---|---|---|
| **1. Stripe Idempotency Keys** | Atomic `idempotency_keys` table with SHA-256 request fingerprint + cached `ApplySummary` replay (`0` cloud calls on retry; rejects altered IR with `IdempotencyKeyConflict`; resumes after crash via WAL). | `--idempotency-key <key>`, `--idempotency-ttl <sec>` |
| **2. Cloudflare Outage Reports** | Staged rollout waves (`canary`, `by-region`, `by-account`, `by-env` `dev→staging→prod`) with automatic canary **circuit breaker** (`CircuitBreakerTripped`) + catastrophic **shrinking-graph guardrail** blocking empty/truncated IR wipes (`CatastrophicDeleteRatioExceeded`). | `--rollout <mode>`, `--canary-count <n>`, `--max-delete-ratio <0..100>` |
| **3. Google SRE Error Budgets** | Immutable `run_history` audit ledger + rolling-window SLO/burn-rate tracker. Exhausted budget freezes feature changes (`ErrorBudgetExhausted`) while permitting `--reliability-only` drift remediation. | `substate slo status`, `--slo-target <pct>`, `--slo-window <sec>`, `--enforce-error-budget`, `--reliability-only` |
| **4. Netflix Chaos Monkey** | Deterministic PRNG fault injector (`src/engine/resilience.zig`) injecting retryable transient RPC failures, latency jitter, and mid-apply post-WAL crashes alongside exponential-backoff + full-jitter retries. | `--chaos-seed <u64>`, `--chaos-rpc-fail-rate <pct>`, `--chaos-crash-rate <pct>`, `--chaos-latency-ms <ms>`, `--max-retries <n>` |
| **5. Figma Postgres Sharding** | Postgres session hygiene (`SET lock_timeout='5s'; SET statement_timeout='30s'`), composite covering indexes, and horizontal `Wyhash`-partitioned [`ShardedGraphStore`](src/store/sharded.zig) across comma-separated SQLite/Postgres shards with zero cross-shard lock contention. | `--db "postgres://shard0,postgres://shard1"` |
| **6. Discord Zero-Downtime Migration** | Online batch `backfill`, live [`DualWriteGraphStore`](src/store/dual_write.zig) mirroring writes + shadow-read parity checks without degrading primary availability, and bit-for-bit SHA-256 `verify` before atomic cutover. | `substate migrate backfill --from A --to B`, `--db-shadow B`, `substate migrate verify --from A --to B` |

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

All nine verification gates run automatically in `zig build test` (`src/tests/verification_gates.zig`), plus optional live PostgreSQL integration via `zig build test -Dpg-url=postgres://...`:

1. **Chaos Kill Test**: Sends `SIGKILL` to `substate` mid-apply on a 10-resource VPC dependency chain and kills `tfshim` between cloud apply and DB commit; verifies automatic `IN_FLIGHT` reconciliation and zero duplicate/orphaned resources.
2. **Zombie Writer Test**: Expires Runner A's lease mid-apply, lets Runner B acquire the subgraph and commit, then confirms Runner A's stale commit is rejected by the monotonic fencing token (tested on both SQLite and live PostgreSQL 16).
3. **Zero-Diff Parity Test**: Imports 204 live resources from fragmented `.tfstate` files across both Protocol v5 and Protocol v6 providers, asserts zero unintended diffs in `--shadow` mode, and catches an injected AWS Console tag mutation.
4. **Throttle Resilience Test**: Fans out 50 concurrent operations across 10 accounts with one `(account, service)` bucket throttled and asserts unrelated accounts complete without stalling.
5. **Complex Drift & Cascading Replace Gate**: Deletes a tracked resource out-of-band (verifying `observe` → `CREATE` recreation), then evolves the IR with a cascading `ForceNew` `REPLACE` (`aws_subnet` → `aws_route_table_association`), in-place `UPDATE`, and surgical IR removal (`DELETE`) in a single apply.
6. **Production Hardening & Warm Unix Daemon Gate**: Launches a real `tfshim --listen <sock>` daemon reused across sequential clients, verifies `--max-age` staleness fail-safe auto-refresh on backdated nodes, enforces `max_mutations`/`max_deletes`/`allowed_prefixes` RBAC boundaries, and verifies SHA-256 plan receipts (`writePlanReceipt`/`verifyPlanReceipt`) reject TOCTOU drift with `PlanDigestMismatch`.
7. **Stripe Idempotency & Cloudflare Canary Circuit Breaker Gate**: Proves exact cached replay (`replayed=true`), rejects altered IR under same key (`IdempotencyKeyConflict`), blocks empty-IR fleet wipe (`CatastrophicDeleteRatioExceeded`), and trips `CircuitBreakerTripped` on Wave 0 (`dev`) failure leaving `prod` 100% untouched.
8. **Google SRE Error Budget Freeze Gate**: Exhausts a `99.0%` error budget, blocks new feature mutations (`ErrorBudgetExhausted`), and confirms `--reliability-only` still allows remediating drifted resources during the freeze.
9. **Netflix Chaos Monkey Self-Healing Gate**: Injects `60%` transient RPC failures (converging 100% cleanly via exponential backoff + full jitter) and `100%` post-WAL crash (recovering cleanly via `reconcileInFlight` under the same Stripe idempotency key with zero duplicates).
