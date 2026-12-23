# substate

**Stop waiting on monolithic `.tfstate` locks and full-estate plans — without rewriting your HCL.**

`substate` is a subgraph-locking, crash-safe Infrastructure-as-Code engine for existing Terraform and OpenTofu `.tf` codebases. Import your existing `.tfstate` into SQLite or PostgreSQL, prove zero-diff parity in read-only `--shadow` mode in 60 seconds, and export back to standard `.tfstate` v4 anytime.

---

## The Problem

As multi-account and multi-region estates grow, monolithic state files force three painful bottlenecks:

- **State locks block unrelated teams.** Traditional tools lock an entire `.tfstate` file per run, serializing teams deploying to different regions or services. Splitting into dozens of micro-states trades lock waits for brittle `terraform_remote_state` glue.
- **Full-estate plans burn minutes on 1-line edits.** Every change re-reads and re-plans every untouched resource in state, hitting cloud API rate limits and local provider CPU ceilings.
- **Drift forces a speed-vs-blindness tradeoff.** Turning off refresh (`-refresh=false`) hides out-of-band console changes; running full refresh kills developer velocity. Meanwhile, non-transactional state writes risk orphaned resources if a CI runner is killed mid-apply.

### How `substate` Fixes It (Without Throwing Away Your Stack)

Keep your existing `.tf` modules and OpenTofu Registry providers (`tfprotov5` & `tfprotov6`, zero `tofu`/`terraform` CLI runtime required):

1. **Subgraph leases, not file locks** — Resources and dependency edges live in SQLite3 or PostgreSQL. Applies lock only dirty nodes and their transitive dependents via a recursive CTE, so disjoint teams and regions apply in parallel with zero lock waits.
2. **Dirty-only plans** — Clean, unchanged nodes are evaluated locally in milliseconds; provider RPCs run only for changed, drifted, or stale nodes (with an optional warm `tfshim --listen` daemon to eliminate provider cold starts).
3. **Continuous drift observation with fail-safe plans** — `substate observe` tracks out-of-band changes via AWS's free default EventBridge bus → SQS or Azure Event Grid → Storage Queue plus prioritized sweeps (with opt-in in-place `--reconcile`). If the observer stops or errors, `substate plan` immediately fails safe back to full live refresh.
4. **Crash-safe WAL & reversible adoption** — Per-node Write-Ahead Log intents and monotonic fencing tokens survive `SIGKILL` and reject zombie writers. Start read-only with `--shadow` and export a valid `.tfstate` v4 anytime via `export-tfstate`.

---

## 60-Second Shadow-Mode Quickstart

Verify `substate` against your existing Terraform/OpenTofu repository with **zero locks** and **zero cloud mutations** (`x86_64` Linux, Zig `0.17.1` + Go `1.26+`):

```bash
# 1. Build substate (run `./scripts/verify.sh bootstrap` first if Zig 0.17.1 is not installed)
zig build

# 2. Import one or more existing .tfstate v4 files into a local SQLite graph (read-only on your .tfstate)
zig-out/bin/substate import-tfstate terraform.tfstate \
  --account 111122223333 \
  --region eu-north-1 \
  --db substate.db

# 3. Run a strict read-only shadow plan directly against your existing HCL directory
#    (lazily fetches & SHA-256-verifies required OpenTofu Registry providers; never locks or mutates)
zig-out/bin/substate plan ./infra \
  --account 111122223333 \
  --region eu-north-1 \
  --var-file prod.tfvars \
  --db substate.db \
  --shadow
```

Once `--shadow` reports `0 mutations`, you have proven bit-for-bit parity with your existing Terraform/OpenTofu stack without changing a single line of HCL or touching live infrastructure.

<details>
<summary>No existing <code>.tfstate</code> handy? Run the local zero-credential sandbox in 10 seconds</summary>

```bash
zig build test --summary all
zig-out/bin/substate plan examples/vertical-slice.json --db sandbox.db
zig-out/bin/substate apply examples/vertical-slice.json --db sandbox.db
zig-out/bin/substate status --db sandbox.db
zig-out/bin/substate destroy examples/vertical-slice.json --db sandbox.db
```

</details>

---

## Measured Benchmarks (vs. OpenTofu v1.13)

All numbers below are **directly measured** head-to-head on identical HCL stacks using the real `hashicorp/aws v6.75.0` provider against an isolated local [AWS Emulator](https://github.com/aws/aws-emulator) (`127.0.0.1`, `$0.00` cost).

### 504-Resource Global Stack (`7` Regions × `3` Envs, `./scripts/bench-7region-504res.sh`)

| Workload (`504` resources) | OpenTofu v1.13 | `substate` | Measured Result |
|---|---|---|---|
| Zero-change plan (`0/504` dirty) | `9,523 ms` (`504` refreshed) | `339 ms` CLI / `16 ms` engine (`0` refreshed) | **28.1× faster** |
| 1-edit plan (`eu-north-1/prod`, `1/504` dirty) | `9,553 ms` (`504` refreshed) | `2,545 ms` (`1` refreshed; ~2.1 s cold provider start) | **3.8× faster** |
| 1-edit apply (`1/504` dirty) | `10,120 ms` | `2,725 ms` | **3.7× faster** |
| 4-edit rollout plan (`ap-northeast-1/dev`, `4/504`) | `9,563 ms` (`504` refreshed) | `2,526 ms` (`4` refreshed) | **3.8× faster** |
| 4-edit rollout apply (`4/504` dirty) | `10,242 ms` | `2,643 ms` | **3.9× faster** |
| 4 concurrent teams (4 regions, same state) | `3/3` concurrent teams **blocked** (`state lock`) | **All 4 succeeded in parallel** (`6,454 ms` total) | **Zero lock waits** |

### 15,120-Resource Enterprise Scale (`7` Regions × `3` Envs × `30` Teams, `10,710` Edges)

Measured with `ReleaseSafe` via `./scripts/bench-25min-15k.sh` and `./scripts/bench-warm-daemon-15k.sh`:

| Workload (`15,120` resources) | OpenTofu v1.13 (measured) | `substate` (measured) | Measured Result |
|---|---|---|---|
| One-time `import-tfstate` (`15,120` res) | — | **`833 ms`** | **< 1 second** |
| Zero-change plan (`0/15,120` dirty) | **`306,314 ms` (`5m 06s`)** with `-refresh=false` (`0` AWS calls) | **`618 ms`** CLI / **`139 ms`** engine (`0` refreshed) | **495.7× faster** |
| 1-edit plan (`1/15,120` dirty, cold `tfshim`) | — | **`3,001 ms`** (`1` refreshed live) | Includes ~2.1 s cold start |
| 1-edit apply (`1/15,120` dirty, cold `tfshim`) | — | **`3,203 ms`** | 1-node subgraph lease + live apply |
| 4-edit team rollout (`4/15,120` dirty, cold `tfshim`) | — | **`2,801 ms`** plan / **`3,066 ms`** apply | Only `4/15,120` touched |
| 4 concurrent global teams (4 regions, same DB) | — | **`6,713 ms`** total (all 4 parallel) | **Zero lock waits** |
| 1-edit with warm `tfshim --listen` daemon | **`306,314 ms`** (`-refresh=false` floor) | **`613 ms`** plan (`162–168 ms` engine) / **`875 ms`** apply (`~754 MB` RSS) | **500× faster** vs `-refresh=false` floor |

> For benchmark methodology, reproduction commands, warm-daemon details, and **modeled real-AWS latency projections**, see **[`docs/benchmarks.md`](docs/benchmarks.md)**.

---

## From Shadow Mode to Production

Once `--shadow` proves parity, adopt `substate` incrementally:

### 1. Run guarded PR plans & idempotent staged applies

```bash
# PR check: native HCL2 compile + blast-radius guardrail + deterministic SHA-256 plan receipt
zig-out/bin/substate plan ./infra \
  --account 111122223333 \
  --region eu-north-1 \
  --var env=prod \
  --db substate.db \
  --max-delete-ratio 20 \
  --plan-out pr.plan.json \
  --metrics-out run-sli.jsonl

# Merge/deploy: verify exact plan receipt, retry-safe idempotency key, staged rollout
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

### 2. Enable continuous drift observation (unlocks fast-path plans)

```bash
# AWS: consume default EventBridge (readOnly=false) -> SQS + prioritized sweeps
# (add --reconcile for guardrailed UPDATE-only self-healing; see ARCHITECTURE.md for ECS Fargate & pipeline setup)
zig-out/bin/substate observe ./infra \
  --daemon \
  --db substate.db \
  --sqs-queue-url https://sqs.eu-north-1.amazonaws.com/111122223333/substate-drift \
  --ignore-principal arn:aws:iam::111122223333:role/substate-ci-deployer \
  --health-file /tmp/substate-observe-health.json

# Azure: consume Event Grid (ResourceWrite/Delete/ActionSuccess) -> Storage Queue (Entra ID --azure-auth-mode login)
zig-out/bin/substate observe ./azure-infra \
  --daemon \
  --db substate.db \
  --azure-storage-account stsubstateobs0000 \
  --azure-queue-name substate-observe-events \
  --ignore-principal "<ci-service-principal-appid-or-oid>" \
  --health-file /tmp/substate-observe-health.json
```

### 3. Scale to shared PostgreSQL (or roll back to Terraform/OpenTofu anytime)

```bash
# One-command SQLite -> PostgreSQL migration (SHA-256 verified across nodes, edges, WAL, idempotency keys)
zig-out/bin/substate migrate \
  --from substate.db \
  --to "postgres://user:pass@host:5432/substate?sslmode=verify-full&pool_max=8"

# Roll back to Terraform / OpenTofu anytime with a lossless v4 .tfstate export
zig-out/bin/substate export-tfstate --db substate.db --out rollback.tfstate
```

---

## Local Verification

```bash
./scripts/verify.sh fast             # Lint + Go -race + Zig unit tests & 8 verification gates (~20s, $0)
./scripts/verify.sh store-parity     # Ephemeral Postgres 16 (TLS + SCRAM) parity + resilience E2E ($0, Docker)
./scripts/aws-emulator-e2e.sh        # 27 AWS resources across 13 services + drift + ForceNew REPLACE ($0)
```

---

## Documentation

| Document | Contents |
|---|---|
| **[`ARCHITECTURE.md`](ARCHITECTURE.md)** | System architecture, subgraph locking, WAL crash recovery, fencing tokens, `tfshim` bridge, failure resilience primitives, warm daemon & ECS Fargate observer setup, optional Pkl authoring, verification gates, and codebase map |
| **[`docs/benchmarks.md`](docs/benchmarks.md)** | Full benchmark methodology, measured 504- and 15,120-resource breakdowns, reproduction scripts, and modeled real-AWS WAN/throttling projections |
| **[`docs/VERIFY_MAP.md`](docs/VERIFY_MAP.md)** | Subsystem verification commands and required evidence artifacts |
| **[`spec/WAL_LEASE_STATECHART.md`](spec/WAL_LEASE_STATECHART.md)** | Formal WAL/lease statecharts and TLA+ safety specification ([`spec/SubstateWalLease.tla`](spec/SubstateWalLease.tla)) |
| **[`AGENTS.md`](AGENTS.md)** | Mandatory AWS cost and safety guardrails |
