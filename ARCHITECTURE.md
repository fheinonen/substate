# Substate Architecture

`substate` is a **subgraph-locking, crash-safe Infrastructure-as-Code (IaC) engine** designed for large multi-account, multi-region cloud estates (such as AWS landing zones).

It solves three structural bottlenecks in traditional monolithic-state IaC tools (Terraform / OpenTofu):

1. **Coarse-grained locking**: Traditional tools lock an entire `.tfstate` file per run, serializing unrelated teams and regions. `substate` stores resources and dependency edges in a relational graph (`SQLite3` or `PostgreSQL`) and acquires **atomic subgraph leases** (dirty nodes + transitive dependents), allowing disjoint teams and accounts to apply simultaneously with zero lock waits.
2. **Full-estate refresh on every plan**: Traditional tools re-read and re-plan every resource in state on every change. `substate` separates **authoring**, **planning**, and **continuous drift observation**, evaluating unchanged `CLEAN` nodes locally in milliseconds and invoking provider RPCs **only** for changed, drifted, or stale nodes.
3. **Non-transactional crash recovery**: Traditional tools buffer state updates in memory until apply completes or write partial snapshots without fencing. `substate` persists a per-node **Write-Ahead Log (WAL)** intent before every cloud mutation and guards every commit with a **monotonic fencing token**, so mid-apply `SIGKILL`s recover cleanly without duplicates and paused zombie runners can never overwrite newer state.

---

## 1. High-Level System Overview

`substate` splits cleanly across four runtime boundaries:

```mermaid
flowchart LR
    subgraph Authoring["1. Authoring Layer (Decoupled)"]
        HCL["Existing HCL2 / Modules<br/>(Built-in Go tfshim --compile-hcl)"]
        Lang["Pkl / CUE / TS / Python"]
        IR["In-Memory Graph IR v1<br/>($ref · $concat · $unknown)"]
        TFState["Terraform v4 .tfstate<br/>(import / export)"]
        HCL --> IR
        Lang --> IR
    end

    subgraph Engine["2. Zig 0.17.1 Core Engine (substate)"]
        CLI["CLI & Guardrails<br/>(Receipts · RBAC · Idempotency)"]
        Planner["DAG Planner<br/>(Topo Sort · Local Fast-Path)"]
        Executor["Crash-Safe Executor<br/>(WAL · Heartbeat · Rollout Waves)"]
        Sched["Adaptive Scheduler<br/>Per-(account, service) Token Buckets"]
        Observer["Drift Observer<br/>(ReadSingleflight · SQS Poller)"]
        Metrics["SLI Exporter<br/>(O_APPEND .jsonl · Atomic .prom)"]

        CLI --> Planner
        Planner --> Executor
        Executor --> Sched
        Executor --> Metrics
    end

    subgraph Store["3. Unified GraphStore"]
        DB["SQLite3 (local/CI) or<br/>PostgreSQL via libpq (TLS · Pooled)"]
        Tables["5 Core Tables:<br/>nodes · edges · wal_intents<br/>leases · idempotency_keys"]
        DB --- Tables
    end

    subgraph Bridge["4. Go 1.26 tfshim & Providers"]
        Shim["tfshim JSON-RPC Server<br/>(stdio or Warm Unix Socket Daemon)"]
        Pool["LRU ProviderPool<br/>(Singleflight Open · Codec cty/MsgPack)"]
        Prov["OpenTofu Registry Providers<br/>(Protocol v5 & v6 gRPC)<br/>1 AWS v6 proc / account"]
        AWS["AWS APIs &<br/>Default EventBridge → SQS"]

        Shim --> Pool --> Prov --> AWS
    end

    IR --> CLI
    TFState <--> DB
    Planner <--> DB
    Executor <--> DB
    Observer <--> DB
    Sched <--> Shim
    Planner <--> Shim
    Observer <--> Shim
    AWS -. "CloudTrail Events ($0 bus)" .-> Observer
```

### Technology Choices & Why

| Layer | Choice | Rationale |
|---|---|---|
| **Core Engine** | **Zig 0.17.1** (`std.Io`) | Fast startup, predictable memory with zero GC pauses, native C interop (`zig translate-c`) for SQLite3 and PostgreSQL `libpq`, explicit error handling, and small static-friendly binaries. |
| **Provider Bridge & HCL2 Compiler (`tfshim`)** | **Go 1.26** + `terraform-plugin-go v0.31.0` + `hcl/v2` + `go-cty` | Reuses the official Go gRPC provider protocol stack (`tfprotov5` and `tfprotov6`), `go-plugin` mTLS handshakes, `cty`/MessagePack serialization, and official `hashicorp/hcl/v2` + `go-cty` stdlib for zero-dependency native `.tf` compilation without reimplementing HashiCorp's Go libraries in Zig. |
| **Providers** | **Any OpenTofu Registry Provider** (`tfprotov5` & `tfprotov6`) | Zero Terraform/OpenTofu CLI dependency at runtime. `ProviderManager` lazily resolves `required_providers` semver constraints (`~>`, `>=`, exact, latest) and SHA256-verifies binaries from `registry.opentofu.org` on demand across AWS, GCP, Azure, Cloudflare, Kubernetes, GitHub, `random`, `local`, or mixed DAGs. For AWS v6+, per-resource `region` keeps one process per account. |
| **State Storage** | **SQLite3** → **PostgreSQL (`libpq`)** | One narrow `GraphStore` VTable abstracts both backends. Local dev and single-runner CI run zero-ops SQLite3; multi-team production runs boring single-primary PostgreSQL with native `libpq` TLS (`sslmode=verify-full`), `SCRAM-SHA-256`, and bounded pooling. |
| **Authoring** | **Native HCL2 → In-Memory Graph IR v1** | Keeps the Zig core clean and schema-free. Engineers edit ordinary single- or multi-provider `.tf` directories compiled natively by `tfshim --compile-hcl` (~50 ms for 504 multi-module resources) with zero provider coupling — or optionally author in Pkl, CUE, TypeScript, or Python. |

---

## 2. The Decoupled Authoring Boundary (`Graph IR v1`)

The Zig engine consumes a deterministic, versioned JSON graph (`src/ir/graph_ir.zig`) internally while presenting a direct `.tf` / `.pkl` UX to engineers:

```json
{
  "ir_version": 1,
  "providers": {
    "aws:111122223333": {
      "binary": "/path/to/terraform-provider-aws_v6.75.0",
      "config": { "region": "eu-north-1" }
    }
  },
  "nodes": [
    {
      "id": "net/vpc",
      "account_id": "111122223333",
      "region": "eu-north-1",
      "type": "aws_vpc",
      "config": { "cidr_block": "10.0.0.0/16" }
    },
    {
      "id": "net/subnet-a",
      "account_id": "111122223333",
      "region": "eu-north-1",
      "type": "aws_subnet",
      "config": {
        "vpc_id": { "$ref": "net/vpc", "attr": "id" },
        "cidr_block": "10.0.1.0/24"
      }
    }
  ]
}
```

Key mechanics:
- **Schema-Free Multi-Provider HCL2 Compiler (`tfshim/hcl_compile.go`, `hcl_extras.go`, `hcl_funcs.go`, `hcl_modules.go`, `hcl_eval.go`)**: Built on `github.com/hashicorp/hcl/v2` and `github.com/zclconf/go-cty/cty/function/stdlib`. Evaluates multi-file `.tf`/`.tf.json`, `override.tf`/`*_override.tf` block merging, `.terraform.lock.hcl` version pinning, `terraform { required_providers }`, `provider` blocks with `alias`, child-module `providers = { ... }` forwarding, per-resource `provider` routing / type-prefix inference, `variable` type constraints + `optional(type, default)` + `nullable` + `sensitive` + `validation` blocks, `terraform.tfvars` / `*.auto.tfvars`, `TF_VAR_*`, `--var`, `--var-file`, `locals`, recursive `module` blocks (local paths, `.terraform/modules/modules.json`, and built-in remote fetching from OpenTofu Registry / Git URLs / `github.com/...` + `//subdir` cached under `.substate/modules/`), `count`, `for_each`, `dynamic` blocks, `depends_on`, cross-module outputs, and full OpenTofu HCL stdlib (`templatefile`, `templatestring`, `yamldecode`/`yamlencode`, `fileset`, `file*` hashes, `cidrsubnets`, `uuid`/`uuidv5`, `timestamp`/`plantimestamp`/`timecmp`, `sensitive`/`nonsensitive`/`issensitive`, `sum`/`index`/`transpose`/`matchkeys`, `urlencode`/`urldecode`, string+collection `length()`) **without hardcoding any provider schemas** — `tfshim/codec.go` automatically coerces 1-element nested block arrays to `cty.Object` when a provider schema declares `NestingSingle`/`NestingGroup`, and `injectRefProxies` dynamically synthesizes `$ref` proxy trees directly from HCL AST traversals.
- **Two-Phase Data-Backed Expansion**: When `count`, `for_each`, or `locals` depend on a `data.*` source (e.g., `data.aws_availability_zones.available.names`), `substate` seeds Pass 1 with cached `data.*` states from `GraphStore` (`--data-states`). Any unresolved `data.*` sources are emitted in `needs_data`, read live via `ProviderManager` + `data.read`, and passed into Pass 2 so dynamic counts/loops expand cleanly without a monolithic refresh.
- **Dependency Extraction, `$concat`, and Deferred `$hcl_expr`**: `parseGraphIR` scans every node's `config` for direct `{"$ref": "<from_node_id>", "attr": "<path>"}` references, interpolated `{"$concat": [...]}` strings, and deferred `{"$hcl_expr": "...", "refs": {...}, "locals": {...}}` expressions (automatically captured whenever HCL transforms live upstream refs via `for` loops, splats, conditionals, `merge`/`flatten`/`upper`/`cidrsubnet`, or `provider::*` functions). Unchanged `CLEAN` nodes incur **zero** `hcl.eval` overhead; dirty/drifted nodes evaluate `$hcl_expr` at plan/apply time via `tfshim`'s `hcl.eval` RPC with full `$unknown` propagation.
- **Lifecycle, Refactoring, Checks, Provider Functions & Ephemeral Resources**: Supports `lifecycle` (`prevent_destroy`, `create_before_destroy`, `ignore_changes`, `replace_triggered_by`, `precondition`, `postcondition`), non-fatal `check { assert {} }` blocks, `moved` (atomic `store.moveNode`), `import` (live read & adopt without recreate), `removed { lifecycle { destroy = false } }` (`FORGET` via `store.forgetNode`), `provider::<ns>::<fn>(...)` calls (`provider.call_function` on v5 & v6), and `ephemeral` resources (`ephemeral.open` / `defer ephemeral.close` in memory with **zero persistence** to `GraphStore`).
- **Zero-Rewrite, Invisible-IR UX**: Users do not hand-edit or commit `.ir.json` files. Passing an HCL directory (`substate plan ./infra`), a `.tf` file, or a `.pkl` entrypoint compiles to Graph IR v1 JSON in memory (defaulting to `tfshim --compile-hcl`, with `$SUBSTATE_HCL_COMPILER=scripts/tofu-to-ir.py` available as an opt-in fallback). `substate import-tfstate` and `substate export-tfstate` preserve multi-provider keys and aliases losslessly across `.tfstate` v4 round-trips.

---

## 3. Unified `GraphStore` Schema & Concurrency Model

Both SQLite (`src/store/sqlite.zig`) and PostgreSQL (`src/store/postgres.zig`) share the exact same 6-table relational schema behind `GraphStore` (`src/store/graph_store.zig`):

| Table | Primary Key | Purpose |
|---|---|---|
| `nodes` | `node_id` | Stores `account_id`, `region`, `provider_key`, `provider_version`, `type_name`, `schema_version`, `desired_config_json`, `live_state_json`, `private_state_blob`, `identity_json`, `status` (`CLEAN`, `IN_FLIGHT`, `DRIFTED`, `RECONCILE_NEEDED`), `fencing_token`, and `last_observed_at`. |
| `edges` | `(from_node_id, to_node_id, edge_kind, ref_path)` | Directed dependency edges (`EXPLICIT` or `REF_ATTR`). Enables recursive CTE subgraph discovery in a single SQL query. |
| `wal_intents` | `intent_id` | Crash-recovery Write-Ahead Log written *before* every `resource.apply` (`CREATE`, `UPDATE`, `DELETE`) with `planned_state_json`, `started_at`, and `completed_at`. |
| `leases` | `node_id` | Active per-node locks (`run_id`, `fencing_token`, `expires_at`). |
| `idempotency_keys` | `idempotency_key` | Stripe-style retry safety (`request_fingerprint` SHA-256, `status`, `run_id`, `response_json`, `expires_at`). |
| `observer_heartbeats` | `observer_id` | Live `substate observe` liveness heartbeats (`mode`, `sqs_enabled`, `last_heartbeat_at`, `last_sweep_at`, `expires_at`) gating the local fast-path safely. |

### How Subgraph Locking Works (Zero Contention Across Disjoint Teams)

When a runner applies a plan with dirty nodes $D$:
1. Inside a single atomic transaction (`BEGIN IMMEDIATE` in SQLite; `BEGIN ISOLATION LEVEL SERIALIZABLE` with automatic `40001` retry in PostgreSQL), `acquireSubgraphLease`:
   - Runs a **recursive CTE** over `edges` starting from $D$ to compute the full transitive closure $S = D \cup \text{dependents}(D)$.
   - Checks if any `node_id` in $S$ holds an unexpired lease (`expires_at > now`) owned by another `run_id`. If so, aborts immediately with `error.SubgraphLocked`.
   - Allocates a **globally monotonic `fencing_token`** (PostgreSQL sequence `substate_fencing_seq` or SQLite monotonic max+1) and writes `leases` rows for every node in $S$.
2. Because locks cover only $S$ instead of the whole database:
   - **Team A** editing `eu-north-1/team-a/*` and **Team B** editing `us-east-1/team-b/*` run **in parallel with zero waits**.
   - Two runners touching overlapping subgraphs or a shared upstream VPC serialize cleanly without corruption.

### PostgreSQL Production Hygiene (`libpq`)
- `src/store/postgres.zig` binds the official C `libpq` client library (`libpq-fe.h`) via `zig translate-c`, supporting full `sslmode` (`require`, `verify-ca`, `verify-full`), `sslrootcert`, mTLS, `SCRAM-SHA-256` / `SCRAM-SHA-256-PLUS`, `connect_timeout`, TCP keepalives, and bounded connection pooling (`pool_max=N`).
- Every connection configures `SET lock_timeout = '5s'; SET statement_timeout = '30s';`, calibrates server-vs-client clock skew via `clock_timestamp()`, and enforces `PQtransactionStatus(conn) == PQTRANS_IDLE` in `releaseConn` so a mid-transaction error (such as OOM) discards and rolls back the connection rather than poisoning the idle pool.

---

## 4. Core Execution Flows

### A. Observer-Gated Fast-Path `plan` (`src/engine/planner.zig`)

1. Checks `store.hasActiveObserver(now)` against `observer_heartbeats`:
   - **Safe default (`--refresh-mode auto`)**: If **no** active `substate observe` heartbeat is present (or the observer died past its TTL), `plan` fails safe and refreshes tracked resources live via `resource.read` (matching Terraform/OpenTofu safety). Pass `--no-refresh` to explicitly opt into cached fast-path without an observer.
   - **Observer-backed fast path**: When an active `substate observe` heartbeat is present, clean unchanged nodes skip provider RPCs as long as `(now - last_observed_at) <= --max-age` (default 1h fail-safe). Impure `data` sources (`external`, `http`, `local_*`, `dns_*`, `shell_*`) still re-evaluate on every `plan` by default (`--data-refresh impure`) so external script changes are never hidden.
2. Loads tracked node records and syncs new/metadata-changed IR nodes and edges in one batched transaction (skipped in `--shadow` read-only mode).
3. Topologically sorts the IR graph (`src/engine/dag.zig`).
4. For each node in topological order:
   - **Fast-path hit**: If fast-path is active, `status == CLEAN`, `live_state_json != null`, `desired_config_json` matches the new config, `provider_version` matches the desired provider version, no upstream node is dirty, and `(now - last_observed_at) <= --max-age`, the node is marked `NOOP` locally with **zero provider RPCs**.
   - **Dirty / Drifted / Stale / Upgraded / Unobserved path**: Resolves `$ref`/`$concat` values from upstream evaluated states, calls `resource.read` (if drifted/stale/provider-upgraded/forced/no-observer), then calls `resource.plan` via `tfshim` to compute `CREATE` / `UPDATE` / `REPLACE` / `NOOP` and propagate `$unknown` downstream. On `apply`, nodes whose provider version changed are re-sealed with the new `provider_version` (including verified `NOOP` upgrades) so subsequent plans return to the fast path.
5. Any tracked managed resource absent from the IR is scheduled as `DELETE` (persisted read-only `data` nodes are skipped).
6. Evaluates `BlastRadiusPolicy` (`--max-accounts`, `--max-mutations`, `--max-deletes`, `--max-replaces`, `--max-delete-ratio`, `--protect`, `--allow-prefix`) and optionally emits a deterministic SHA-256 plan receipt (`--plan-out`) covering both mutating resources and `data` source outputs.

### B. Crash-Safe Fenced `apply` (`src/engine/executor.zig`)

```mermaid
sequenceDiagram
    participant Runner as substate apply
    participant DB as GraphStore (SQLite / PG)
    participant HB as Heartbeat Thread
    participant Shim as Go tfshim → AWS Provider

    Runner->>DB: 1. beginIdempotencyKey (short lease TTL)
    Note over Runner,DB: If COMPLETED + matching SHA-256 → instant replay (0 AWS calls)
    Runner->>DB: 2. Reconcile expired IN_FLIGHT nodes (fenced via resource.read)
    Runner->>DB: 3. acquireSubgraphLease (recursive CTE → monotonic fencing_token)
    Runner->>HB: 4. Spawn lease + idempotency heartbeat (fail-closed on error)

    loop Each DAG-safe Rollout Wave (e.g. dev → staging → prod)
        loop Parallel tasks via per-(account, service) Token Buckets
            Runner->>DB: 5a. beginApplyIntent (WAL row + status = 'IN_FLIGHT')
            Runner->>Shim: 5b. resource.apply (single cloud mutation)
            Shim-->>Runner: new_state_json + private_b64 + identity_json
            Runner->>DB: 5c. commitApplyIntent (WHERE fencing_token = $token → CLEAN)
        end
        Note over Runner: Trip CircuitBreakerTripped if wave_failures > max_wave_failures
    end

    Runner->>HB: 6. Stop heartbeat
    Runner->>DB: 7. completeIdempotencyKey (expand TTL) & releaseLease
```

### What Happens on Failure?

| Failure Mode | Exact Engine Behavior |
|---|---|
| **`SIGKILL` / OOM mid-apply** | The node stays `IN_FLIGHT` with its `wal_intents` row; the lease and `IN_PROGRESS` idempotency lock both expire after `--lease-ttl` (default `30s`, not 24h). The next run acquires a fenced reconciliation lease, probes live cloud state via `resource.read` (hydrating natural keys like `bucket` or `name` if `id` was `$unknown`), commits the real state, and converges with zero duplicate resources. |
| **Zombie Runner (paused past lease TTL)** | Runner B acquires the expired subgraph with a higher `fencing_token` ($t_2 > t_1$) and commits new state. When Runner A wakes up and attempts `commitApplyIntent` with $t_1$, the database rejects the write with `FencingTokenMismatch` (`WHERE fencing_token = $t_1`). Runner A's heartbeat also sets `lease_lost = true` fail-closed to halt further cloud RPCs. |
| **Partial provider apply error** | If a provider returns an error diagnostic *alongside* partial `new_state_json` (e.g. resource created, post-create tagging failed), `substate` persists the partial state and marks the node `RECONCILE_NEEDED` instead of dropping it and orphaning the cloud resource. |
| **CI retry with same `--idempotency-key`** | If the first run succeeded and the IR fingerprint matches, `substate` immediately returns `[IDEMPOTENT REPLAY]` with zero cloud calls. If the IR changed under the same key, it aborts with `IdempotencyKeyConflict`. |
| **Bad shared module / empty IR bug** | `--rollout by-env` / `canary` halts after Wave 0 (`CircuitBreakerTripped`) before touching production; `--max-delete-ratio` blocks catastrophic fleet wipes (`CatastrophicDeleteRatioExceeded`). |
| **`SIGINT` / `SIGTERM` during apply** | Signal handler sets `shutdown_requested`; in-flight commits finish cleanly, no new mutations start, and leases are released before exit. |

---

## 5. The Go `tfshim` Bridge (`tfshim/`)

`substate` talks to Terraform providers through a thin Go bridge (`tfshim/main.go`, `pool.go`, `codec.go`) using line-delimited, request-ID-multiplexed JSON-RPC 2.0:

- **10 core RPC methods** (+ `schema.export_pkl`):
  - `provider.open`, `provider.close`, `provider.call_function`
  - `resource.read`, `resource.plan`, `resource.apply`
  - `data.read`
  - `ephemeral.open`, `ephemeral.close`
  - `hcl.eval` (deferred `$hcl_expr` evaluation with live upstream states & `provider::*` functions)
- **Two transport modes**:
  - **Ephemeral stdio**: `substate` spawns `tfshim` as a child process for standalone CLI runs.
  - **Warm Unix-socket daemon** (`tfshim --listen /path/to/tfshim.sock`): Keeps provider processes warm across runs, eliminating the ~2s AWS provider cold-start penalty. Supports LRU eviction (`SUBSTATE_MAX_OPEN_PROVIDERS`), per-key singleflight opens, dead-provider detection & respawn, bounded RPC timeouts, and safe in-flight RPC draining before shutdown.
- **Schema-guided Codec** (`tfshim/codec.go`): Fetches the provider's native schema on `provider.open` and translates JSON + `{"$unknown": true}` sentinels to/from `tftypes.Value` / MessagePack (v5 & v6), preserving empty collections, nested blocks, `Private` base64 bytes, and Protocol v6 `Identity` payloads.

---

## 6. Continuous Drift Observer (`src/engine/observer.zig`)

Drift detection is decoupled from CI plans so plans stay fast without blinding operators to out-of-band console changes:

1. **Event-Driven Dirty Marking (Option B)**: Each AWS account's free default EventBridge bus routes mutating CloudTrail API calls (`readOnly = false`) to an SQS queue (zero extra CloudTrail trails, zero CloudTrail Data Events, zero AWS Config). `substate observe` long-polls SQS (`WaitTimeSeconds = 20`), suppresses self-echoes from `substate`'s own applies via both `detail.eventTime <= node.last_observed_at` causality filtering and optional `--ignore-principal` / `$SUBSTATE_IGNORE_PRINCIPALS` IAM ARN prefix filtering (while still deleting filtered SQS messages), matches remaining resource IDs/ARNs against tracked nodes, and marks them `DRIFTED`.
2. **Prioritized Background Sweeps**: Polls `DRIFTED` / `RECONCILE_NEEDED` nodes first, then oldest `last_observed_at`, under a low-rate adaptive scheduler.
3. **Coalescing & Safety**:
   - `ReadSingleflight` coalesces concurrent reads targeting the same `node_id` into a single `resource.read` RPC (propagating read errors to coalesced waiters).
   - Benign provider read normalizations are filtered by confirming with `resource.plan` against `desired_config_json`.
   - Observer DB updates strictly ignore `IN_FLIGHT` nodes (`WHERE status != 'IN_FLIGHT'`) so background sweeps can never clobber an active apply.
4. **Health Checks & Immediate Fail-Safe (`src/engine/health.zig`)**:
   - On any SQS poll error, sweep error, per-node `resource.read` error (`sweep.errors > 0`), or reconcile apply error, `substate observe` immediately invalidates its `observer_heartbeats` row (`expires_at = 0`, `mode = "error"`), causing `substate plan` to fail safe back to full live refresh immediately rather than waiting for TTL expiry.
   - `substate observe-health` checks either the atomic JSON file (`--health-file`, with live wall-clock staleness enforcement) or the `GraphStore` `observer_heartbeats` table (`--db`), exiting `0` when healthy and `1` when unhealthy — designed for Amazon ECS Fargate `CMD` container health checks (`["CMD", "substate", "observe-health", ...]`) and Kubernetes `exec` probes without opening a port or requiring `curl`.
   - Optional `--health-listen <addr:port>` adds a zero-dependency HTTP server exposing `/healthz`, `/readyz` (`200`/`503` JSON), `/livez`, and `/metrics` (Prometheus text).
5. **Mode 1 Continuous Drift Self-Healing (`src/engine/reconciler.zig`)**:
   - Opt-in via `substate observe --reconcile`: reconciles `DRIFTED` resources back to their stored `desired_config_json` using per-node subgraph leases and crash-safe WAL intents.
   - **Production Guardrails**: in-place `UPDATE` only by default (blocks `REPLACE` and out-of-band `CREATE` unless `--reconcile-allow-create`), scopeable by `--reconcile-prefix` / `--reconcile-type` / `--reconcile-max-per-sweep`, gracefully skips actively leased CI nodes (`SubgraphLocked`), enforces a per-node sliding-window `FlapTracker` circuit breaker (quarantines flapping nodes and surfaces `reconcile_quarantined` / `reconcile_blocked` metrics), and respects DB-backed auto-expiring break-glass pauses (`reconcile_pauses` via `substate observe-pause` / `observe-resume`).

---

## 7. Codebase Map

```text
substate/
├── build.zig                      # Zig 0.17.1 build graph: SQLite3 + libpq translate-c + Go tfshim build
├── src/
│   ├── main.zig                   # CLI entrypoint, two-phase HCL compile, signal handlers, dispatch
│   ├── ir/graph_ir.zig            # Graph IR v1 parser, $ref/$hcl_expr edges, ignore_changes, $unknown
│   ├── store/
│   │   ├── graph_store.zig        # Backend-agnostic GraphStore VTable (incl. moveNode / forgetNode)
│   │   ├── sqlite.zig             # SQLite3 WAL backend (recursive CTE locks, batched queries)
│   │   ├── postgres.zig           # PostgreSQL C libpq backend (TLS, pooled conns, SERIALIZABLE CTE)
│   │   └── migrate.zig            # One-shot store migration + bit-for-bit SHA-256 parity verifier
│   ├── engine/
│   │   ├── dag.zig                # Topological sort, cycle detection, parallel wave grouping
│   │   ├── hcl_runtime.zig        # Deferred $hcl_expr resolution, condition eval, ephemeral lifecycle
│   │   ├── planner.zig            # Local fast-path DAG planner, lifecycle/refactor/check, receipts
│   │   ├── executor.zig           # Fenced WAL executor, CBD post-replace destroy, FORGET, heartbeat
│   │   ├── scheduler.zig          # Adaptive per-(account, service) token-bucket scheduler
│   │   ├── resilience.zig         # Idempotency fingerprints, staged rollout waves, Chaos Monkey
│   │   ├── observer.zig           # CloudTrail/SQS drift consumer, sweeps, ReadSingleflight
│   │   ├── reconciler.zig         # Mode 1 continuous drift self-healing, FlapTracker, break-glass pauses
│   │   ├── health.zig             # Observer health state, CLI observe-health checks, optional HTTP /healthz & /metrics
│   │   └── metrics.zig            # External-first SLI exporter (O_APPEND .jsonl & atomic .prom)
│   ├── shim/client.zig            # Multiplexed Zig JSON-RPC client (stdio + Unix socket + timeouts)
│   ├── importer/tfstate.zig       # Terraform v4 import-tfstate & export-tfstate rollback bridge
│   ├── registry/opentofu.zig      # OpenTofu Registry provider downloader + SHA-256 verifier
│   └── tests/verification_gates.zig # Automated chaos, zombie-writer, parity, HCL Tier 1-3 & SIGKILL gates
├── tfshim/
│   ├── main.go                    # JSON-RPC stdio / --listen Unix-socket server & --compile-hcl CLI
│   ├── pool.go                    # LRU ProviderPool, v5/v6 gRPC clients, functions & ephemeral RPCs
│   ├── codec.go                   # Schema-guided JSON <-> cty/MessagePack codec ($unknown, blocks)
│   ├── hcl_compile.go             # Native schema-free HCL2 -> Graph IR v1 compiler
│   ├── hcl_extras.go              # Lockfile, overrides, variable constraints/validation, lifecycle/refactor
│   ├── hcl_funcs.go               # OpenTofu HCL stdlib (templatefile, yaml, fileset, hashes, cidr, etc.)
│   ├── hcl_modules.go             # Built-in remote module fetcher (OpenTofu Registry, Git, //subdir)
│   ├── hcl_eval.go                # Deferred $hcl_expr capture & runtime hcl.eval + provider::* calls
│   ├── schema_pkl.go              # Offline provider schema -> typed Pkl class generator
│   └── cmd/testprovider/main.go   # Dual-protocol v5/v6 mock provider (resources, data, ephemeral, funcs)
└── scripts/
    ├── tofu-to-ir.py              # Read-only HCL/module compiler -> Graph IR v1 JSON (opt-in fallback)
    ├── postgres-e2e.sh            # Live PostgreSQL 16 TLS verify-full + CLI E2E suite
    └── resilience-e2e.sh          # Idempotency, rollout, Chaos Monkey, migrate & rollback E2E
```
