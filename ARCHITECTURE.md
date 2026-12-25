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

### Technology Choices & Implementation Details

| Layer | Target / Choice | Implementation & Rationale |
|---|---|---|
| **Core Engine** | **Zig `0.17.1`** (`x86_64-linux`, `std.Io`) | Uses `std.Io` and `main(init: std.process.Init)` for fast startup, predictable memory with zero GC pauses, explicit error handling, and small binaries. SQLite3 C amalgamation (`vendor/sqlite/`) and PostgreSQL `libpq` are bound via `b.addTranslateC` as regular Zig modules (`@import("sqlite3")`, `@import("libpq")`) with zero `@cImport`. |
| **Provider Bridge & HCL2 Compiler (`tfshim`)** | **Go `1.26+`** + `terraform-plugin-go v0.31.0` + `hcl/v2` + `go-cty` | Multiplexed JSON-RPC 2.0 server (`tfshim/main.go`, `pool.go`, `codec.go`, `hcl_compile.go`) over stdio **or** a warm `0600` Unix-socket daemon (`tfshim --listen <sock>` with LRU-bounded `SUBSTATE_MAX_OPEN_PROVIDERS`). Reuses the official Go gRPC provider stack (`tfprotov5` & `tfprotov6`), schema-guided JSON ↔ cty/MessagePack encoding (including schema-free single/list block coercion), `$unknown` sentinels, `Private` bytes, optional `Identity` payloads, and a built-in native Go HCL2 → Graph IR compiler (`tfshim --compile-hcl`, zero `tofu`/Python dependency). |
| **Providers** | **Any OpenTofu Registry Provider** (`tfprotov5` & `tfprotov6`) | Zero Terraform/OpenTofu CLI dependency at runtime. `ProviderManager` lazily resolves `required_providers` semver constraints (`~>`, `>=`, exact, latest) and SHA-256-verifies binaries from `registry.opentofu.org` on demand across AWS, GCP, Azure, Cloudflare, Kubernetes, GitHub, `random`, `local`, or mixed DAGs. For `hashicorp/aws v6.75.0+`, exploits v6 per-resource `region` to keep one provider process per AWS account. |
| **State Storage (`GraphStore`)** | **SQLite3** → **PostgreSQL (`libpq`)** | One narrow `GraphStore` VTable (`src/store/graph_store.zig`) abstracts both backends (`src/store/sqlite.zig` WAL mode and `src/store/postgres.zig` via official C `libpq` with native TLS `sslmode=verify-full`/mTLS, `SCRAM-SHA-256`, bounded `pool_max`, server clock-skew calibration, `SERIALIZABLE` recursive CTE subgraph leases, and monotonic fencing tokens). Auto-selected via `--db postgres://...`. |
| **Authoring Frontends** | **Native HCL2 · Pkl · Graph IR v1 JSON** | Keeps the Zig core clean and schema-free. Engineers point `substate` directly at existing single- or multi-provider `.tf` directories (`tfshim --compile-hcl` compiles 504 multi-module resources across 7 regions × 3 envs in **~50 ms** with zero provider coupling), `.pkl` files, or raw Graph IR v1 JSON (`src/ir/graph_ir.zig` with `$ref`, `$concat`, and `$unknown` propagation). |

See also [`docs/benchmarks.md`](docs/benchmarks.md) for measured and modeled performance data, [`docs/VERIFY_MAP.md`](docs/VERIFY_MAP.md) for subsystem verification commands, and [`spec/WAL_LEASE_STATECHART.md`](spec/WAL_LEASE_STATECHART.md) / [`spec/SubstateWalLease.tla`](spec/SubstateWalLease.tla) for the formal WAL/lease specification.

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

Both SQLite (`src/store/sqlite.zig`) and PostgreSQL (`src/store/postgres.zig`) share the exact same 8-table relational schema behind `GraphStore` (`src/store/graph_store.zig`):

| Table | Primary Key | Purpose |
|---|---|---|
| `nodes` | `node_id` | Stores `account_id`, `region`, `provider_key`, `provider_version`, `type_name`, `schema_version`, `desired_config_json`, `live_state_json`, `private_state_blob`, `identity_json`, `status` (`CLEAN`, `IN_FLIGHT`, `DRIFTED`, `RECONCILE_NEEDED`), `fencing_token`, and `last_observed_at`. |
| `edges` | `(from_node_id, to_node_id, edge_kind, ref_path)` | Directed dependency edges (`EXPLICIT` or `REF_ATTR`). Enables recursive CTE subgraph discovery in a single SQL query. |
| `wal_intents` | `intent_id` | Crash-recovery Write-Ahead Log written *before* every `resource.apply` (`CREATE`, `UPDATE`, `DELETE`) with `planned_state_json`, `started_at`, and `completed_at`. |
| `leases` | `node_id` | Active per-node locks (`run_id`, `fencing_token`, `expires_at`). |
| `idempotency_keys` | `idempotency_key` | Stripe-style retry safety (`request_fingerprint` SHA-256, `status`, `run_id`, `response_json`, `expires_at`). |
| `observer_heartbeats` | `observer_id` | Live `substate observe` / `observe-lambda` liveness heartbeats (`mode`, `sqs_enabled`, `last_heartbeat_at`, `last_sweep_at`, `expires_at`) gating the local fast-path safely. |
| `reconcile_pauses` | `prefix` | Auto-expiring break-glass pauses for Mode 1 self-healing (`substate observe-pause` / `observe-resume`). |
| `node_external_ids` | `(account_id, external_id, node_id)` | Indexed reverse lookup mapping cloud resource IDs/ARNs/URLs to `node_id` for $O(\log N)$ CloudTrail drift matching without scanning `live_state_json`. |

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

1. Loads active rows from `observer_heartbeats` (`expires_at > now`) and evaluates **per-node scoped observer coverage** (`scope_provider`, `scope_account`, `scope_region`, inferring `aws` for `mode="sqs"`, `azurerm`/`azapi` for `mode="azure_queue"`, and all providers for `mode="poll"` / `last_sweep_at > 0`):
   - **Safe default (`--refresh-mode auto`)**: Any node **not** covered by an active observer for its `(provider, account, region)` automatically refreshes live via `resource.read` (so deploying AWS `observe-lambda` never falsely fast-paths Cloudflare, GitHub, or uninstrumented AWS accounts). Pass `--refresh-mode deps` to refresh only changed/deleted nodes plus their transitive upstream dependency cone without requiring an observer, or `--no-refresh` (`--refresh-mode cached`) to trust cached state.
   - **Observer-backed fast path + smart `--max-age` + stale dependency-cone refresh**: Covered clean nodes skip provider RPCs as long as `(now - last_observed_at) <= effective_max_age` (default `3600s` = 1h when a polling sweeper is active, automatically relaxed to `86400s` = 24h when covered by an event-only observer like `observe-lambda` unless `--max-age` is set explicitly). Before planning any change (edit, create, delete, drift, `--replace`, or provider upgrade), `planGraph` runs a reverse-BFS over incoming edges (plus `replace_triggered_by` and stored edges for deleted nodes) to identify the transitive upstream dependency cone: any upstream dependency whose `last_observed_at` exceeds `--dep-max-age` (default `300s` = 5 min; `0` = disabled) is automatically refreshed live before planning the change. Impure `data` sources (`external`, `http`, `local_*`, `dns_*`, `shell_*`) still re-evaluate on every `plan` by default (`--data-refresh impure`).
2. Loads tracked node records and syncs new/metadata-changed IR nodes and edges in one batched transaction (skipped in `--shadow` read-only mode). Optional `--target <addr>` restricts mutations and refreshes to matched nodes plus their transitive upstream dependencies; `--replace <addr>` forces replacement on a specific node.
3. Partitions the IR graph into parallel execution waves via `dag.computeWaves` (`src/engine/dag.zig`):
   - **Fast-path waves** run inline with zero thread overhead; waves with 2+ nodes requiring provider RPCs fan out concurrently across a bounded worker pool (`--parallelism`, default `8`) and merge deterministically in wave order.
   - **Fast-path hit**: If fast-path is active, `status == CLEAN`, `live_state_json != null`, `desired_config_json` matches the new config, `provider_version` matches the desired provider version, no upstream node is dirty, `(now - last_observed_at) <= effective_max_age`, and the node is not a stale upstream dependency of a change (`--dep-max-age`), the node is marked `NOOP` locally with **zero provider RPCs**.
   - **Dirty / Drifted / Stale / Upstream-Dep / Upgraded / Uncovered path**: Resolves `$ref`/`$concat` values from upstream evaluated states, calls `resource.read` (if drifted/stale/stale-upstream-dep/provider-upgraded/forced/uncovered), then calls `resource.plan` via `tfshim` (returning `planned_state`, `requires_replace`, and provider-schema `sensitive_attrs`) to compute `CREATE` / `UPDATE` / `REPLACE` / `NOOP` and render attribute-level diffs with `(sensitive value)` masking and `# forces replacement` annotations.
4. Any tracked managed resource absent from the IR (and inside `--target`, if set) is scheduled as `DELETE` (persisted read-only `data` nodes are skipped).
5. Evaluates `BlastRadiusPolicy` (`--max-accounts`, `--max-mutations`, `--max-deletes`, `--max-replaces`, `--max-delete-ratio`, `--protect`, `--allow-prefix`) and optionally emits a deterministic SHA-256 plan receipt (`--plan-out`) covering both mutating resources and `data` source outputs. Day-2 inspection commands (`substate locks`, `substate state list|show|rm`, `substate output`) operate directly against the GraphStore and compiled root HCL outputs.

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

1. **Event-Driven Dirty Marking (Option B — AWS & Azure)**:
   - **AWS (Daemon or Serverless Lambda)**: Each account's free default EventBridge bus routes mutating, successful CloudTrail API calls (`readOnly = false`, `errorCode` absent, filtered to managed `eventSource`s and excluding CI deployer roles via boundary-safe `$or` / `anything-but` from `substate observe-pattern`) to an SQS queue + DLQ (zero extra CloudTrail trails, zero CloudTrail Data Events, zero AWS Config). Events can be consumed either by `substate observe --sqs-queue-url ...` (long-polling SQS) or by the decoupled **ARM64 `observe-lambda/`** serverless function (128 MB, `ReportBatchItemFailures`, indexed `node_external_ids` lookup with opt-in warm RAM cache, and a 15-minute synthetic canary event refreshing `observer_heartbeats` — zero AWS write permissions, zero idle cost). Resource identity indexing (`identity_json` + strict top-level primary-key allowlist) and CloudTrail filtering rules are centralized in [`docs/OBSERVE_IDENTITY_CONTRACT.md`](docs/OBSERVE_IDENTITY_CONTRACT.md) and [`spec/observe_identity_contract.json`](spec/observe_identity_contract.json) (enforced by cross-language Zig & Go parity tests).
   - **Azure**: Each subscription's Event Grid system topic routes mutating ARM control-plane events (`Microsoft.Resources.ResourceWriteSuccess`, `ResourceDeleteSuccess`, `ResourceActionSuccess`) to an Azure Storage Queue (`examples/observe-pipeline-azure.json`, with Blob dead-lettering). `substate observe --azure-storage-account ... --azure-queue-name ...` polls Storage Queue via passwordless Entra ID (`--azure-auth-mode login`, or `$AZURE_STORAGE_CONNECTION_STRING` / `$AZURE_STORAGE_SAS_TOKEN`), auto-decodes Base64 or raw JSON (supporting Event Grid Schema, CloudEvents v1.0, and Activity Log / Diagnostic Settings `records`), filters failures and read-only actions (`listKeys/action`, `/read`, `GET`), suppresses self-echoes via Entra ID `appid`/`objectidentifier`/`principalId`/UPN (`--ignore-principal`) and timestamp causality, and performs boundary-exact case-insensitive ARM URI matching (including `/providers/Microsoft.Resources/tags/default` tag normalization and sub-resource parent fallback). Failed messages remain undeleted for visibility-timeout retry.
   - `substate ingest-event <event.json>` auto-detects AWS CloudTrail/EventBridge and Azure Event Grid / CloudEvents / Activity Log payloads.
2. **Prioritized Background Sweeps**: Polls `DRIFTED` / `RECONCILE_NEEDED` nodes first, then oldest `last_observed_at`, under a low-rate adaptive scheduler.
3. **Coalescing & Safety**:
   - `ReadSingleflight` coalesces concurrent reads targeting the same `node_id` into a single `resource.read` RPC (propagating read errors to coalesced waiters).
   - Benign provider read normalizations are filtered by confirming with `resource.plan` against `desired_config_json`.
   - Observer DB updates strictly ignore `IN_FLIGHT` nodes (`WHERE status != 'IN_FLIGHT'`) so background sweeps can never clobber an active apply.
4. **Health Checks & Immediate Fail-Safe (`src/engine/health.zig`)**:
   - On any SQS poll error, SQS message ingest error, sweep error, per-node `resource.read` error (`sweep.errors > 0`), or reconcile apply error, `substate observe` immediately invalidates its `observer_heartbeats` row (`expires_at = 0`, `mode = "error"`), causing `substate plan` to fail safe back to full live refresh immediately rather than waiting for TTL expiry.
   - `substate observe-health` checks either the atomic JSON file (`--health-file`, with live wall-clock staleness enforcement) or the `GraphStore` `observer_heartbeats` table (`--db`), exiting `0` when healthy and `1` when unhealthy — designed for Amazon ECS Fargate `CMD` container health checks (`["CMD", "substate", "observe-health", ...]`) and Kubernetes `exec` probes without opening a port or requiring `curl`.
   - Optional `--health-listen <addr:port>` adds a zero-dependency HTTP server exposing `/healthz`, `/readyz` (`200`/`503` JSON), `/livez`, and `/metrics` (Prometheus text).
5. **Mode 1 Continuous Drift Self-Healing (`src/engine/reconciler.zig`)**:
   - Opt-in via `substate observe --reconcile` (runnable separately from Lambda as a scheduled CI job or ECS task with `--drifted-only --reconcile --once`): reconciles `DRIFTED` resources back to their stored `desired_config_json` using per-node subgraph leases and crash-safe WAL intents.
   - **Production Guardrails**: in-place `UPDATE` only by default (blocks `REPLACE` and out-of-band `CREATE` unless `--reconcile-allow-create`), scopeable by `--reconcile-prefix` / `--reconcile-type` / `--reconcile-max-per-sweep`, gracefully skips actively leased CI nodes (`SubgraphLocked`), enforces a per-node sliding-window `FlapTracker` circuit breaker (quarantines flapping nodes and surfaces `reconcile_quarantined` / `reconcile_blocked` metrics), and respects DB-backed auto-expiring break-glass pauses (`reconcile_pauses` via `substate observe-pause` / `observe-resume`).

---

## 7. Production Hardening, Resilience Primitives & Operations

### Failure Resilience Primitives

Built specifically for the failure modes that break IaC control planes in production:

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

### Warm `tfshim` Daemon, Guardrails & PostgreSQL Workflow

Eliminate provider cold starts, guard against observer lag / TOCTOU drift / cross-team mutations, and run multi-runner teams against shared PostgreSQL:

```bash
# 1. Start a bounded warm tfshim Unix-socket daemon (reuses warm provider processes across runs)
SUBSTATE_MAX_OPEN_PROVIDERS=4 zig-out/bin/tfshim --listen /tmp/substate-tfshim.sock &
export SUBSTATE_TFSHIM_SOCKET=/tmp/substate-tfshim.sock

# 2. Plan with staleness fail-safe (--max-age), RBAC prefix scoping, blast-radius limits,
#    and deterministic SHA-256 plan receipt (--plan-out) against PostgreSQL:
zig-out/bin/substate plan ./infra \
  --db "postgres://substate:pass@127.0.0.1:5432/substate?sslmode=verify-full&pool_max=8" \
  --max-age 3600 \
  --allow-prefix "eu-north-1/prod/team01/" \
  --max-mutations 10 --max-deletes 0 --max-replaces 0 \
  --plan-out approved.plan.json

# 3. Apply strictly verifying the approved SHA-256 plan receipt (aborts with PlanDigestMismatch on drift/edit):
zig-out/bin/substate apply ./infra \
  --db "postgres://substate:pass@127.0.0.1:5432/substate?sslmode=verify-full&pool_max=8" \
  --plan-in approved.plan.json \
  --allow-prefix "eu-north-1/prod/team01/"
```

### Running `substate observe` on Amazon ECS Fargate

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

### Option B Drift Pipeline Setup (AWS EventBridge → SQS & Azure Event Grid → Storage Queue)

See [`AGENTS.md`](AGENTS.md) for mandatory AWS cost & safety guardrails (zero extra CloudTrail trails, zero CloudTrail Data Events/Insights, zero AWS Config).

```bash
# --- AWS: EventBridge (readOnly=false) -> SQS (WaitTimeSeconds=20) ---
# (edit placeholder account/region/names in examples/observe-pipeline.json first)
zig-out/bin/substate apply examples/observe-pipeline.json --db unified.db

# Run one-shot SQS long-poll + drifted-only refresh (or --daemon for continuous mode)
zig-out/bin/substate observe ./infra \
  --db unified.db \
  --sqs-queue-url https://sqs.eu-north-1.amazonaws.com/111122223333/substate-observe-events \
  --region eu-north-1 \
  --wait-sec 20 \
  --drifted-only \
  --once

# --- Azure: Event Grid (ResourceWrite/Delete/ActionSuccess) -> Storage Queue (~$0) ---
# (edit placeholder subscription_id/names in examples/observe-pipeline-azure.json first)
zig-out/bin/substate apply examples/observe-pipeline-azure.json --db unified.db

# Run one-shot Storage Queue poll + drifted-only refresh (passwordless Entra ID via --azure-auth-mode login)
zig-out/bin/substate observe ./azure-infra \
  --db unified.db \
  --azure-storage-account stsubstateobs0000 \
  --azure-queue-name substate-observe-events \
  --azure-auth-mode login \
  --ignore-principal "<ci-service-principal-appid-or-oid>" \
  --drifted-only \
  --once

# --- Local event ingestion (auto-detects AWS CloudTrail & Azure Event Grid / CloudEvents / Activity Log) ---
zig-out/bin/substate ingest-event cloudtrail-event.json --db unified.db
zig-out/bin/substate ingest-event azure-eventgrid.json --db unified.db
zig-out/bin/substate observe ./infra --db unified.db --once
```

### Optional: Pkl Authoring Layer & Offline Schema Codegen

Pkl is **strictly optional** — `substate` compiles HCL2 natively or consumes Graph IR v1 JSON directly, so teams can stay on HCL, generate IR from TypeScript/Python/CUE, or optionally adopt [Pkl](https://pkl-lang.org/) (`pkl/substate/Core.pkl`, `pkl/substate/Stack.pkl`) with offline provider schema codegen:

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

---

## 8. Verification Gates & E2E Test Suites

All eight verification gates run automatically in `zig build test` (`src/tests/verification_gates.zig`), alongside the stateful WAL/lease property fuzzer (`src/tests/prop_wal_lease.zig`, mirroring `spec/SubstateWalLease.tla`), Go `tfshim` `-race` tests, and optional live PostgreSQL integration via `zig build test -Dpg-url=postgres://...`:

1. **Chaos Kill Test**: Sends `SIGKILL` to `substate` mid-apply on a 10-resource VPC dependency chain and kills `tfshim` between cloud apply and DB commit; verifies automatic `IN_FLIGHT` reconciliation and zero duplicate/orphaned resources.
2. **Zombie Writer Test**: Expires Runner A's lease mid-apply, lets Runner B acquire the subgraph and commit, then confirms Runner A's stale commit is rejected by the monotonic fencing token (tested on both SQLite and live PostgreSQL 16).
3. **Zero-Diff Parity Test**: Imports 204 live resources from fragmented `.tfstate` files across both Protocol v5 and Protocol v6 providers, asserts zero unintended diffs in `--shadow` mode, and catches an injected AWS Console tag mutation.
4. **Throttle Resilience Test**: Fans out 50 concurrent operations across 10 accounts with one `(account, service)` bucket throttled and asserts unrelated accounts complete without stalling.
5. **Complex Drift & Cascading Replace Gate**: Deletes a tracked resource out-of-band (verifying `observe` → `CREATE` recreation), then evolves the IR with a cascading `ForceNew` `REPLACE` (`aws_subnet` → `aws_route_table_association`), in-place `UPDATE`, and surgical IR removal (`DELETE`) in a single apply.
6. **Production Hardening & Warm Unix Daemon Gate**: Launches a real `tfshim --listen <sock>` daemon reused across sequential clients, verifies `--max-age` staleness fail-safe auto-refresh on backdated nodes, enforces `max_mutations`/`max_deletes`/`allowed_prefixes` RBAC boundaries, and verifies SHA-256 plan receipts (`writePlanReceipt`/`verifyPlanReceipt`) reject TOCTOU drift with `PlanDigestMismatch`.
7. **Idempotency & Canary Circuit Breaker Gate**: Proves exact cached replay (`replayed=true`), rejects altered IR under same key (`IdempotencyKeyConflict`), blocks empty-IR fleet wipe (`CatastrophicDeleteRatioExceeded`), and trips `CircuitBreakerTripped` on Wave 0 (`dev`) failure leaving `prod` 100% untouched.
8. **Chaos Monkey Self-Healing Gate**: Injects `60%` transient RPC failures (converging 100% cleanly via exponential backoff + full jitter) and `100%` post-WAL crash (recovering cleanly via `reconcileInFlight` under the same idempotency key with zero duplicates).

### Local Zero-Cost & Live Cloud E2E Scripts

See [`docs/VERIFY_MAP.md`](docs/VERIFY_MAP.md) for the full subsystem verification map (`./scripts/verify.sh fast`, `store-parity`, `hcl-conformance`).

```bash
# Local zero-cost E2E suites ($0.00, no cloud credentials):
./scripts/postgres-e2e.sh          # PostgreSQL 16 (TLS + SCRAM-SHA-256) + warm daemon + RBAC + Zombie Writer
./scripts/resilience-e2e.sh        # Idempotency, staged rollouts, shrinking-graph guardrail, Chaos retries, migrate
./scripts/aws-emulator-e2e.sh      # 27 resources across 13 AWS services + 6 non-tag drifts + ForceNew REPLACE

# Live cloud E2E scripts (all resolve account/subscription dynamically and register trap cleanup EXIT):
AWS_PROFILE=<your-profile> ./scripts/aws-sandbox-e2e.sh                  # Create -> refresh -> update -> destroy vertical slice
AWS_PROFILE=<your-profile> ./scripts/aws-observe-e2e.sh                  # Option B SQS + EventBridge pattern check
AWS_PROFILE=<your-profile> ./scripts/aws-cloudtrail-observe-e2e.sh       # Native CloudTrail -> EventBridge -> SQS auto-delivery
AZURE_LOCATION=swedencentral ./scripts/azure-observe-e2e.sh              # Native Azure Event Grid -> Storage Queue auto-delivery
AWS_PROFILE=<your-profile> ./scripts/aws-multi-account-e2e.sh            # 2-account STS AssumeRole + cross-account EventBridge
AWS_PROFILE=<your-profile> ./scripts/aws-tfstate-shadow-e2e.sh           # Real OpenTofu .tfstate v4 import & --shadow parity
AWS_PROFILE=<your-profile> ./scripts/aws-spot-compute-e2e.sh             # Cheapest Spot nano EC2 + 1 GiB gp3 EBS lifecycle & drift
AWS_PROFILE=<your-profile> ./scripts/aws-dsql-e2e.sh                     # Amazon Aurora DSQL (Plugin Framework, Free Tier) lifecycle & drift
AWS_PROFILE=<your-profile> ./scripts/aws-always-free-stack-e2e.sh        # 14-resource 8-service Always-Free stack
AWS_PROFILE=<your-profile> ./scripts/aws-complex-drift-evolution-e2e.sh  # 6 structural/security/delete drifts + cascading REPLACE
AWS_PROFILE=<your-profile> ./scripts/aws-cloudfront-e2e.sh               # CloudFront + OAC + S3 nested-block test (major changes only; ~6-12m)
```

---

## 9. Codebase Map

```text
substate/
├── build.zig                      # Zig 0.17.1 build graph: SQLite3 + libpq translate-c + Go tfshim build
├── src/
│   ├── main.zig                   # CLI entrypoint, two-phase HCL compile, signal handlers, dispatch
│   ├── ir/graph_ir.zig            # Graph IR v1 parser, $ref/$hcl_expr edges, ignore_changes, $unknown
│   ├── store/
│   │   ├── graph_store.zig        # Backend-agnostic GraphStore VTable (incl. node_external_ids index)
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
│   │   ├── observer.zig           # AWS CloudTrail/SQS & Azure Event Grid/Storage Queue consumer, observe-pattern, sweeps, ReadSingleflight
│   │   ├── reconciler.zig         # Mode 1 continuous drift self-healing, FlapTracker, break-glass pauses
│   │   ├── health.zig             # Observer health state, CLI observe-health checks, optional HTTP /healthz & /metrics
│   │   └── metrics.zig            # External-first SLI exporter (O_APPEND .jsonl & atomic .prom)
│   ├── shim/client.zig            # Multiplexed Zig JSON-RPC client (stdio + Unix socket + timeouts)
│   ├── importer/tfstate.zig       # Terraform v4 import-tfstate & export-tfstate rollback bridge
│   ├── registry/opentofu.zig      # OpenTofu Registry provider downloader + SHA-256 verifier
│   └── tests/verification_gates.zig # Automated chaos, zombie-writer, parity, HCL Tier 1-3 & SIGKILL gates
├── observe-lambda/                # Serverless ARM64 Go Lambda: SQS -> indexed Postgres DRIFTED marker + canary
├── examples/observe-lambda/       # Deployable HCL stack: EventBridge + 15m canary + SQS/DLQ + ESM + Lambda
├── tfshim/
│   ├── main.go                    # JSON-RPC stdio / --listen Unix-socket server & --compile-hcl CLI
│   ├── pool.go                    # LRU ProviderPool, v5/v6 gRPC clients, functions & ephemeral RPCs
│   ├── codec.go                   # Schema-guided JSON <-> cty/MessagePack codec ($unknown, blocks)
│   ├── hcl_compile.go             # Native schema-free HCL2 -> Graph IR v1 compiler
│   ├── hcl_extras.go              # Lockfile, overrides, variable constraints/validation, lifecycle/refactor
│   ├── hcl_funcs.go               # OpenTofu/Terraform HCL stdlib (100% built-in function parity)
│   ├── hcl_modules.go             # Built-in remote module fetcher (OpenTofu Registry, Git, //subdir)
│   ├── hcl_eval.go                # Deferred $hcl_expr capture & runtime hcl.eval + provider::* calls
│   ├── schema_pkl.go              # Offline provider schema -> typed Pkl class generator
│   └── cmd/testprovider/main.go   # Dual-protocol v5/v6 mock provider (resources, data, ephemeral, funcs)
└── scripts/
    ├── iac-conformance.sh         # Differential OpenTofu & Terraform conformance suite
    ├── tofu-to-ir.py              # Read-only HCL/module compiler -> Graph IR v1 JSON (opt-in fallback)
    ├── postgres-e2e.sh            # Live PostgreSQL 16 TLS verify-full + CLI E2E suite
    └── resilience-e2e.sh          # Idempotency, rollout, Chaos Monkey, migrate & rollback E2E
```
