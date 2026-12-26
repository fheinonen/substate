# substate v2 — Agent-Native Transactional Infrastructure Engine

`substate v2` is a clean-slate, single-binary Go rewrite of `substate` architected natively around **agentic infrastructure primitives**. Rather than treating AI agents as text-editing humans running `terraform plan`/`apply` over monolithic files, `substate v2` models live cloud infrastructure as a **transactional, schema-validated, copy-on-write (CoW) graph database** with a native MCP stdio server and bidirectional HCL2 projection.

## Core Mental Model

```text
BEGIN (CoW branch) ─▶ PATCH (live schema-validated) ─▶ SIMULATE (parallel DAG + dep-cone refresh + risk + invariants)
                                                               │
                 ┌────────────── Approval required? ───────────┤
                 ▼                                             ▼
        APPROVE (tx_id, plan_digest) ───────────────▶ COMMIT (Stripe idempotency + fenced lease + WAL + probes)
                                                               │
                                               Probe failed? ──┴──▶ Automatic Fenced ROLLBACK
```

## Architecture & First-Class Agentic Primitives

1. **Single-Binary Go with Direct In-Process Terraform Protocol v5/v6 gRPC (`internal/provider`)**
   - Zero IPC shim overhead: `GRPCManager` speaks directly to real Terraform/OpenTofu providers (`tfplugin5` / `tfplugin6`) over in-process `go-plugin` gRPC with per-key singleflight opens and atomic in-flight tracking.
   - `MemoryManager` implements the exact same `provider.Manager` interface for microsecond local sandboxes and `-race` verification suites.

2. **Live Schema Introspection & Schema-Validated Typed Patches (`schema.*`, `tx.patch`)**
   - Agents inspect required, optional, computed, sensitive, and `force_new` fields via `schema.list` / `schema.describe`.
   - `tx.patch` validates every candidate resource config against the live provider schema *before* mutating the CoW branch, returning structured `SCHEMA_VALIDATION_FAILED` issues with exact paths and remediation hints.

3. **Copy-on-Write State Branches & Speculative Simulation Worlds (`tx.begin`, `tx.simulate`, `tx.abort`)**
   - Multiple agents can open isolated CoW branches (`tx_branches` + `tx_patches`) and simulate concurrent changes simultaneously without touching live state or holding cloud write locks.
   - `tx.simulate` runs parallel DAG-wave planning with:
     - **Scoped observer coverage** (`scope_provider`, `scope_account`, `scope_region`) + 24 h safety cap on event-only observers.
     - **Transitive upstream dependency-cone refresh** (`dep_max_age_sec`, default `300s`) so out-of-band upstream deletions/drift are caught automatically before apply.
     - Deterministic **sensitive-masked diffs** (`(sensitive value)` across `query`, `neighbors`, `simulate`, and `commit`).
     - Deterministic **SHA-256 `plan_digest`** binding approvals and commits to the exact planned state.

4. **Reversibility Tiers, Non-Overridable Policies & Digest-Bound Approvals (`internal/risk`, `policy.*`, `tx.approve`)**
   - Every planned mutation is classified into `REVERSIBLE`, `DISRUPTIVE`, or `IRREVERSIBLE` (accounting for stateful resource types, `ForceNew` replacements, traffic/security attributes, and pinned `do_not_delete` node constraints).
   - `agent_policies` stored in the DB are evaluated non-overridably on both `tx.simulate` and `tx.commit`.
   - Operations requiring sign-off return `APPROVAL_REQUIRED` until an operator approves the exact `(tx_id, plan_digest)` pair via `tx.approve`.

5. **Pre-Edit Advisory Claims & Institutional Memory (`claim.*`, `graph.annotate`, `graph.neighbors`, `graph.impact`)**
   - Agents acquire advisory `subgraph_claims` before editing so parallel agents see conflicts immediately (`SUBGRAPH_CLAIM_CONFLICT` with `retry_after_sec`).
   - Bounded depth-N `graph.neighbors` and exact downstream `graph.impact` keep context windows compact while surfacing pinned operational constraints (`constraint=do_not_delete`) and provenance (`last_commit`).

6. **Closed-Loop Verification Oracles, Stripe Idempotency & Fenced Rollback (`internal/oracle`, `tx.commit`, `tx.rollback`)**
   - **Pre-commit invariants**: `builtin:no_public_buckets`, `builtin:no_public_rds`, `builtin:no_unrestricted_ingress`, `attr_equals`, `attr_not_equals`, `attr_present`.
   - **Post-apply convergence probes**: `read_attr_equals`, `read_exists`, `read_deleted` — if a probe fails, `tx.commit` **automatically rolls back** cloud and DB state while still holding the fenced subgraph lease!
   - **Stripe-style idempotency**: mandatory `idempotency_key` on `tx.commit` replays cached results on identical retry (`replayed: true`, zero extra provider calls) and rejects altered payloads (`IDEMPOTENCY_CONFLICT`).
   - **Fenced rollback**: `tx.rollback(run_id)` restores prior desired/live state from `run_snapshots` and refuses to clobber newer commits (`ROLLBACK_CONFLICT`) unless `force: true`.

7. **Causal Drift Triage & Dual CoW Proposals (`drift.ingest`, `drift.list`, `drift.resolve`)**
   - Classifies incoming CloudTrail/EventBridge or live refresh drift into `SELF_ECHO`, `AWS_MANAGED`, `SECURITY_REGRESSION`, or `HUMAN_BREAKGLASS` (with IAM actor & user-agent attribution).
   - Opens **two pre-simulated CoW branches** (`REVERT_TO_DESIRED` vs `ADOPT_LIVE`) instead of blindly overwriting emergency human break-glass fixes.
   - Automatically commits `REVERT_TO_DESIRED` when a reversible `SECURITY_REGRESSION` violates built-in or pinned constraints and is permitted by `agent_policies`; queues `HUMAN_BREAKGLASS` tickets for 1-call `drift.resolve(choice="adopt"|"revert")`.

8. **Typed Graph Blueprints, Set Patches & 3-Way `tx.rebase` (`blueprint.*`, `tx.patch_where`, `tx.rebase`)**
   - **Typed Graph Blueprints** (`private-vpc@v1`/`v2`, `secure-ssm-service@v1`, plus DB-registered custom specs) expand in 1 tool call into schema-validated CoW patches, `$ref` edges, pinned safety annotations, and convergence probes — with `blueprint.upgrade` rolling out fleet upgrades across canary waves.
   - **`tx.patch_where`** applies set-oriented bulk attribute merges across any filtered subgraph or transitive downstream cone with zero `for_each` address-renaming risk.
   - **`tx.rebase`** performs 3-way attribute-level commutativity checks against `run_snapshots` so concurrent agents editing disjoint attributes auto-rebase cleanly while conflicting attribute edits return structured `REBASE_CONFLICT`.

9. **Bidirectional HCL2 & Zero-Maintenance `tofu`/`terraform show -json` Bridge (`hcl.import`, `hcl.import_tfjson`, `hcl.export`)**
   - Projects `.tf` files (`variable`, `locals`, `resource`, `$ref`, `$concat`, `depends_on`) or evaluated `terraform show -json` / `tofu show -json` (flattening nested `child_modules`, `for_each`, `count`) directly into schema-validated CoW branches.
   - Exports tracked `GraphStore` state deterministically back to `.tf`, restoring native `aws_vpc.main.id` traversals and **parameterizing sensitive attributes into `variable "..." { sensitive = true }`** so secrets never leak to Git.

10. **Dual Database Backend (`internal/store`)**
    - Pure-Go SQLite (`modernc.org/sqlite`, zero CGO) for local/embedded workflows and PostgreSQL (`pgx/v5/pgxpool` with native TLS & connection pooling) for multi-agent control planes.

## Quickstart

### Build & Test
```bash
cd v2
go test -race -v ./...
go build -o bin/substate ./cmd/substate

# Live crucibles against real hashicorp/aws v6.75.0 + isolated AWS Emulator ($0.00 cost):
SUBSTATE_LIVE_EMU_TEST=1 go test -v -run TestLivePracticeRealTerraformProviderAWS ./internal/tx/...
SUBSTATE_LIVE_EMU_TEST=1 go test -v -run TestLiveAgenticPrimitivesRealAWS ./internal/drift/...
```

### Run as Native MCP Server (30 Agentic Tools)
```bash
./bin/substate --db substate-v2.db mcp
```

With real Terraform providers (Protocol v5 or v6):
```bash
./bin/substate \
  --db postgres://user:pass@host:5432/substate?sslmode=require \
  --provider-mode grpc \
  --provider-bin aws=/path/to/terraform-provider-aws \
  --provider-config aws='{"region":"us-east-1"}' \
  mcp
```

### CLI Transaction Workflow (Machine-First JSON Envelope)
```bash
# 1. Inspect live provider schema
./bin/substate --db demo.db schema describe --provider aws --type aws_vpc

# 2. Open CoW transaction branch
./bin/substate --db demo.db tx begin --agent agent-1 --desc "create core vpc"

# 3. Apply schema-validated patch
./bin/substate --db demo.db tx patch --tx <tx_id> --op UPSERT \
  --node aws_vpc.main --provider aws --type aws_vpc \
  --account 111122223333 --region eu-north-1 \
  --config '{"cidr_block":"10.0.0.0/16"}'

# 4. Simulate (obtains deterministic plan_digest, diffs, risk tier, impact, policy decision)
./bin/substate --db demo.db tx simulate --tx <tx_id>

# 5. Commit with Stripe idempotency key
./bin/substate --db demo.db tx commit --tx <tx_id> --digest <plan_digest> --idempotency-key k-vpc-1

# 6. Export clean HCL2 back to Git (with sensitive values parameterized)
./bin/substate --db demo.db hcl export --out main.tf

# 7. Fenced rollback if needed
./bin/substate --db demo.db tx rollback --run <run_id> --agent operator-1
```
