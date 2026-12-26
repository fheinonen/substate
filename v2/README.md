# substate v2

**Stop forcing AI agents to edit `.tf` text files and run `--auto-approve` — give them database-style infrastructure transactions.**

`substate v2` is a single-binary Go, agent-native transactional Infrastructure-as-Code engine with direct in-process Terraform Protocol v5/v6 gRPC providers and a native 36-tool MCP server. Open isolated Copy-on-Write branches, validate patches against live provider schemas in `< 1 ms`, enforce non-overridable reversibility policies, and roll back live cloud mutations automatically when post-apply probes fail.

---

## The Problem

Human GitOps tools (including `substate v1` and Terraform/OpenTofu) assume a slow, single-author, file-rewriting loop that breaks down when autonomous AI agents operate cloud infrastructure:

- **Every agent iteration pays a cold-start and hallucination tax.** Rewriting whole `.tf` files and spawning providers per CLI command burns seconds per turn, blows up LLM context windows ($O(N)$ with estate size), and lets unknown/hallucinated attributes fail late—or drop silently.
- **`--auto-approve` turns small mistakes into production outages.** Human CLIs have no non-overridable reversibility guardrails, no digest-bound human approval receipts, and no automatic rollback when a schema-valid apply breaks a live operational invariant.
- **Concurrent agents and break-glass humans collide blindly.** Multiple agents editing shared `.tf` files clobber each other before apply locks fire, while blind drift reconcilers overwrite emergency console fixes made by on-call engineers.

### How `substate v2` Fixes It (Without Throwing Away Your Providers or Git)

Keep real HashiCorp/OpenTofu Registry providers (`tfprotov5` & `tfprotov6`, directly in-process over gRPC—zero IPC shim) and bidirectional `.tf` / `tofu show -json` / `terraform.tfstate` interop:

1. **Copy-on-Write transactions with live schema validation** — Agents run `tx.begin → tx.patch → tx.simulate → tx.commit` on isolated branches inside SQLite or PostgreSQL. Every patch validates against the live provider schema in `< 1 ms`, concurrent branches speculate without write locks, and `tx.rebase` auto-commutes disjoint concurrent edits via 3-way snapshot diffs.
2. **Non-overridable reversibility guardrails & closed-loop rollbacks** — Mutations are classified as `REVERSIBLE`, `DISRUPTIVE`, or `IRREVERSIBLE` against DB-enforced `agent_policies` that agents cannot bypass. High-risk plans require human sign-off bound to exact `(tx_id, plan_digest)`, every `tx.commit` enforces Stripe-style idempotency + fenced leases + WAL, and failed post-apply convergence probes trigger **automatic fenced rollback** before releasing the lease.
3. **Causal drift triage instead of blind reconciliation** — `drift.ingest` attributes CloudTrail/EventBridge changes (`SELF_ECHO`, `AWS_MANAGED`, `HUMAN_BREAKGLASS`, `SECURITY_REGRESSION`) and pre-simulates **both** `REVERT` and `ADOPT` CoW branches. Reversible security regressions auto-heal under policy; human break-glass fixes are preserved for 1-call `drift.resolve`.
4. **Compelling Typed Graph Blueprints (native OR Terraform module-backed)** — First-class `blueprint_instances` with strict validators (`enum`, `cidr`, `min`/`max`, regex), `when` conditionals, `for_each`, cross-blueprint `$blueprint` outputs, **locked vs. overridable attributes with 3-way merge upgrades**, `reconfigure`, `destroy`, fleet canary `upgrade`, and **`source.kind = "tfmodule"`** so existing Terraform modules work inside the blueprint lifecycle on day 1.

---

## 60-Second Quickstart

Build the single zero-CGO binary (`Go 1.26+`) and connect an AI agent over native stdio MCP with real Terraform providers:

```bash
# 1. Build single binary (pure-Go SQLite + Postgres + in-process gRPC + MCP server)
cd v2
go build -o bin/substate ./cmd/substate

# 2. Start the warm 36-tool MCP stdio server with a real Terraform provider
./bin/substate \
  --db substate-v2.db \
  --provider-mode grpc \
  --provider-bin aws=/path/to/terraform-provider-aws \
  --provider-config aws='{"region":"us-east-1"}' \
  mcp
```

Agents now have a single warm in-process provider session across all 36 typed tools (`substate_schema_*`, `substate_tx_*`, `substate_blueprint_*`, `substate_drift_*`, `substate_hcl_*`, `substate_state_*`), with provider-schema sensitive values automatically redacted as `(sensitive value)` across every read, diff, and export.

<details>
<summary>No Terraform provider binary handy? Run the zero-credential sandbox in 10 seconds</summary>

```bash
cd v2
go test -race ./...

# 1. Introspect live schema & instantiate a multi-AZ VPC blueprint in 1 call
./bin/substate --db sandbox.db schema describe --provider aws --type aws_vpc
TX=$(./bin/substate --db sandbox.db blueprint instantiate \
  --id private-vpc --version v1 --agent sandbox-bot \
  --params '{"name":"payments","cidr_prefix":"10.55","subnet_count":2,"account_id":"111122223333","region":"eu-north-1"}' \
  | jq -r '.data.tx_id')

# 2. Simulate (parallel DAG waves, risk tier, impact, deterministic plan_digest)
DIG=$(./bin/substate --db sandbox.db tx simulate --tx "$TX" | jq -r '.data.plan_digest')

# 3. Commit with Stripe idempotency key & export clean HCL2 (secrets parameterized)
RUN=$(./bin/substate --db sandbox.db tx commit --tx "$TX" --digest "$DIG" --idempotency-key k-init-1 | jq -r '.data.run_id')
./bin/substate --db sandbox.db hcl export

# 4. Fenced transactional rollback
./bin/substate --db sandbox.db tx rollback --run "$RUN" --agent sandbox-bot
```

</details>

---

## Measured Benchmarks (vs. Human-Oriented `substate v1`)

All numbers below are **directly measured** head-to-head on identical workflows using the real `hashicorp/aws v6.75.0` provider binary against an isolated local [AWS Emulator](https://github.com/aws/aws-emulator) (`127.0.0.1`, `$0.00` cost, account `000000000000`).

### 6-Turn Live AWS Agent Loop (`aws_vpc`, `aws_subnet`, `aws_ssm_parameter`, `aws_kms_key`)

| Agent Turn | `substate v1` (CLI) | `substate v2` (MCP / CoW) | Measured Result |
|---|---:|---:|---:|
| One-time session boot | paid per CLI invocation | `1,637.2 ms` | amortized once |
| **T1** Initial apply (4 real AWS resources) | `2,800.3 ms` | `76.5 ms` | **36.6× faster** |
| **T2** Hallucinated attr (`hallucinated_flag: true`) | `2,238.0 ms` (**silently ignored!**) | **`1.08 ms`** (**rejected!**) | **2,072× faster + caught** |
| **T3–T5** Avg speculative plan | `2,095.9 ms` | **`8.1 ms`** | **257.7× faster** |
| **T6** Commit update | `2,181.6 ms` | **`31.5 ms`** | **69.3× faster** |
| **Iterative loop total (T2–T6)** | **`10,707.2 ms`** | **`57.0 ms`** | **187.8× faster** |
| **Total 6 turns (incl. v2 boot)** | **`13,507.5 ms`** | **`1,770.7 ms`** | **7.6× faster** |

### Safety, Context Window & Footprint

| Dimension | `substate v1` | `substate v2` | Measured Result |
|---|---|---|---|
| Unapproved live `aws_kms_key` deletion | **Destroyed immediately** (`--auto-approve`) | **Blocked** (`IRREVERSIBLE` → `APPROVAL_REQUIRED`) | Non-overridable policy gate |
| Post-apply broken live SSM config | Left broken in AWS | **Auto-rolled back in `57.0 ms`** | Verified live via `aws ssm` |
| 100-node graph edit context (read + patch) | `36,902 B` (`~9,226` tokens) HCL / `127,174 B` state | **`3,892 B`** (`~973` tokens) via `neighbors`+`impact`+`PATCH_ATTRS` | **9.5×–36.7× less context** |
| Deployment footprint | `62.7 MB` (2 binaries + CGO) / `36,850` LOC | **`34.8 MB`** (1 binary, zero CGO) / **`11,965` LOC** | **3.1× smaller codebase** |

---

## From Sandbox to Production

### 1. Enforce Non-Overridable Policies & Digest-Bound Human Approvals

```bash
# Register a DB-enforced capability policy (agents cannot pass --auto-approve to bypass it)
./bin/substate --db prod.db policy set --json '{
  "policy_id": "prod-safety",
  "agent_pattern": "agent-*",
  "protected_types": ["aws_db_instance", "aws_kms_key", "aws_s3_bucket"],
  "max_reversibility_auto": "REVERSIBLE",
  "require_approval_tiers": ["IRREVERSIBLE"],
  "enabled": true,
  "updated_by": "secops"
}'

# When an agent's tx.commit returns APPROVAL_REQUIRED with (tx_id, plan_digest),
# an operator approves that exact cryptographic plan digest:
./bin/substate --db prod.db tx approve \
  --tx <tx_id> --digest <plan_digest> --approver oncall-sre --reason "CHG-1042"
```

### 2. Fleet Operations with Blueprints, `tx.patch-where`, & Causal Drift Triage

```bash
# Fleet-wide tag merge across every subnet downstream of aws_vpc.payments (zero for_each churn)
./bin/substate --db prod.db tx patch-where \
  --tx <tx_id> --downstream-of aws_vpc.payments --type aws_subnet \
  --config '{"tags":{"CostCenter":"finops-42"}}'

# Inspect fleet compliance & upgrade/reconfigure instances (3-way merge preserves non-locked overrides!)
./bin/substate --db prod.db blueprint instances --id private-vpc
./bin/substate --db prod.db blueprint reconfigure --id private-vpc --instance payments --params '{"subnet_count":3}'
./bin/substate --db prod.db blueprint upgrade --id private-vpc --from v1 --to v2 --instances payments --agent platform-bot
./bin/substate --db prod.db blueprint destroy --id private-vpc --instance payments --agent platform-bot

# Rebase an open CoW branch after a concurrent agent committed (3-way attribute commutativity)
./bin/substate --db prod.db tx rebase --tx <tx_id>

# Triage CloudTrail drift: auto-heals reversible security regressions; preserves human break-glass
./bin/substate --db prod.db drift ingest --event-file cloudtrail-event.json
./bin/substate --db prod.db drift list --status OPEN
./bin/substate --db prod.db drift resolve --ticket <ticket_id> --choice adopt --actor sre-agent --reason "INC-991"
```

### 3. Real-Time Human Oversight (`substate ui` & `substate watch`)

Watch every agent patch, simulation diff, approval gate, commit node, oracle probe, and drift event in real time—with zero external message broker (backed by the append-only sensitive-masked `audit_events` log in SQLite/PostgreSQL + instant in-process SSE):

```bash
# Launch the embedded Mission Control web dashboard (SSE stream, Blueprint Instances compliance &
# 1-click Upgrade/Destroy, 1-click Approve/Abort, Drift Adopt/Revert/Dismiss, Rollback, & Freeze)
./bin/substate --db prod.db ui --addr 127.0.0.1:8080

# Or serve Mission Control right alongside the warm MCP server in the same process:
./bin/substate --db prod.db --provider-mode grpc --provider-bin aws=/path/to/terraform-provider-aws \
  mcp --ui-addr 127.0.0.1:8080

# Or stream live sensitive-masked agent activity directly in a terminal / tmux pane:
./bin/substate --db prod.db watch            # compact human-readable stream
./bin/substate --db prod.db watch --json     # NDJSON stream for piping to jq/SIEM
```

### 4. Onboard Existing Live Terraform/OpenTofu Estates & Scale to PostgreSQL

```bash
# 1. Zero-recreate onboarding: seed live_state, private_state, desired_config & edges from terraform.tfstate v4
./bin/substate --db prod.db state import-tfstate \
  --path terraform.tfstate --account 111122223333 --region eu-north-1 --node-prefix legacy.

# 2. Coexist cleanly with legacy Git-driven .tf workspaces (restores $ref edges from configuration.references,
#    and scopes --prune strictly to --prune-prefix so agent-owned prefixes stay untouched):
tofu plan -out=tfplan && tofu show -json tfplan > plan.json
./bin/substate --db prod.db hcl import-tfjson \
  --path plan.json --account 111122223333 --region eu-north-1 \
  --node-prefix legacy. --prune --prune-prefix legacy.

# 3. Export clean deterministic .tf OR lossless terraform.tfstate v4 rollback escape hatch (mode 0600)
./bin/substate --db prod.db hcl export --out main.tf
./bin/substate --db prod.db state export-tfstate --out rollback.tfstate --prefix legacy. --strip-prefix legacy.

# 4. Point the same binary at shared PostgreSQL (native pgx/v5 pooling + TLS) for multi-agent control planes
./bin/substate --db "postgres://user:pass@host:5432/substate?sslmode=verify-full" mcp --ui-addr 127.0.0.1:8080
```

---

## Local Verification

```bash
cd v2
go test -race -count=1 ./...                                                                  # Full unit, store, projection, MCP, UI/SSE & gRPC -race suite (~8s, $0)
SUBSTATE_LIVE_EMU_TEST=1 go test -v -run TestLivePracticeRealTerraformProviderAWS ./internal/tx/...   # 9 core theories live on real hashicorp/aws v6.75.0 ($0)
SUBSTATE_LIVE_EMU_TEST=1 go test -v -run TestLiveAgenticPrimitivesRealAWS ./internal/drift/...        # Blueprints, patch_where, rebase, drift & tfjson live ($0)
```

---

## Package Map

| Package | Responsibility |
|---|---|
| [`cmd/substate`](cmd/substate/main.go) | Unified single-binary CLI, stdio MCP server, `ui` server, and live `watch` stream |
| [`internal/ui`](internal/ui/server.go) | Embedded real-time Mission Control web dashboard ([`index.html`](internal/ui/index.html)), SSE event stream (`/api/events`), Blueprint Instances view, digest-bound approvals, drift triage, rollback, and emergency agent freeze |
| [`internal/mcp`](internal/mcp/server.go) | Native JSON-RPC 2.0 MCP server exposing all 36 typed agentic tools over one warm engine |
| [`internal/tx`](internal/tx/engine.go) | CoW transaction engine (`Begin`, `Patch`, `PatchWhere`, `Rebase`, `Simulate`, `Approve`, `Commit`, `Abort`, `Rollback`), locked-attribute enforcement, sensitive-masked diffing ([`diff.go`](internal/tx/diff.go)), and live event pub/sub ([`events.go`](internal/tx/events.go)) |
| [`internal/provider`](internal/provider/grpc_pool.go) | Direct in-process Terraform Protocol v5/v6 gRPC pool, full block/NestedType `cty` codec ([`codec.go`](internal/provider/codec.go)), and deterministic `MemoryManager` |
| [`internal/store`](internal/store/store.go) | Dual SQLite ([`sqlite.go`](internal/store/sqlite.go)) & PostgreSQL ([`postgres.go`](internal/store/postgres.go)) `GraphStore` (leases, fencing, WAL, Stripe idempotency, CoW branches, claims, annotations, policies, approvals, snapshots, drift tickets, blueprints, `blueprint_instances`, `audit_events`) |
| [`internal/drift`](internal/drift/triage.go) | Causal Drift Triage engine (`SELF_ECHO`, `AWS_MANAGED`, `HUMAN_BREAKGLASS`, `SECURITY_REGRESSION`), dual REVERT/ADOPT CoW proposals, and closed-loop security auto-remediation |
| [`internal/blueprint`](internal/blueprint/blueprint.go) | Full-lifecycle Typed Graph Blueprints (validators, `when`, `for_each`, `$blueprint` outputs, locked attrs, 3-way override merge, `reconfigure`, `upgrade`, `destroy`) & Module-Backed Blueprints ([`tfmodule.go`](internal/blueprint/tfmodule.go)) |
| [`internal/projection`](internal/projection/hcl_import.go) | Bidirectional HCL2 import/export, evaluated `tofu`/`terraform show -json` bridge with `configuration.references` `$ref` restoration ([`tfjson_import.go`](internal/projection/tfjson_import.go)), and zero-recreate `terraform.tfstate` v4 import/export ([`tfstate.go`](internal/projection/tfstate.go)) |
| [`internal/graph`](internal/graph/dag.go) | Parallel DAG waves, cycle detection, upstream dependency-cone traversal, bounded `Neighbors`, and `Impact` blast radius |
| [`internal/risk`](internal/risk/risk.go) | Reversibility tier classifier (`REVERSIBLE` / `DISRUPTIVE` / `IRREVERSIBLE`) & non-overridable capability policy evaluator |
| [`internal/oracle`](internal/oracle/oracle.go) | Pre-commit graph invariants & post-apply live convergence probes |
| [`internal/protocol`](internal/protocol/envelope.go) | Machine-first JSON `Envelope` & structured `AgentError` (`error_code`, `retryable`, `retry_after_sec`, `suggested_action`) |
