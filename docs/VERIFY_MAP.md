# Verification & Entry-Point Map

Use `./scripts/verify.sh` as the single driving CLI before committing any change.
Run `./scripts/verify.sh bootstrap` once in a fresh environment to install pinned Zig `0.17.1`.

| Subsystem | Key Entry Points | Verification Command | Required Evidence Artifact |
|---|---|---|---|
| **Static / Hygiene / AWS Guardrails** | `build.zig`, `src/`, `tfshim/`, `scripts/` | `./scripts/verify.sh lint` | Zero findings across `zig fmt --check`, `gofmt`, `go vet`, `shellcheck -S warning`, and AWS guardrail scan |
| **GraphStore (SQLite & Postgres)** | `src/store/graph_store.zig`, `sqlite.zig`, `postgres.zig`, `migrate.zig` | `./scripts/verify.sh store-parity` | Shared `GraphStore` contract test passing on both SQLite and Postgres 16 (TLS + SCRAM), `migrate verify` `IN_SYNC` SHA-256 digest, and parallel lease E2E output |
| **Planner / Executor / Reconciler** | `src/engine/planner.zig`, `executor.zig`, `reconciler.zig`, `observer.zig` | `./scripts/verify.sh fast` + `./scripts/verify.sh store-parity` | `zig build test --summary all` pass (including WAL/lease stateful property fuzzer & Mode 1 reconciler tests) + `resilience-e2e.sh` Chaos Monkey & idempotency replay output |
| **HCL2 Compiler & Stdlib** | `tfshim/hcl_*.go`, `src/engine/hcl_runtime.zig` | `./scripts/verify.sh fast` + `./scripts/verify.sh hcl-conformance` | `go test -race` pass + 0-diff differential report against OpenTofu and Terraform (`metadata functions` + plan/eval parity) |
| **ProviderPool & gRPC Codec** | `tfshim/pool.go`, `tfshim/codec.go`, `tfshim/main.go` | `(cd tfshim && go test -race -v ./...)` | Race-free pass including `TestProviderPoolConcurrencyProperty` (bounded `maxOpen`, zero use-after-close, zero leaks) |
| **Formal WAL/Lease Spec** | `spec/SubstateWalLease.tla`, `spec/WAL_LEASE_STATECHART.md` | `zig build test` (mirrors TLA+ invariants via `src/tests/prop_wal_lease.zig`) | TLA+ safety invariants + Mermaid statechart updated in lockstep with `executor.zig` / `reconciler.zig` |
