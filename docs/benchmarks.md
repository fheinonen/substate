# Benchmarks & Modeled Projections

This document separates **directly measured benchmarks** (run locally against an isolated AWS Emulator using the real `hashicorp/aws v6.75.0` provider and OpenTofu v1.13) from **modeled real-AWS projections** (which layer real-world cross-region RTT, API call multipliers, S3/DynamoDB state locking, and AWS throttling onto the measured workloads).

For the concise measured summary, see [`README.md`](../README.md#measured-benchmarks-vs-opentofu-v113).

---

## Methodology & Test Harness

All benchmark scripts in `scripts/` run at **`$0.00` cost** with zero AWS credentials required:

- **Providers**: Real `hashicorp/aws v6.75.0` (`linux_amd64`, SHA-256 verified from `registry.opentofu.org`), using v6 per-resource `region` so one provider process serves all 7 AWS regions for an account.
- **Target API**: Ephemeral local [AWS Emulator](https://github.com/aws/aws-emulator) (`127.0.0.1`, loopback, telemetry off, synthetic account `000000000000`).
- **Comparison Baseline**: OpenTofu v1.13 running on the exact same HCL repository and `.tfstate` v4 snapshot (with a local filesystem mirror so provider downloads are excluded from timings).
- **Build Profile**:
  - `bench-7region-504res.sh` builds default `zig build`.
  - `bench-25min-15k.sh` and `bench-warm-daemon-15k.sh` build `zig build -Doptimize=ReleaseSafe`.
- **Caching / Refresh Semantics**: The local benchmarks measure `substate`'s dirty-only fast path (matching production deployments running an active `substate observe` daemon; without an active observer heartbeat, `substate plan` defaults to `--refresh-mode auto` full refresh unless `--no-refresh` is passed).

### Reproducing the Benchmarks

```bash
# 80-resource multi-module HCL stack (2 reusable modules, 12 for_each team slices)
./scripts/bench-tofu-vs-substate.sh

# 504-resource global landing zone (7 AWS regions × 3 lifecycle envs × 24 resources)
./scripts/bench-7region-504res.sh

# 15,120-resource enterprise scale (7 regions × 3 envs × 30 teams; 10,710 edges)
./scripts/bench-25min-15k.sh

# Cold per-CLI tfshim vs warm `tfshim --listen` Unix-socket daemon at 15,120 resources
./scripts/bench-warm-daemon-15k.sh
```

---

## 1. Measured Local Benchmarks

### 504-Resource Global Stack (`./scripts/bench-7region-504res.sh`)

Stack topology: **7 AWS regions** (`eu-north-1`, `eu-west-1`, `eu-central-1`, `us-east-1`, `us-west-2`, `ap-southeast-1`, `ap-northeast-1`) × **3 lifecycle environments** (`dev`, `staging`, `prod`) × **24 real AWS resources** per `(region, env)` module = **504 resources** in a single state.

| Workload (504 resources, 7 regions × 3 envs) | OpenTofu v1.13 (measured) | `substate` (measured) | Measured Advantage |
|---|---|---|---|
| Zero-change plan (`0/504` dirty) | `9,523 ms` (`504` refreshed) | `339 ms` CLI / `16 ms` engine (`0` refreshed) | **28.1× faster** |
| 1-edit plan (`eu-north-1/prod`, `1/504` dirty) | `9,553 ms` (`504` refreshed) | `2,545 ms` (`1` refreshed; ~2.1 s provider cold start) | **3.8× faster** |
| 1-edit apply (`1/504` dirty) | `10,120 ms` | `2,725 ms` | **3.7× faster** |
| 4-edit rollout plan (`ap-northeast-1/dev`, `4/504`) | `9,563 ms` (`504` refreshed) | `2,526 ms` (`4` refreshed) | **3.8× faster** |
| 4-edit rollout apply (`4/504` dirty) | `10,242 ms` | `2,643 ms` | **3.9× faster** |
| 4 concurrent global teams (4 regions, same state) | `3/3` concurrent teams **blocked** (`state lock`) | **All 4 succeeded in parallel** (`6,454 ms` combined) | **Zero lock waits** |

### 15,120-Resource Enterprise Scale (`./scripts/bench-25min-15k.sh` & `./scripts/bench-warm-daemon-15k.sh`)

Stack topology: **7 AWS regions** × **3 lifecycle environments** × **30 product teams** × **24 resources/stack** = **15,120 nodes**, **10,710 dependency edges** (~25 MB `.tfstate` v4 JSON).

| Workload (`15,120` resources, `10,710` edges) | OpenTofu v1.13 (measured) | `substate` (measured) | Notes |
|---|---|---|---|
| One-time `import-tfstate` migration (`15,120` res) | — | **`833 ms`** | Ingests ~25 MB `.tfstate` v4 into SQLite |
| Zero-change plan (`0/15,120` dirty) | **`306,314 ms` (`5m 06s`)** with `-refresh=false` (`0` AWS calls) | **`618 ms`** CLI / **`139 ms`** engine (`0` refreshed) | **495.7× faster** on local CPU/parse floor alone |
| 1-edit plan (`1/15,120` dirty, cold `tfshim`) | *(not run with live refresh locally)* | **`3,001 ms`** (`1` refreshed live) | Includes ~2.1 s cold AWS provider start |
| 1-edit apply (`1/15,120` dirty, cold `tfshim`) | *(not run with live refresh locally)* | **`3,203 ms`** | 1-node subgraph lease + WAL + live apply |
| 4-edit team rollout (`4/15,120` dirty, cold `tfshim`) | *(not run with live refresh locally)* | **`2,801 ms`** plan / **`3,066 ms`** apply | Only `4/15,120` refreshed & mutated |
| 4 concurrent global teams (4 regions, same DB) | *(monolithic state lock serializes runs)* | **`6,713 ms`** total | All 4 succeeded in parallel, `0` lock waits |
| Warm `tfshim --listen` daemon (`1/15,120` edit) | **`306,314 ms`** (`-refresh=false` floor) | **`613 ms`** plan (`162–168 ms` engine) / **`875 ms`** verified apply | Eliminates provider cold start (`~754 MB` combined RSS for `tfshim` + AWS provider; **500× faster** than OpenTofu `-refresh=false` floor) |

#### Why the Warm `tfshim --listen` Daemon Matters

In cold CLI mode, spawning `terraform-provider-aws v6.75.0` and completing the gRPC plugin handshake accounts for ~2.1–2.5 seconds of every 1-edit run. Keeping a bounded warm daemon (`SUBSTATE_MAX_OPEN_PROVIDERS=4 tfshim --listen /tmp/substate-tfshim.sock`) eliminates that cold start completely, bringing 15,120-node single-edit plans down to `613 ms` CLI (`162–168 ms` engine) and verified receipt-checked applies down to `875 ms` with `~754 MB` RSS.

---

## 2. Modeled Real-AWS Projections

> [!NOTE]
> The numbers in this section are **modeled estimates**, not live real-AWS wall-clock measurements. They project how the measured workloads above behave over WAN against live AWS endpoints where network RTT, remote state locks, and API throttling dominate refresh time.

### Modeling Assumptions

- **Read API multiplier**: ~2.5 AWS Read API calls per `ReadResource` (`~1,260` calls for 504 resources; `~37,800` calls for 15,120 resources).
- **Network latency**: ~110 ms average cross-region RTT across `eu-*`, `us-*`, and `ap-*` regions.
- **OpenTofu concurrency**: Default `-parallelism=10`, plus S3/DynamoDB remote state fetch and lock overhead (~2–3 s at 504 resources; ~30 MB remote `.tfstate` JSON at 15,120 resources).
- **Throttling backoffs**: Realistic IAM, SSM, EC2, Route 53, and KMS rate-limit backoffs (~5–15 s at 504 resources; effective ~10 resources/sec throughput at 15,120 resources, or ~5–7 res/s under heavy IAM/Route 53/KMS throttling).
- **Serialized lock contention**: For 4 concurrent teams sharing one monolithic state, OpenTofu serializes all 4 runs back-to-back (`~4×` single-run wall time), whereas `substate`'s subgraph leases execute disjoint teams concurrently.

### Projected Real-AWS Wall Time — 504 Resources (7 Regions × 3 Envs)

| Workload (504 resources — Modeled Real-AWS) | OpenTofu v1.13 (modeled) | `substate` (modeled) | Modeled Advantage |
|---|---|---|---|
| Zero-change plan (`0/504` dirty → `0` vs `~1,260` API calls) | `~20–35 s` | `~0.35 s` (`0` AWS calls) | **~60–100× faster** |
| 1-edit plan / apply (`1/504` dirty → `~3` vs `~1,260` calls) | `~20–38 s` | `~2.5–3.4 s` | **~8–12× faster** |
| 4-edit rollout plan / apply (`4/504` dirty → `~10` calls) | `~23–40 s` | `~2.8–3.6 s` | **~8–11× faster** |
| 4 concurrent global teams (serialized vs parallel) | `~90–150 s` (3 teams blocked) | `~6.5–8.0 s` (all 4 in parallel) | **~14–20× faster** |

### Projected Real-AWS Wall Time — 15,120 Resources (7 Regions × 3 Envs × 30 Teams)

At ~10 resources/sec effective refresh throughput (`15,120 / 10 ≈ 1,512 s ≈ 25.2 min`) plus ~5 minutes of local provider-plan CPU (already measured locally at `5m 06s` with `-refresh=false`), a full OpenTofu refresh across 15,120 resources projects to **~25–30 minutes** per plan (or equivalent wall time on ~7,500–10,000 resources under heavier IAM/Route 53/KMS throttling).

| Workload (`15,120` resources — Modeled Real-AWS) | OpenTofu v1.13 (modeled) | `substate` (measured local + WAN delta) | Modeled Advantage |
|---|---|---|---|
| 1-edit plan (`1/15,120` dirty, cold `tfshim`) | `~25 min` (`~37,800` API calls) | `~3.0–3.5 s` (`~3` API calls) | **~450–500× faster** |
| 1-edit apply (`1/15,120` dirty, cold `tfshim`) | `~25+ min` | `~3.2–3.8 s` | **~400–470× faster** |
| 4-edit team rollout (`4/15,120` dirty, cold `tfshim`) | `~25+ min` | `~3.0–4.0 s` | **~400–500× faster** |
| 4 concurrent global teams (same state) | `~100 min` serialized (3 teams blocked) | `~6.7–8.0 s` parallel (`0` lock waits) | **~750–900× faster** |
| 1-edit plan with warm `tfshim --listen` daemon | `~25 min` | `~0.6–1.0 s` | **~1,500–2,400× faster** |
