#!/usr/bin/env bash
set -euo pipefail

# Live Resilience E2E Verification Script
# Tests the high-value production resilience primitives against SQLite, a single boring
# PostgreSQL 16 (SCRAM-SHA-256) Docker instance, and a warm `tfshim --listen` daemon:
#   1. Stripe     : Idempotency keys (exact replay + conflict rejection)
#   2. Cloudflare : Staged `by-env` rollout (dev->staging->prod) + shrinking-graph guardrail
#   3. Netflix    : Chaos Monkey deterministic transient RPC faults + exponential-backoff self-healing
#   4. Migration  : One-shot SQLite -> PostgreSQL 16 `substate migrate` with SHA-256 parity check
#
# Cost: $0.00 (local Docker + testprovider).

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found on PATH." >&2; exit 1; }

REPO_ROOT="$(pwd)"
WORK_DIR="$(mktemp -d /tmp/substate-resilience-e2e-XXXXXX)"
CONTAINER_NAME="substate-pg-resilience-$$"
PG_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
PG_URL="postgres://substate:substate-pw@127.0.0.1:${PG_PORT}/substate"
SQLITE_DB="${WORK_DIR}/primary.db"
SOCK_PATH="${WORK_DIR}/tfshim.sock"
CLOUD_FILE="${WORK_DIR}/cloud.json"
DAEMON_PID=""

cleanup() {
  local rc=$?
  echo "--- Cleanup: stopping tfshim daemon, removing Postgres container & temp dir ---"
  if [[ -n "$DAEMON_PID" ]] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

echo "=== 0. Building binaries & starting single PostgreSQL 16 (SCRAM-SHA-256) + warm tfshim ==="
zig build
SUBSTATE="${REPO_ROOT}/zig-out/bin/substate"
TESTPROV="${REPO_ROOT}/zig-out/bin/testprovider"

PG_IMAGE="${SUBSTATE_PG_IMAGE:-mirror.gcr.io/library/postgres:16-alpine}"
docker run -d --rm \
  --name "$CONTAINER_NAME" \
  -p "127.0.0.1:${PG_PORT}:5432" \
  -e POSTGRES_USER=substate \
  -e POSTGRES_PASSWORD=substate-pw \
  -e POSTGRES_DB=substate \
  -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256" \
  "$PG_IMAGE" >/dev/null

for _ in $(seq 1 40); do
  if docker exec "$CONTAINER_NAME" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
docker exec "$CONTAINER_NAME" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null
echo "PostgreSQL 16 ready (port ${PG_PORT})."

SUBSTATE_MAX_OPEN_PROVIDERS=4 "${REPO_ROOT}/zig-out/bin/tfshim" --listen "$SOCK_PATH" > "${WORK_DIR}/tfshim.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 40); do
  [[ -S "$SOCK_PATH" ]] && break
  sleep 0.1
done
[[ -S "$SOCK_PATH" ]]

cat > "${WORK_DIR}/ir-v1.json" <<EOF
{
  "ir_version": 1,
  "providers": {
    "aws:acct1": {
      "binary": "${TESTPROV}",
      "args": ["-protocol", "5"],
      "config": { "region": "eu-north-1", "account_id": "111122223333", "state_file": "${CLOUD_FILE}" }
    },
    "aws:acct2": {
      "binary": "${TESTPROV}",
      "args": ["-protocol", "6"],
      "config": { "region": "us-east-1", "account_id": "222233334444", "state_file": "${CLOUD_FILE}" }
    },
    "aws:acct3": {
      "binary": "${TESTPROV}",
      "args": ["-protocol", "6"],
      "config": { "region": "ap-southeast-1", "account_id": "333344445555", "state_file": "${CLOUD_FILE}" }
    }
  },
  "nodes": [
    { "id": "dev/vpc", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:acct1", "type": "aws_vpc", "config": { "cidr_block": "10.1.0.0/16", "tags": { "ver": "v1" } } },
    { "id": "dev/sub", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:acct1", "type": "aws_subnet", "config": { "vpc_id": { "\$ref": "dev/vpc", "attr": "id" }, "cidr_block": "10.1.1.0/24" } },
    { "id": "staging/vpc", "account_id": "222233334444", "region": "us-east-1", "provider_key": "aws:acct2", "type": "aws_vpc", "config": { "cidr_block": "10.2.0.0/16", "tags": { "ver": "v1" } } },
    { "id": "staging/sub", "account_id": "222233334444", "region": "us-east-1", "provider_key": "aws:acct2", "type": "aws_subnet", "config": { "vpc_id": { "\$ref": "staging/vpc", "attr": "id" }, "cidr_block": "10.2.1.0/24" } },
    { "id": "prod/vpc", "account_id": "333344445555", "region": "ap-southeast-1", "provider_key": "aws:acct3", "type": "aws_vpc", "config": { "cidr_block": "10.3.0.0/16", "tags": { "ver": "v1" } } },
    { "id": "prod/sub", "account_id": "333344445555", "region": "ap-southeast-1", "provider_key": "aws:acct3", "type": "aws_subnet", "config": { "vpc_id": { "\$ref": "prod/vpc", "attr": "id" }, "cidr_block": "10.3.1.0/24" } }
  ]
}
EOF

echo "=== 1. [Stripe + Cloudflare] Staged by-env rollout (dev->staging->prod) + Idempotency Key Replay & Conflict ==="
OUT1="$("$SUBSTATE" apply --db "$SQLITE_DB" --tfshim-socket "$SOCK_PATH" --rollout by-env --idempotency-key "rel-2026-001" "${WORK_DIR}/ir-v1.json")"
echo "$OUT1"
grep -q "created=6" <<<"$OUT1"
grep -q "waves_completed=3/3" <<<"$OUT1"

OUT_REPLAY="$("$SUBSTATE" apply --db "$SQLITE_DB" --tfshim-socket "$SOCK_PATH" --rollout by-env --idempotency-key "rel-2026-001" "${WORK_DIR}/ir-v1.json")"
echo "$OUT_REPLAY"
grep -q "IDEMPOTENT REPLAY" <<<"$OUT_REPLAY"

sed 's/"ver": "v1"/"ver": "v2"/' "${WORK_DIR}/ir-v1.json" > "${WORK_DIR}/ir-v2.json"
if "$SUBSTATE" apply --db "$SQLITE_DB" --tfshim-socket "$SOCK_PATH" --rollout by-env --idempotency-key "rel-2026-001" "${WORK_DIR}/ir-v2.json" >/dev/null 2>&1; then
  echo "ERROR: expected IdempotencyKeyConflict when reusing key with mutated IR!" >&2
  exit 1
fi
echo "OK: Stripe idempotency key rejected altered IR (IdempotencyKeyConflict)."

echo "=== 2. [Cloudflare] Catastrophic Shrinking-Graph Guardrail (0-row IR bug protection) ==="
cat > "${WORK_DIR}/ir-empty.json" <<EOF
{"ir_version":1,"providers":{"aws:acct1":{"binary":"${TESTPROV}","args":["-protocol","5"],"config":{"region":"eu-north-1","account_id":"111122223333","state_file":"${CLOUD_FILE}"}}},"nodes":[]}
EOF
if "$SUBSTATE" plan --db "$SQLITE_DB" --tfshim-socket "$SOCK_PATH" --max-delete-ratio 20 "${WORK_DIR}/ir-empty.json" >/dev/null 2>&1; then
  echo "ERROR: expected --max-delete-ratio 20 to block 100% fleet wipe!" >&2
  exit 1
fi
echo "OK: --max-delete-ratio 20 blocked catastrophic empty-IR fleet wipe."

echo "=== 3. [Netflix Chaos Monkey] 65% Transient RPC Fault Injection + Exponential-Backoff Self-Healing ==="
OUT_CHAOS="$("$SUBSTATE" apply --db "$SQLITE_DB" --tfshim-socket "$SOCK_PATH" --rollout by-region --chaos-seed 424242 --chaos-rpc-fail-rate 65 --chaos-latency-ms 5 --max-retries 12 "${WORK_DIR}/ir-v2.json")"
echo "$OUT_CHAOS"
grep -q "updated=3" <<<"$OUT_CHAOS"
grep -q "Chaos Monkey" <<<"$OUT_CHAOS"
if grep -q "injected_rpc_failures=0" <<<"$OUT_CHAOS"; then
  echo "ERROR: expected Chaos Monkey to inject >=1 transient RPC failure!" >&2
  exit 1
fi

echo "=== 4. [SQLite -> Boring Single PostgreSQL 16] One-shot migrate + bit-for-bit SHA-256 parity + migrated replay + export-tfstate ==="
MIG_OUT="$("$SUBSTATE" migrate --from "$SQLITE_DB" --to "$PG_URL")"
echo "$MIG_OUT"
grep -q "IN_SYNC" <<<"$MIG_OUT"
grep -q "idempotency_keys=1" <<<"$MIG_OUT"

"$SUBSTATE" migrate verify --from "$SQLITE_DB" --to "$PG_URL"

# Verify Stripe idempotency replay survives SQLite -> Postgres migration (R-11)!
PG_REPLAY="$("$SUBSTATE" apply --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --rollout by-env --idempotency-key "rel-2026-001" --metrics-out "${WORK_DIR}/sli.jsonl" "${WORK_DIR}/ir-v1.json")"
echo "$PG_REPLAY"
grep -q "IDEMPOTENT REPLAY" <<<"$PG_REPLAY"
grep -q '"replayed":true' "${WORK_DIR}/sli.jsonl"

# Verify export-tfstate rollback escape hatch round-trips cleanly (R-12)!
"$SUBSTATE" export-tfstate --db "$PG_URL" --out "${WORK_DIR}/rollback.tfstate"
"$SUBSTATE" import-tfstate --db "${WORK_DIR}/rollback.db" "${WORK_DIR}/rollback.tfstate"
ROLLBACK_STATUS="$("$SUBSTATE" status --db "${WORK_DIR}/rollback.db")"
grep -q "6 nodes" <<<"$ROLLBACK_STATUS"

PLAN_PG="$("$SUBSTATE" plan --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --no-refresh --metrics-out "${WORK_DIR}/plan.prom" "${WORK_DIR}/ir-v2.json")"
echo "$PLAN_PG"
grep -q "6 nodes, 0 mutations, 0 drifted, 0 refreshed" <<<"$PLAN_PG"
grep -q 'substate_run_success{command="plan",outcome="success"} 1' "${WORK_DIR}/plan.prom"

"$SUBSTATE" destroy --db "$PG_URL" --tfshim-socket "$SOCK_PATH" "${WORK_DIR}/ir-v2.json"

echo "=== RESILIENCE E2E PASSED (100% clean) ==="
