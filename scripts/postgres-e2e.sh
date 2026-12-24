#!/usr/bin/env bash
set -euo pipefail

# Live PostgreSQL 16 GraphStore E2E Verification Script
# Spins up an ephemeral `postgres:16-alpine` Docker container (SCRAM-SHA-256 auth),
# runs the pure-Zig PostgreSQL v3 integration tests (recursive CTE subgraph leases,
# concurrent disjoint locks, colliding lock rejection, Zombie Writer fencing-token
# rejection), and verifies full CLI workflows (`apply`, `plan --plan-out`,
# `apply --plan-in` valid & tamper-rejected, RBAC `--allow-prefix`, `--max-deletes`,
# warm `tfshim --listen`, parallel disjoint applies, and `destroy`).
#
# Cost: $0.00 (local Docker + testprovider).

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found on PATH." >&2; exit 1; }

REPO_ROOT="$(pwd)"
WORK_DIR="$(mktemp -d /tmp/substate-pg-e2e-XXXXXX)"
CONTAINER_NAME="substate-pg-e2e-$$"
PG_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
TLS_DIR="${WORK_DIR}/tls"
mkdir -p "$TLS_DIR"
openssl req -x509 -nodes -newkey rsa:2048 \
  -keyout "${TLS_DIR}/server.key" \
  -out "${TLS_DIR}/server.crt" \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -days 1 >/dev/null 2>&1
chmod 644 "${TLS_DIR}/server.crt" "${TLS_DIR}/server.key"
PG_URL="postgres://substate:substate-test-pw@127.0.0.1:${PG_PORT}/substate?sslmode=verify-full&sslrootcert=${TLS_DIR}/server.crt&pool_max=4"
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

PG_IMAGE="${SUBSTATE_PG_IMAGE:-mirror.gcr.io/library/postgres:16-alpine}"
echo "=== 1. Starting ephemeral PostgreSQL 16 (TLS + SCRAM-SHA-256) on 127.0.0.1:${PG_PORT} ==="
docker run -d --rm \
  --name "$CONTAINER_NAME" \
  -p "127.0.0.1:${PG_PORT}:5432" \
  -v "${TLS_DIR}:/tls:ro" \
  -e POSTGRES_USER=substate \
  -e POSTGRES_PASSWORD=substate-test-pw \
  -e POSTGRES_DB=substate \
  -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256" \
  --entrypoint sh \
  "$PG_IMAGE" \
  -c 'mkdir -p /tmp/pg_ssl && cp /tls/server.crt /tls/server.key /tmp/pg_ssl/ && chown postgres:postgres /tmp/pg_ssl/server.crt /tmp/pg_ssl/server.key && chmod 600 /tmp/pg_ssl/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pg_ssl/server.crt -c ssl_key_file=/tmp/pg_ssl/server.key' >/dev/null

for _ in $(seq 1 40); do
  if docker exec "$CONTAINER_NAME" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
docker exec "$CONTAINER_NAME" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null
echo "PostgreSQL 16 ready (TLS + SCRAM-SHA-256)."

echo "=== 2. Running libpq PostgresStore integration tests (TLS verify-full, pool_max=4, CTE locks, Zombie Writer) ==="
zig build test "-Dpg-url=${PG_URL}" --summary all

echo "=== 3. Starting warm tfshim Unix-socket daemon (SUBSTATE_MAX_OPEN_PROVIDERS=4) ==="
SUBSTATE_MAX_OPEN_PROVIDERS=4 "${REPO_ROOT}/zig-out/bin/tfshim" --listen "$SOCK_PATH" > "${WORK_DIR}/tfshim.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 40); do
  [[ -S "$SOCK_PATH" ]] && break
  sleep 0.1
done
[[ -S "$SOCK_PATH" ]]

# Clear tables after Zig integration test before CLI workflow.
docker exec "$CONTAINER_NAME" psql -U substate -d substate -c "TRUNCATE nodes, edges, wal_intents, leases, idempotency_keys, observer_heartbeats, reconcile_pauses, node_external_ids;" >/dev/null

SUBSTATE="${REPO_ROOT}/zig-out/bin/substate"
TESTPROV="${REPO_ROOT}/zig-out/bin/testprovider"

cat > "${WORK_DIR}/ir-v1.json" <<EOF
{
  "ir_version": 1,
  "providers": {
    "aws:111122223333": {
      "binary": "${TESTPROV}",
      "args": ["-protocol", "5"],
      "config": { "region": "eu-north-1", "account_id": "111122223333", "state_file": "${CLOUD_FILE}" }
    },
    "aws:222233334444": {
      "binary": "${TESTPROV}",
      "args": ["-protocol", "6"],
      "config": { "region": "us-east-1", "account_id": "222233334444", "state_file": "${CLOUD_FILE}" }
    }
  },
  "nodes": [
    {
      "id": "team-a/vpc", "account_id": "111122223333", "region": "eu-north-1",
      "type": "aws_vpc", "config": { "cidr_block": "10.10.0.0/16", "tags": { "team": "a" } }
    },
    {
      "id": "team-a/subnet", "account_id": "111122223333", "region": "eu-north-1",
      "type": "aws_subnet",
      "config": { "vpc_id": { "\$ref": "team-a/vpc", "attr": "id" }, "cidr_block": "10.10.1.0/24" }
    },
    {
      "id": "team-b/vpc", "account_id": "222233334444", "region": "us-east-1",
      "type": "aws_vpc", "config": { "cidr_block": "10.20.0.0/16", "tags": { "team": "b" } }
    },
    {
      "id": "team-b/subnet", "account_id": "222233334444", "region": "us-east-1",
      "type": "aws_subnet",
      "config": { "vpc_id": { "\$ref": "team-b/vpc", "attr": "id" }, "cidr_block": "10.20.1.0/24" }
    }
  ]
}
EOF

echo "=== 4. Testing RBAC --allow-prefix rejection + SHA-256 plan receipt (--plan-out -> --plan-in) on Postgres ==="
if "$SUBSTATE" plan --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --allow-prefix "team-a/" "${WORK_DIR}/ir-v1.json" >/dev/null 2>&1; then
  echo "ERROR: expected --allow-prefix team-a/ to reject team-b/ mutations!" >&2
  exit 1
fi
echo "OK: --allow-prefix team-a/ blocked out-of-scope team-b/ mutations."

RECEIPT="${WORK_DIR}/v1.plan.json"
"$SUBSTATE" plan --db "$PG_URL" --tfshim-socket "$SOCK_PATH" \
  --allow-prefix "team-a/" --allow-prefix "team-b/" \
  --max-mutations 4 --max-deletes 0 --max-replaces 0 \
  --plan-out "$RECEIPT" \
  "${WORK_DIR}/ir-v1.json"
grep -q '"plan_sha256"' "$RECEIPT"

# Verify tampered receipt is REJECTED before mutating!
sed 's/"plan_sha256":"[^"]*"/"plan_sha256":"0000000000000000000000000000000000000000000000000000000000000000"/' "$RECEIPT" > "${WORK_DIR}/tampered.plan.json"
if "$SUBSTATE" apply --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --plan-in "${WORK_DIR}/tampered.plan.json" "${WORK_DIR}/ir-v1.json" >/dev/null 2>&1; then
  echo "ERROR: expected tampered --plan-in receipt to fail with PlanDigestMismatch!" >&2
  exit 1
fi
echo "OK: tampered --plan-in receipt rejected before mutation."

# Valid receipt applies cleanly!
"$SUBSTATE" apply --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --plan-in "$RECEIPT" "${WORK_DIR}/ir-v1.json"
"$SUBSTATE" status --db "$PG_URL"

# Zero-diff plan (default live-refresh without observer refreshes all 4; --no-refresh hits 0-refreshed fast-path)
PLAN_LIVE="$("$SUBSTATE" plan --db "$PG_URL" --tfshim-socket "$SOCK_PATH" "${WORK_DIR}/ir-v1.json")"
echo "$PLAN_LIVE"
grep -q "0 mutations, 0 drifted, 4 refreshed" <<<"$PLAN_LIVE"

PLAN_ZERO="$("$SUBSTATE" plan --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --no-refresh "${WORK_DIR}/ir-v1.json")"
echo "$PLAN_ZERO"
grep -q "0 mutations, 0 drifted, 0 refreshed" <<<"$PLAN_ZERO"

echo "=== 5. Testing parallel concurrent disjoint team applies against PostgreSQL SERIALIZABLE leases ==="
sed 's/"team": "a"/"team": "a-v2"/' "${WORK_DIR}/ir-v1.json" > "${WORK_DIR}/ir-team-a.json"
sed 's/"team": "b"/"team": "b-v2"/' "${WORK_DIR}/ir-v1.json" > "${WORK_DIR}/ir-team-b.json"

"$SUBSTATE" apply --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --allow-prefix "team-a/" --run-id "pg-parallel-a" "${WORK_DIR}/ir-team-a.json" > "${WORK_DIR}/out-a.log" 2>&1 &
PID_A=$!
"$SUBSTATE" apply --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --allow-prefix "team-b/" --run-id "pg-parallel-b" "${WORK_DIR}/ir-team-b.json" > "${WORK_DIR}/out-b.log" 2>&1 &
PID_B=$!
RC_A=0
RC_B=0
wait "$PID_A" || RC_A=$?
wait "$PID_B" || RC_B=$?
echo "--- out-a.log (rc=${RC_A}) ---"
cat "${WORK_DIR}/out-a.log"
echo "--- out-b.log (rc=${RC_B}) ---"
cat "${WORK_DIR}/out-b.log"
[[ "$RC_A" -eq 0 && "$RC_B" -eq 0 ]]
grep -q "updated=1" "${WORK_DIR}/out-a.log"
grep -q "updated=1" "${WORK_DIR}/out-b.log"

echo "=== 6. Testing --max-deletes 0 guardrail and full destroy on PostgreSQL ==="
if "$SUBSTATE" destroy --db "$PG_URL" --tfshim-socket "$SOCK_PATH" --max-deletes 0 "${WORK_DIR}/ir-v1.json" >/dev/null 2>&1; then
  echo "ERROR: expected --max-deletes 0 to block destroy!" >&2
  exit 1
fi
echo "OK: --max-deletes 0 blocked destructive run."

"$SUBSTATE" destroy --db "$PG_URL" --tfshim-socket "$SOCK_PATH" "${WORK_DIR}/ir-v1.json"

echo "=== PostgreSQL 16 GraphStore E2E PASSED (100% clean) ==="
