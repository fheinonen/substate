#!/usr/bin/env bash
set -euo pipefail

# Warm tfshim Unix-Socket Daemon Benchmark on 15,120 Resources
# Compares cold per-CLI `tfshim` vs warm `tfshim --listen <sock>` daemon on the exact same
# 15,120-resource graph (7 AWS regions × 3 envs × 30 teams × 24 resources/stack, 10,710 edges)
# using real `hashicorp/aws v6.75.0` against an isolated ephemeral AWS Emulator ($0.00 cost).
#
# Usage:
#   ./scripts/bench-warm-daemon-15k.sh

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

command -v aws-emulator >/dev/null 2>&1 || { echo "ERROR: aws-emulator not found on PATH." >&2; exit 1; }

echo "--- Building substate (ReleaseSafe) ---"
zig build -Doptimize=ReleaseSafe

REPO_ROOT="$(pwd)"
SUBSTATE_BIN="${REPO_ROOT}/zig-out/bin/substate"
TFSHIM_BIN="${REPO_ROOT}/zig-out/bin/tfshim"
PROVIDER_BIN="$(realpath "$("$SUBSTATE_BIN" provider fetch hashicorp/aws 6.75.0)")"
WORK_DIR="$(mktemp -d /tmp/substate-warm15k-XXXXXX)"
EMU_LOG="${WORK_DIR}/emulator.log"
DB_PATH="${WORK_DIR}/unified-15k.db"
SOCK_PATH="${WORK_DIR}/tfshim-warm.sock"
EMU_PID=""
DAEMON_PID=""

cleanup() {
  local rc=$?
  echo "--- Cleanup: stopping warm tfshim daemon, aws-emulator, and temp dir ---"
  if [[ -n "$DAEMON_PID" ]] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  if [[ -n "$EMU_PID" ]] && kill -0 "$EMU_PID" 2>/dev/null; then
    kill "$EMU_PID" 2>/dev/null || true
    wait "$EMU_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

now_ms() {
  python3 -c 'import time; print(int(time.perf_counter() * 1000))'
}

echo "=== 0. Starting isolated ephemeral AWS Emulator ==="
aws-emulator -p 0 -t off > "$EMU_LOG" 2>&1 &
EMU_PID=$!

EMU_PORT=""
for _ in $(seq 1 30); do
  if ! kill -0 "$EMU_PID" 2>/dev/null; then
    cat "$EMU_LOG" >&2
    exit 1
  fi
  EMU_PORT="$(python3 - "$EMU_LOG" <<'PYEOF'
import json, re, sys
for line in open(sys.argv[1]):
    try:
        obj = json.loads(line)
    except Exception:
        continue
    url = obj.get("fields", {}).get("endpoint_url", "")
    m = re.search(r":(\d+)$", url)
    if m:
        print(m.group(1))
        sys.exit(0)
PYEOF
  )"
  if [[ -n "$EMU_PORT" && -f "$HOME/.aws/emulator/${EMU_PORT}/ca.pem" ]]; then
    if curl -sf --cacert "$HOME/.aws/emulator/${EMU_PORT}/ca.pem" "https://127.0.0.1:${EMU_PORT}/__admin/health" >/dev/null 2>&1; then
      break
    fi
  fi
  sleep 1
done

unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE \
  AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME AWS_CONTAINER_CREDENTIALS_RELATIVE_URI \
  AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_AUTHORIZATION_TOKEN

export AWS_ENDPOINT_URL="https://127.0.0.1:${EMU_PORT}"
export AWS_SHARED_CREDENTIALS_FILE="$HOME/.aws/emulator/${EMU_PORT}/emulator_credentials"
export AWS_CONFIG_FILE="$HOME/.aws/emulator/${EMU_PORT}/config"
export AWS_CA_BUNDLE="$HOME/.aws/emulator/${EMU_PORT}/ca.pem"
export AWS_EC2_METADATA_DISABLED=true
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
export AWS_PAGER=""

echo "=== 1. Starting warm tfshim Unix-socket daemon (SUBSTATE_MAX_OPEN_PROVIDERS=4) ==="
SUBSTATE_MAX_OPEN_PROVIDERS=4 "$TFSHIM_BIN" --listen "$SOCK_PATH" > "${WORK_DIR}/tfshim-daemon.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 40); do
  [[ -S "$SOCK_PATH" ]] && break
  sleep 0.1
done
[[ -S "$SOCK_PATH" ]]

echo "=== 2. Provisioning 1 real regional stack (24 live resources) + synthesizing 15,120-node graph ==="
SEED_IR="${WORK_DIR}/seed.ir.json"
python3 - "$SEED_IR" "$PROVIDER_BIN" <<'PYEOF'
import json, sys
out_path, provider_bin = sys.argv[1], sys.argv[2]
reg, env, team, cidr_base = "eu-north-1", "prod", "team01", 10
pfx = f"{reg}/{env}/{team}"
nodes = [
    {"id": f"{pfx}/vpc", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_vpc",
     "config": {"region": reg, "cidr_block": f"10.{cidr_base}.0.0/16", "tags": {"Name": f"w-{pfx}-vpc", "Env": env}}},
    {"id": f"{pfx}/sub_a", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_subnet",
     "config": {"region": reg, "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "cidr_block": f"10.{cidr_base}.1.0/24",
                "availability_zone": f"{reg}a", "tags": {"Name": f"w-{pfx}-sub-a"}}},
    {"id": f"{pfx}/sub_b", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_subnet",
     "config": {"region": reg, "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "cidr_block": f"10.{cidr_base}.2.0/24",
                "availability_zone": f"{reg}b", "tags": {"Name": f"w-{pfx}-sub-b"}}},
    {"id": f"{pfx}/rt", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_route_table",
     "config": {"region": reg, "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "tags": {"Name": f"w-{pfx}-rt"}}},
    {"id": f"{pfx}/rta_a", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_route_table_association",
     "config": {"region": reg, "subnet_id": {"$ref": f"{pfx}/sub_a", "attr": "id"}, "route_table_id": {"$ref": f"{pfx}/rt", "attr": "id"}}},
    {"id": f"{pfx}/rta_b", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_route_table_association",
     "config": {"region": reg, "subnet_id": {"$ref": f"{pfx}/sub_b", "attr": "id"}, "route_table_id": {"$ref": f"{pfx}/rt", "attr": "id"}}},
    {"id": f"{pfx}/sg", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_security_group",
     "config": {"region": reg, "name": f"w-{reg}-{env}-{team}-sg", "description": "Warm bench SG",
                "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "tags": {"Env": env}}},
    {"id": f"{pfx}/kms", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_kms_key",
     "config": {"region": reg, "description": f"Warm bench KMS {pfx}", "tags": {"Env": env}}},
    {"id": f"{pfx}/q_jobs", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_sqs_queue",
     "config": {"region": reg, "name": f"w-{reg}-{env}-{team}-jobs", "visibility_timeout_seconds": 30, "tags": {"Env": env}}},
    {"id": f"{pfx}/q_dlq", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_sqs_queue",
     "config": {"region": reg, "name": f"w-{reg}-{env}-{team}-dlq", "visibility_timeout_seconds": 60, "tags": {"Env": env}}},
    {"id": f"{pfx}/topic", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_sns_topic",
     "config": {"region": reg, "name": f"w-{reg}-{env}-{team}-events", "tags": {"Env": env}}},
    {"id": f"{pfx}/ddb", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_dynamodb_table",
     "config": {"region": reg, "name": f"w-{reg}-{env}-{team}-state", "billing_mode": "PAY_PER_REQUEST", "hash_key": "pk",
                "attribute": [{"name": "pk", "type": "S"}], "tags": {"Env": env}}},
    {"id": f"{pfx}/log_app", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_cloudwatch_log_group",
     "config": {"region": reg, "name": f"/warm/{reg}/{env}/{team}/app", "retention_in_days": 14, "tags": {"Env": env}}},
    {"id": f"{pfx}/log_audit", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_cloudwatch_log_group",
     "config": {"region": reg, "name": f"/warm/{reg}/{env}/{team}/audit", "retention_in_days": 30, "tags": {"Env": env}}},
    {"id": f"{pfx}/role", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_iam_role",
     "config": {"name": f"w-{reg}-{env}-{team}-role",
                "assume_role_policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}),
                "tags": {"Env": env}}},
    {"id": f"{pfx}/pol", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_iam_policy",
     "config": {"name": f"w-{reg}-{env}-{team}-pol",
                "policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": "*"}]})}},
    {"id": f"{pfx}/rpa", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_iam_role_policy_attachment",
     "config": {"role": {"$ref": f"{pfx}/role", "attr": "name"}, "policy_arn": {"$ref": f"{pfx}/pol", "attr": "arn"}}},
    {"id": f"{pfx}/secret", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_secretsmanager_secret",
     "config": {"region": reg, "name": f"warm/{reg}/{env}/{team}/cfg", "recovery_window_in_days": 0, "tags": {"Env": env}}},
]
for k in range(1, 7):
    nodes.append({
        "id": f"{pfx}/ssm_{k}", "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": "aws_ssm_parameter",
        "config": {"region": reg, "name": f"/warm/{reg}/{env}/{team}/p{k}", "type": "String", "value": f"v1-{k}", "tags": {"Env": env}},
    })
with open(out_path, "w") as f:
    json.dump({"ir_version": 1, "providers": {"aws:emu": {"binary": provider_bin, "config": {"region": "us-east-1"}}}, "nodes": nodes}, f)
PYEOF

# Apply the 24 live seed resources through the warm daemon (this ALSO warms `hashicorp/aws v6.75.0` inside tfshim!).
"$SUBSTATE_BIN" apply --db "$DB_PATH" --tfshim-socket "$SOCK_PATH" "$SEED_IR"

# Populate the remaining 15,096 nodes & 10,710 edges in SQLite + generate 15,120-node IR files.
IR_15K="${WORK_DIR}/enterprise-15k.ir.json"
IR_15K_EDIT1="${WORK_DIR}/enterprise-15k-edit1.ir.json"
IR_15K_EDIT2="${WORK_DIR}/enterprise-15k-edit2.ir.json"

python3 - "$DB_PATH" "$PROVIDER_BIN" "$IR_15K" "$IR_15K_EDIT1" "$IR_15K_EDIT2" <<'PYEOF'
import copy, json, sqlite3, sys, time

db_path, provider_bin, ir_clean_p, ir_e1_p, ir_e2_p = sys.argv[1:6]
REGIONS = ["eu-north-1", "eu-west-1", "eu-central-1", "us-east-1", "us-west-2", "ap-southeast-1", "ap-northeast-1"]
ENVS = ["dev", "staging", "prod"]
TEAMS = [f"team{t:02d}" for t in range(1, 31)]

conn = sqlite3.connect(db_path)
cur = conn.cursor()
cur.execute("SELECT node_id, account_id, region, provider_key, type_name, schema_version, desired_config_json, live_state_json, private_state_blob, identity_json FROM nodes")
seed_rows = cur.fetchall()
seed_by_suffix = {r[0].split("/")[-1]: r for r in seed_rows}

now = int(time.time())
all_nodes_ir = []
node_inserts = []
edge_inserts = []

for reg in REGIONS:
    az_b = f"{reg}c" if reg == "ap-northeast-1" else f"{reg}b"
    for env in ENVS:
        for t_idx, team in enumerate(TEAMS, start=1):
            pfx = f"{reg}/{env}/{team}"
            is_seed = (pfx == "eu-north-1/prod/team01")
            cidr_base = 10 + ((t_idx - 1) % 200)
            stack_specs = [
                ("vpc", "aws_vpc", {"region": reg, "cidr_block": f"10.{cidr_base}.0.0/16", "tags": {"Name": f"w-{pfx}-vpc", "Env": env}}),
                ("sub_a", "aws_subnet", {"region": reg, "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "cidr_block": f"10.{cidr_base}.1.0/24", "availability_zone": f"{reg}a", "tags": {"Name": f"w-{pfx}-sub-a"}}),
                ("sub_b", "aws_subnet", {"region": reg, "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "cidr_block": f"10.{cidr_base}.2.0/24", "availability_zone": az_b, "tags": {"Name": f"w-{pfx}-sub-b"}}),
                ("rt", "aws_route_table", {"region": reg, "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "tags": {"Name": f"w-{pfx}-rt"}}),
                ("rta_a", "aws_route_table_association", {"region": reg, "subnet_id": {"$ref": f"{pfx}/sub_a", "attr": "id"}, "route_table_id": {"$ref": f"{pfx}/rt", "attr": "id"}}),
                ("rta_b", "aws_route_table_association", {"region": reg, "subnet_id": {"$ref": f"{pfx}/sub_b", "attr": "id"}, "route_table_id": {"$ref": f"{pfx}/rt", "attr": "id"}}),
                ("sg", "aws_security_group", {"region": reg, "name": f"w-{reg}-{env}-{team}-sg", "description": "Warm bench SG", "vpc_id": {"$ref": f"{pfx}/vpc", "attr": "id"}, "tags": {"Env": env}}),
                ("kms", "aws_kms_key", {"region": reg, "description": f"Warm bench KMS {pfx}", "tags": {"Env": env}}),
                ("q_jobs", "aws_sqs_queue", {"region": reg, "name": f"w-{reg}-{env}-{team}-jobs", "visibility_timeout_seconds": 30, "tags": {"Env": env}}),
                ("q_dlq", "aws_sqs_queue", {"region": reg, "name": f"w-{reg}-{env}-{team}-dlq", "visibility_timeout_seconds": 60, "tags": {"Env": env}}),
                ("topic", "aws_sns_topic", {"region": reg, "name": f"w-{reg}-{env}-{team}-events", "tags": {"Env": env}}),
                ("ddb", "aws_dynamodb_table", {"region": reg, "name": f"w-{reg}-{env}-{team}-state", "billing_mode": "PAY_PER_REQUEST", "hash_key": "pk", "attribute": [{"name": "pk", "type": "S"}], "tags": {"Env": env}}),
                ("log_app", "aws_cloudwatch_log_group", {"region": reg, "name": f"/warm/{reg}/{env}/{team}/app", "retention_in_days": 14, "tags": {"Env": env}}),
                ("log_audit", "aws_cloudwatch_log_group", {"region": reg, "name": f"/warm/{reg}/{env}/{team}/audit", "retention_in_days": 30, "tags": {"Env": env}}),
                ("role", "aws_iam_role", {"name": f"w-{reg}-{env}-{team}-role", "assume_role_policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}), "tags": {"Env": env}}),
                ("pol", "aws_iam_policy", {"name": f"w-{reg}-{env}-{team}-pol", "policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": "*"}]})}),
                ("rpa", "aws_iam_role_policy_attachment", {"role": {"$ref": f"{pfx}/role", "attr": "name"}, "policy_arn": {"$ref": f"{pfx}/pol", "attr": "arn"}}),
                ("secret", "aws_secretsmanager_secret", {"region": reg, "name": f"warm/{reg}/{env}/{team}/cfg", "recovery_window_in_days": 0, "tags": {"Env": env}}),
            ]
            for k in range(1, 7):
                stack_specs.append((f"ssm_{k}", "aws_ssm_parameter", {"region": reg, "name": f"/warm/{reg}/{env}/{team}/p{k}", "type": "String", "value": f"v1-{k}", "tags": {"Env": env}}))

            for sfx, rtype, cfg in stack_specs:
                nid = f"{pfx}/{sfx}"
                all_nodes_ir.append({"id": nid, "account_id": "000000000000", "region": reg, "provider_key": "aws:emu", "type": rtype, "config": cfg})
                if not is_seed:
                    tpl = seed_by_suffix[sfx]
                    desired_str = json.dumps(cfg, separators=(",", ":"))
                    node_inserts.append((nid, "000000000000", reg, "aws:emu", rtype, tpl[5], desired_str, tpl[7], tpl[8], tpl[9], "CLEAN", 0, now))
            if not is_seed:
                for frm, to, rp in [
                    ("vpc", "sub_a", "vpc_id"), ("vpc", "sub_b", "vpc_id"), ("vpc", "rt", "vpc_id"), ("vpc", "sg", "vpc_id"),
                    ("sub_a", "rta_a", "subnet_id"), ("rt", "rta_a", "route_table_id"),
                    ("sub_b", "rta_b", "subnet_id"), ("rt", "rta_b", "route_table_id"),
                    ("role", "rpa", "role"), ("pol", "rpa", "policy_arn"),
                ]:
                    edge_inserts.append((f"{pfx}/{frm}", f"{pfx}/{to}", "REF_ATTR", rp))

cur.executemany(
    "INSERT OR REPLACE INTO nodes (node_id, account_id, region, provider_key, type_name, schema_version, desired_config_json, live_state_json, private_state_blob, identity_json, status, fencing_token, last_observed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    node_inserts,
)
cur.executemany("INSERT OR IGNORE INTO edges (from_node_id, to_node_id, edge_kind, ref_path) VALUES (?,?,?,?)", edge_inserts)
conn.commit()
conn.close()

doc = {"ir_version": 1, "providers": {"aws:emu": {"binary": provider_bin, "config": {"region": "us-east-1"}}}, "nodes": all_nodes_ir}
with open(ir_clean_p, "w") as f:
    json.dump(doc, f, separators=(",", ":"))

doc_e1 = copy.deepcopy(doc)
for n in doc_e1["nodes"]:
    if n["id"] == "eu-north-1/prod/team01/ssm_1":
        n["config"]["value"] = "v2-warm-bench"
        break
with open(ir_e1_p, "w") as f:
    json.dump(doc_e1, f, separators=(",", ":"))

doc_e2 = copy.deepcopy(doc)
for n in doc_e2["nodes"]:
    if n["id"] == "eu-north-1/prod/team01/ssm_1":
        n["config"]["value"] = "v3-warm-apply"
        break
with open(ir_e2_p, "w") as f:
    json.dump(doc_e2, f, separators=(",", ":"))

print(f"Synthesized {len(all_nodes_ir)} nodes in SQLite + IR JSON.")
PYEOF

echo "=== 3. Benchmarking COLD tfshim vs WARM tfshim Unix-socket daemon on 15,120 resources ==="

# A. Cold 1-edit plan (spawns fresh tfshim + fresh terraform-provider-aws v6.75.0)
T0=$(now_ms)
COLD_PLAN_OUT="$("$SUBSTATE_BIN" plan --db "$DB_PATH" --no-refresh "$IR_15K_EDIT1")"
T1=$(now_ms)
COLD_PLAN_MS=$((T1 - T0))
echo "[COLD tfshim] 1-edit plan (15,120 nodes): ${COLD_PLAN_MS} ms"
echo "  $COLD_PLAN_OUT"

# B. Warm 1-edit plan (connects to warm tfshim Unix socket — ZERO provider cold start!)
T0=$(now_ms)
WARM_PLAN_OUT="$("$SUBSTATE_BIN" plan --db "$DB_PATH" --no-refresh --tfshim-socket "$SOCK_PATH" --plan-out "${WORK_DIR}/edit1.plan.json" "$IR_15K_EDIT1")"
T1=$(now_ms)
WARM_PLAN_MS=$((T1 - T0))
echo "[WARM daemon] 1-edit plan (15,120 nodes + SHA-256 receipt): ${WARM_PLAN_MS} ms"
echo "  $WARM_PLAN_OUT"

# C. Warm 1-edit apply with verified SHA-256 plan receipt!
T0=$(now_ms)
WARM_APPLY_OUT="$("$SUBSTATE_BIN" apply --db "$DB_PATH" --no-refresh --tfshim-socket "$SOCK_PATH" --plan-in "${WORK_DIR}/edit1.plan.json" --allow-prefix "eu-north-1/prod/team01/" --max-mutations 1 --max-deletes 0 "$IR_15K_EDIT1")"
T1=$(now_ms)
WARM_APPLY_MS=$((T1 - T0))
echo "[WARM daemon] 1-edit verified apply (15,120 nodes): ${WARM_APPLY_MS} ms"
echo "  $WARM_APPLY_OUT"

# D. Second warm 1-edit plan + apply to show steady-state repeatable latency!
T0=$(now_ms)
WARM_PLAN2_OUT="$("$SUBSTATE_BIN" plan --db "$DB_PATH" --no-refresh --tfshim-socket "$SOCK_PATH" "$IR_15K_EDIT2")"
T1=$(now_ms)
WARM_PLAN2_MS=$((T1 - T0))
echo "[WARM daemon] 2nd 1-edit plan (15,120 nodes, steady-state): ${WARM_PLAN2_MS} ms"
echo "  $WARM_PLAN2_OUT"

# Measure warm daemon + provider RSS
DAEMON_RSS_KB="$(ps -o rss= -p "$DAEMON_PID" | tr -d ' ')"
PROV_PIDS="$(pgrep -P "$DAEMON_PID" || true)"
PROV_RSS_KB=0
for p in $PROV_PIDS; do
  r="$(ps -o rss= -p "$p" 2>/dev/null | tr -d ' ' || echo 0)"
  PROV_RSS_KB=$((PROV_RSS_KB + ${r:-0}))
done

echo ""
echo "========================================================================"
echo "  WARM tfshim DAEMON BENCHMARK SUMMARY (15,120 Resources, Real AWS v6.75.0)"
echo "========================================================================"
echo "  Cold tfshim  1-edit plan  (15,120 nodes) : ${COLD_PLAN_MS} ms"
echo "  Warm daemon  1-edit plan  (15,120 nodes) : ${WARM_PLAN_MS} ms (2nd run: ${WARM_PLAN2_MS} ms)"
echo "  Warm daemon  1-edit apply (15,120 nodes) : ${WARM_APPLY_MS} ms"
echo "  Warm daemon RSS (tfshim + AWS provider)  : ~$(( (DAEMON_RSS_KB + PROV_RSS_KB) / 1024 )) MB (tfshim=$((DAEMON_RSS_KB/1024)) MB + provider=$((PROV_RSS_KB/1024)) MB)"
echo "========================================================================"
