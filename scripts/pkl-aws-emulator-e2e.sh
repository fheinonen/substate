#!/usr/bin/env bash
set -euo pipefail

# Pkl Authoring + Auto-Generated AWS Schemas + AWS Emulator E2E Test ($0.00, zero AWS creds).
#
# Proves the full Pkl -> Graph IR v1 JSON -> substate -> hashicorp/aws v6.75.0 -> AWS Emulator flow:
#   1. Re-runs `substate schema export-pkl` offline (credential-free) against hashicorp/aws v6.75.0.
#   2. Proves Pkl compile-time guardrails reject invalid CIDR / invalid SQS wait time before apply.
#   3. Compiles `examples/pkl/landing-zone.pkl` (VpcNetwork + AppService modules, 19 resources) to JSON.
#   4. Applies on an isolated ephemeral AWS Emulator (`Account=000000000000`), asserts zero-diff refresh,
#      verifies cross-module `$ref` (`network.vpcId` -> `svc/orders/ssm_vpc_ref`), catches & remediates
#      live non-tag drifts (rogue SG SSH + CW retention), evolves via a Pkl `v2` override (cascading
#      ForceNew REPLACE on `net/subnet_1` + `net/rta_1` + in-place CW retention update), and destroys cleanly.
#
# Usage:
#   ./scripts/pkl-aws-emulator-e2e.sh

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

command -v pkl >/dev/null 2>&1 || { echo "ERROR: pkl binary not found on PATH." >&2; exit 1; }
command -v aws-emulator >/dev/null 2>&1 || { echo "ERROR: aws-emulator not found on PATH." >&2; exit 1; }

if [[ ! -x "./zig-out/bin/substate" ]]; then
  zig build
fi

REPO_ROOT="$(pwd)"
PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
WORK_DIR="$(mktemp -d /tmp/substate-pkl-emu-XXXXXX)"
EMU_LOG="${WORK_DIR}/emulator.log"
DB_PATH="${WORK_DIR}/pkl.db"
IR_V1="${WORK_DIR}/landing-zone-v1.ir.json"
IR_V2="${WORK_DIR}/landing-zone-v2.ir.json"
ACTIVE_IR="$IR_V1"
EMU_PID=""

cleanup() {
  local rc=$?
  echo "--- Cleanup: destroying Pkl-provisioned stack and stopping ephemeral aws-emulator ---"
  if [[ -n "$EMU_PID" ]] && kill -0 "$EMU_PID" 2>/dev/null; then
    if [[ -f "$DB_PATH" && -f "$ACTIVE_IR" ]]; then
      ./zig-out/bin/substate destroy "$ACTIVE_IR" --db "$DB_PATH" || true
    fi
    kill "$EMU_PID" 2>/dev/null || true
    wait "$EMU_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

echo "=== 1. Verifying offline schema codegen (substate schema export-pkl) ==="
./zig-out/bin/substate schema export-pkl "$PROVIDER_BIN" \
  --resources aws_vpc,aws_subnet,aws_security_group \
  --core-import ../substate/Core.pkl \
  --out "${WORK_DIR}/check.pkl"
grep -q "open class AwsVpc extends Core.ResourceNode" "${WORK_DIR}/check.pkl"

echo "=== 2. Verifying Pkl compile-time guardrails reject bad infra configs ==="
cat <<EOF > "${WORK_DIR}/invalid.pkl"
import "${REPO_ROOT}/pkl/modules/VpcNetwork.pkl" as VpcMod
bad = new VpcMod.VpcNetwork {
  name = "broken"
  accountId = "000000000000"
  region = "us-east-1"
  providerKey = "aws:main"
  vpcCidr = "not-a-valid-cidr"
  subnetCidrs { "10.0.1.0/24" }
  availabilityZones { "us-east-1a" }
}
EOF
if pkl eval "${WORK_DIR}/invalid.pkl" >/dev/null 2>&1; then
  echo "FAIL: expected Pkl to reject invalid vpcCidr!" >&2
  exit 1
fi
echo "Compile-time CIDR guardrail rejected invalid config cleanly!"

cat <<EOF > "${WORK_DIR}/invalid-sqs.pkl"
import "${REPO_ROOT}/pkl/substate/Core.pkl" as Core
import "${REPO_ROOT}/pkl/modules/AppService.pkl" as AppMod
bad = new AppMod.AppService {
  serviceName = "broken"
  accountId = "000000000000"
  region = "us-east-1"
  providerKey = "aws:main"
  vpcId = Core.ref("net/vpc", "id")
  sqsWaitTimeSeconds = 0
}
EOF
if pkl eval "${WORK_DIR}/invalid-sqs.pkl" >/dev/null 2>&1; then
  echo "FAIL: expected Pkl to reject sqsWaitTimeSeconds=0 (long-poll guardrail)!" >&2
  exit 1
fi
echo "Compile-time SQS long-poll guardrail rejected sqsWaitTimeSeconds=0 cleanly!"

echo "=== 3. Compiling Pkl modules (examples/pkl/landing-zone.pkl) -> Graph IR v1 JSON ==="
SUBSTATE_AWS_PROVIDER_BIN="$PROVIDER_BIN" \
  SUBSTATE_ENV="emu" \
  SUBSTATE_ACCOUNT_ID="000000000000" \
  SUBSTATE_REGION="us-east-1" \
  pkl eval examples/pkl/landing-zone.pkl > "$IR_V1"

NODE_COUNT="$(jq '.nodes | length' "$IR_V1")"
echo "Compiled Pkl landing zone: ${NODE_COUNT} typed resource nodes"
[[ "$NODE_COUNT" == "19" ]]

echo "=== 4. Starting isolated ephemeral AWS Emulator (loopback, free port, telemetry off) ==="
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

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
[[ "$ACCOUNT_ID" == "000000000000" ]]
echo "Emulator ready on https://127.0.0.1:${EMU_PORT} (Account=${ACCOUNT_ID})"

echo "=== 5. Applying 19-resource Pkl stack + verifying zero-diff refresh & cross-module \$ref ==="
APPLY_V1="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH" --auto-approve)"
echo "$APPLY_V1"
echo "$APPLY_V1" | grep -q "created=19 "

PLAN_ZERO="$(./zig-out/bin/substate plan "$IR_V1" --db "$DB_PATH" --refresh)"
echo "$PLAN_ZERO"
echo "$PLAN_ZERO" | grep -q "0 mutations, 0 drifted"

LIVE_VPC_ID="$(aws ec2 describe-vpcs --filters Name=cidr,Values=10.92.0.0/16 --query 'Vpcs[0].VpcId' --output text)"
SSM_VPC_ID="$(aws ssm get-parameter --name /substate/orders-emu/vpc-id --query 'Parameter.Value' --output text)"
echo "Cross-module ref verified: VpcNetwork(${LIVE_VPC_ID}) == AppService SSM(${SSM_VPC_ID})"
[[ "$LIVE_VPC_ID" == "$SSM_VPC_ID" ]]

echo "=== 6. Injecting 2 non-tag drifts + verifying observe & remediation ==="
SG_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=lz-emu-sg --query 'SecurityGroups[0].GroupId' --output text)"
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
aws logs put-retention-policy --log-group-name /substate/orders-emu --retention-in-days 30

OBS_OUT="$(./zig-out/bin/substate observe "$IR_V1" --db "$DB_PATH" --once)"
echo "$OBS_OUT"
echo "$OBS_OUT" | grep -q "drifted=2"

APPLY_REM="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH" --auto-approve)"
echo "$APPLY_REM"
echo "$APPLY_REM" | grep -q "updated=2 "

SSH_COUNT="$(aws ec2 describe-security-groups --group-ids "$SG_ID" --query 'length(SecurityGroups[0].IpPermissions[?FromPort==`22`])' --output text)"
CW_RET="$(aws logs describe-log-groups --log-group-name-prefix /substate/orders-emu --query 'logGroups[0].retentionInDays' --output text)"
[[ "$SSH_COUNT" == "0" && "$CW_RET" == "7" ]]
echo "Both drifts remediated and verified via AWS CLI!"

echo "=== 7. Evolving Pkl stack (v2): cascading ForceNew REPLACE on subnet_1 + CW retention 7->14 ==="
cat <<EOF > "${WORK_DIR}/landing-zone-v2.pkl"
amends "${REPO_ROOT}/pkl/substate/Stack.pkl"

import "${REPO_ROOT}/pkl/substate/Core.pkl" as Core
import "${REPO_ROOT}/pkl/modules/VpcNetwork.pkl" as VpcMod
import "${REPO_ROOT}/pkl/modules/AppService.pkl" as AppMod

local commonTags: Mapping<String, String> = new {
  ["ManagedBy"] = "substate-pkl"
  ["Environment"] = "emu"
}

local network = new VpcMod.VpcNetwork {
  prefix = "net"
  name = "lz-emu"
  accountId = "000000000000"
  region = "us-east-1"
  providerKey = "aws:main"
  vpcCidr = "10.92.0.0/16"
  subnetCidrs {
    "10.92.1.0/24"
    "10.92.3.0/24"   // Changed CIDR -> cascading ForceNew REPLACE (subnet_1 -> rta_1)
  }
  availabilityZones { "us-east-1a"; "us-east-1b" }
  enableNatGateway = true
  tags = commonTags
}

local ordersService = new AppMod.AppService {
  prefix = "svc/orders"
  serviceName = "orders-emu"
  accountId = "000000000000"
  region = "us-east-1"
  providerKey = "aws:main"
  vpcId = network.vpcId
  logRetentionDays = 14   // In-place UPDATE (7 -> 14)
  sqsVisibilityTimeout = 30
  sqsWaitTimeSeconds = 20
  tags = commonTags
}

providers {
  ["aws:main"] {
    binary = "${PROVIDER_BIN}"
    config {
      ["region"] = "us-east-1"
      ["s3_use_path_style"] = true
    }
  }
}

nodes = Core.flattenNodes(new {
  network.nodes
  ordersService.nodes
})
EOF

pkl eval "${WORK_DIR}/landing-zone-v2.pkl" > "$IR_V2"
ACTIVE_IR="$IR_V2"

APPLY_V2="$(./zig-out/bin/substate apply "$IR_V2" --db "$DB_PATH" --auto-approve)"
echo "$APPLY_V2"
echo "$APPLY_V2" | grep -q "updated=1 replaced=2"

NEW_SUB1="$(aws ec2 describe-subnets --filters Name=cidr-block,Values=10.92.3.0/24 --query 'Subnets[0].SubnetId' --output text)"
CW_RET_V2="$(aws logs describe-log-groups --log-group-name-prefix /substate/orders-emu --query 'logGroups[0].retentionInDays' --output text)"
[[ -n "$NEW_SUB1" && "$NEW_SUB1" != "None" && "$CW_RET_V2" == "14" ]]

PLAN_V2_ZERO="$(./zig-out/bin/substate plan "$IR_V2" --db "$DB_PATH" --refresh)"
echo "$PLAN_V2_ZERO"
echo "$PLAN_V2_ZERO" | grep -q "0 mutations, 0 drifted"

echo "=== PASS: Pkl + Auto-Generated AWS Schemas + AWS Emulator E2E succeeded! ==="
