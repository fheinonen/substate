#!/usr/bin/env bash
set -euo pipefail

# AWS Emulator Full-Stack Enterprise E2E Test ($0.00 cost, zero real AWS credentials, CI-safe).
#
# Spins up an isolated, ephemeral AWS Emulator instance on a free loopback port (`-p 0 -t off`),
# unsets all real AWS credentials, asserts `aws sts get-caller-identity` returns `000000000000`,
# and runs `substate` with the real `hashicorp/aws v6.75.0` provider across 27 enterprise
# resources spanning 13 AWS services (including normally-expensive NAT Gateway, ALB, Route 53,
# Kinesis, KMS, Secrets Manager, ECS, and ECR):
#
#   1. Apply 27-resource `v1.json` across 13 AWS services (EC2/VPC, NAT GW, ELBv2 ALB, ECS, ECR,
#      Route 53, Kinesis, KMS, Secrets Manager, DynamoDB, SQS, SNS, SSM, CloudWatch Logs, IAM).
#      (Note: `aws_s3_bucket` is omitted while upstream `aws/aws-emulator#56` is open.)
#   2. Assert zero-diff `--refresh` across all 27 resources.
#   3. Round A — 6 simultaneous non-tag drifts (caught by `substate observe --once`, remediated
#      by `substate apply`, verified via AWS CLI):
#        - Security Group rogue SSH ingress (`0.0.0.0/0:22`) -> revoked
#        - IAM inline policy widened (`dynamodb:*`) -> restored to `dynamodb:GetItem`
#        - SQS numeric attributes drifted (`VisibilityTimeout=180`, `WaitTime=5`) -> restored
#        - CloudWatch Log Group retention drifted (`30` days) -> restored (`7` days)
#        - KMS key description drifted -> restored
#        - SSM parameter DELETED out-of-band -> recreated via `CREATE`
#   4. Round B — Multi-version IR evolution (`v1.json -> v2.json` in ONE `substate apply`):
#        - Cascading ForceNew `REPLACE`: `net/subnet_c` CIDR (`10.91.3.0/24 -> 10.91.4.0/24`)
#          cascades `$unknown` to `net/rta`, destroying old RTA before old subnet (Phase 1)
#          then recreating both cleanly (Phase 2).
#        - In-place `UPDATE`: `dns/record` TTL (`60 -> 120`) + `obs/cwlog` retention (`7 -> 14`).
#        - New `CREATE`: `cfg/ssm_subnet_ref` storing `{"$ref": "net/subnet_c", "attr": "id"}`.
#        - Surgical `DELETE`: `cfg/ssm` removed from IR and deleted from emulator.
#   5. Final zero-diff `--refresh` + clean `substate destroy` + ephemeral emulator shutdown.
#
# Usage:
#   ./scripts/aws-emulator-e2e.sh

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

if ! command -v aws-emulator >/dev/null 2>&1; then
  echo "ERROR: aws-emulator not found on PATH or /opt/aws-emulator/bin." >&2
  echo "Install latest Linux package from: https://docs.aws.amazon.com/emulator/latest/userguide/getting-started-linux.html" >&2
  exit 1
fi

if [[ ! -x "./zig-out/bin/substate" ]]; then
  echo "--- Building substate ---"
  zig build
fi

PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
WORK_DIR="$(mktemp -d /tmp/substate-aws-emu-XXXXXX)"
EMU_LOG="${WORK_DIR}/emulator.log"
DB_PATH="${WORK_DIR}/emu.db"
IR_V1="${WORK_DIR}/v1.json"
IR_V2="${WORK_DIR}/v2.json"
ACTIVE_IR="$IR_V1"
EMU_PID=""

cleanup() {
  local rc=$?
  echo "--- Cleanup: destroying emulated stack and stopping ephemeral aws-emulator ---"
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

echo "=== 0. Starting ephemeral AWS Emulator (loopback, free port, telemetry off) ==="
aws-emulator -v
aws-emulator -p 0 -t off > "$EMU_LOG" 2>&1 &
EMU_PID=$!

EMU_PORT=""
for _ in $(seq 1 30); do
  if ! kill -0 "$EMU_PID" 2>/dev/null; then
    echo "ERROR: aws-emulator exited early:" >&2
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

if [[ -z "$EMU_PORT" ]]; then
  echo "ERROR: timed out waiting for aws-emulator startup:" >&2
  cat "$EMU_LOG" >&2
  exit 1
fi

# Strip ALL real AWS credentials so requests can NEVER leak to real AWS.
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
echo "Emulator ready on https://127.0.0.1:${EMU_PORT} (Account=${ACCOUNT_ID})"
if [[ "$ACCOUNT_ID" != "000000000000" ]]; then
  echo "SAFETY ABORT: expected emulator account 000000000000, got ${ACCOUNT_ID}" >&2
  exit 1
fi

write_ir() {
  local target_file="$1"
  local subnet_c_cidr="$2"
  local r53_ttl="$3"
  local cw_retention="$4"
  local include_v1_ssm="$5"
  local include_subnet_ref="$6"

  python3 - "$target_file" "$PROVIDER_BIN" "$subnet_c_cidr" "$r53_ttl" "$cw_retention" "$include_v1_ssm" "$include_subnet_ref" <<'PYEOF'
import json, sys

out_path, provider_bin, subnet_c_cidr, r53_ttl, cw_retention, inc_v1_ssm, inc_subnet_ref = sys.argv[1:]
r53_ttl = int(r53_ttl)
cw_retention = int(cw_retention)
inc_v1_ssm = inc_v1_ssm == "true"
inc_subnet_ref = inc_subnet_ref == "true"

def node(nid, rtype, cfg, depends_on=None):
    n = {
        "id": nid,
        "account_id": "000000000000",
        "region": "us-east-1",
        "provider_key": "aws:emu",
        "type": rtype,
        "config": cfg,
    }
    if depends_on:
        n["depends_on"] = depends_on
    return n

nodes = [
    # --- Networking & Edge (VPC, 3 Subnets, IGW, EIP, NAT GW, RT, RTA, SG, ALB, TG, Listener) ---
    node("net/vpc", "aws_vpc", {
        "cidr_block": "10.91.0.0/16",
        "enable_dns_hostnames": True,
        "enable_dns_support": True,
        "tags": {"Name": "substate-emu-vpc"},
    }),
    node("net/subnet_a", "aws_subnet", {
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
        "cidr_block": "10.91.1.0/24",
        "availability_zone": "us-east-1a",
        "tags": {"Name": "substate-emu-subnet-a"},
    }),
    node("net/subnet_b", "aws_subnet", {
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
        "cidr_block": "10.91.2.0/24",
        "availability_zone": "us-east-1b",
        "tags": {"Name": "substate-emu-subnet-b"},
    }),
    node("net/subnet_c", "aws_subnet", {
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
        "cidr_block": subnet_c_cidr,
        "availability_zone": "us-east-1a",
        "tags": {"Name": "substate-emu-subnet-c"},
    }),
    node("net/igw", "aws_internet_gateway", {
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
        "tags": {"Name": "substate-emu-igw"},
    }),
    node("net/eip", "aws_eip", {
        "domain": "vpc",
        "tags": {"Name": "substate-emu-nat-eip"},
    }),
    node("net/nat", "aws_nat_gateway", {
        "allocation_id": {"$ref": "net/eip", "attr": "id"},
        "subnet_id": {"$ref": "net/subnet_a", "attr": "id"},
        "tags": {"Name": "substate-emu-nat"},
    }, depends_on=["net/igw"]),
    node("net/rt", "aws_route_table", {
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
        "tags": {"Name": "substate-emu-rt"},
    }),
    node("net/rta", "aws_route_table_association", {
        "subnet_id": {"$ref": "net/subnet_c", "attr": "id"},
        "route_table_id": {"$ref": "net/rt", "attr": "id"},
    }),
    node("net/sg", "aws_security_group", {
        "name": "substate-emu-sg",
        "description": "Strict HTTPS-only SG",
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
        "ingress": [{
            "description": "HTTPS internal",
            "from_port": 443,
            "to_port": 443,
            "protocol": "tcp",
            "cidr_blocks": ["10.91.0.0/16"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": False,
        }],
        "egress": [{
            "description": "All egress",
            "from_port": 0,
            "to_port": 0,
            "protocol": "-1",
            "cidr_blocks": ["0.0.0.0/0"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": False,
        }],
    }),
    node("edge/tg", "aws_lb_target_group", {
        "name": "substate-emu-tg",
        "port": 8080,
        "protocol": "HTTP",
        "target_type": "ip",
        "vpc_id": {"$ref": "net/vpc", "attr": "id"},
    }),
    node("edge/alb", "aws_lb", {
        "name": "substate-emu-alb",
        "internal": False,
        "load_balancer_type": "application",
        "security_groups": [{"$ref": "net/sg", "attr": "id"}],
        "subnets": [
            {"$ref": "net/subnet_a", "attr": "id"},
            {"$ref": "net/subnet_b", "attr": "id"},
        ],
    }),
    node("edge/listener", "aws_lb_listener", {
        "load_balancer_arn": {"$ref": "edge/alb", "attr": "arn"},
        "port": 80,
        "protocol": "HTTP",
        "default_action": [{
            "type": "forward",
            "target_group_arn": {"$ref": "edge/tg", "attr": "arn"},
        }],
    }),
    # --- Compute, Registry, DNS & Streaming ---
    node("compute/ecs", "aws_ecs_cluster", {
        "name": "substate-emu-ecs",
    }),
    node("compute/ecr", "aws_ecr_repository", {
        "name": "substate-emu-repo",
        "force_delete": True,
    }),
    node("dns/zone", "aws_route53_zone", {
        "name": "substate-emu.internal",
    }),
    node("dns/record", "aws_route53_record", {
        "zone_id": {"$ref": "dns/zone", "attr": "zone_id"},
        "name": "api.substate-emu.internal",
        "type": "CNAME",
        "ttl": r53_ttl,
        "records": [{"$ref": "edge/alb", "attr": "dns_name"}],
    }),
    node("stream/kinesis", "aws_kinesis_stream", {
        "name": "substate-emu-stream",
        "shard_count": 1,
    }),
    # --- Security, Secrets, Data, Messaging, Observability & IAM ---
    node("sec/kms", "aws_kms_key", {
        "description": "substate-managed-kms-v1",
        "deletion_window_in_days": 7,
    }),
    node("sec/secret", "aws_secretsmanager_secret", {
        "name": "substate/emu/app-secret",
        "recovery_window_in_days": 0,
    }),
    node("data/ddb", "aws_dynamodb_table", {
        "name": "substate-emu-table",
        "billing_mode": "PAY_PER_REQUEST",
        "hash_key": "pk",
        "attribute": [{"name": "pk", "type": "S"}],
    }),
    node("msg/sqs", "aws_sqs_queue", {
        "name": "substate-emu-queue",
        "visibility_timeout_seconds": 30,
        "receive_wait_time_seconds": 20,
    }),
    node("msg/sns", "aws_sns_topic", {
        "name": "substate-emu-topic",
    }),
    node("obs/cwlog", "aws_cloudwatch_log_group", {
        "name": "/substate/emu/app",
        "retention_in_days": cw_retention,
    }),
    node("iam/role", "aws_iam_role", {
        "name": "substate-emu-worker-role",
        "assume_role_policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
    }),
    node("iam/policy", "aws_iam_role_policy", {
        "name": "substate-emu-least-priv",
        "role": {"$ref": "iam/role", "attr": "id"},
        "policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem"],
                "Resource": "*",
            }],
        }),
    }),
]

if inc_v1_ssm:
    nodes.append(node("cfg/ssm", "aws_ssm_parameter", {
        "name": "/substate/emu/config/v1",
        "type": "String",
        "value": "baseline-v1-value",
    }))

if inc_subnet_ref:
    nodes.append(node("cfg/ssm_subnet_ref", "aws_ssm_parameter", {
        "name": "/substate/emu/config/replaced-subnet-id",
        "type": "String",
        "value": {"$ref": "net/subnet_c", "attr": "id"},
    }))

ir = {
    "ir_version": 1,
    "providers": {
        "aws:emu": {
            "binary": provider_bin,
            "config": {
                "region": "us-east-1",
                "s3_use_path_style": True,
            },
        }
    },
    "nodes": nodes,
}
with open(out_path, "w") as f:
    json.dump(ir, f, indent=2)
PYEOF
}

write_ir "$IR_V1" "10.91.3.0/24" 60 7 true false
write_ir "$IR_V2" "10.91.4.0/24" 120 14 false true

echo "=== 1. Applying 27-resource v1 Enterprise Stack on AWS Emulator ==="
APPLY_V1="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH" --auto-approve)"
echo "$APPLY_V1"
echo "$APPLY_V1" | grep -q "created=27 "

echo "=== 2. Verifying Zero-Diff --refresh on all 27 resources ==="
PLAN_ZERO="$(./zig-out/bin/substate plan "$IR_V1" --db "$DB_PATH" --refresh)"
echo "$PLAN_ZERO"
echo "$PLAN_ZERO" | grep -q "0 mutations, 0 drifted"

echo "=== 3. Round A — Injecting 6 Simultaneous Complex Non-Tag Drifts ==="
SG_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=substate-emu-sg --query 'SecurityGroups[0].GroupId' --output text)"
QUEUE_URL="$(aws sqs get-queue-url --queue-name substate-emu-queue --query QueueUrl --output text)"
KMS_ID="$(python3 -c 'import sqlite3, json; c=sqlite3.connect("'"$DB_PATH"'"); print(json.loads(c.execute("SELECT live_state_json FROM nodes WHERE node_id=\"sec/kms\"").fetchone()[0])["id"])')"

# Drift 1: Rogue SSH 0.0.0.0/0:22 ingress on Security Group
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
# Drift 2: Widen IAM inline policy to dynamodb:*
aws iam put-role-policy --role-name substate-emu-worker-role --policy-name substate-emu-least-priv \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*"],"Resource":"*"}]}'
# Drift 3: Drift SQS numeric attributes
aws sqs set-queue-attributes --queue-url "$QUEUE_URL" \
  --attributes VisibilityTimeout=180,ReceiveMessageWaitTimeSeconds=5
# Drift 4: Drift CloudWatch Log Group retention (7 -> 30)
aws logs put-retention-policy --log-group-name /substate/emu/app --retention-in-days 30
# Drift 5: Drift KMS key description
aws kms update-key-description --key-id "$KMS_ID" --description "tampered-by-console"
# Drift 6: Delete SSM parameter completely out-of-band
aws ssm delete-parameter --name /substate/emu/config/v1

echo "--- Running substate observe --once to detect all 6 drifts ---"
OBS_OUT="$(./zig-out/bin/substate observe "$IR_V1" --db "$DB_PATH" --once)"
echo "$OBS_OUT"
echo "$OBS_OUT" | grep -q "drifted=6"

echo "--- Planning & remediating all 6 complex drifts ---"
PLAN_DRIFT="$(./zig-out/bin/substate plan "$IR_V1" --db "$DB_PATH" --refresh)"
echo "$PLAN_DRIFT"
echo "$PLAN_DRIFT" | grep -q "6 mutations, 6 drifted"

APPLY_REM="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH" --auto-approve)"
echo "$APPLY_REM"
echo "$APPLY_REM" | grep -q "created=1 updated=5 replaced=0"

echo "--- Verifying all 6 remediations directly via AWS CLI against emulator ---"
SSH_COUNT="$(aws ec2 describe-security-groups --group-ids "$SG_ID" --query 'length(SecurityGroups[0].IpPermissions[?FromPort==`22`])' --output text)"
[[ "$SSH_COUNT" == "0" ]] || { echo "FAIL: rogue SSH still open ($SSH_COUNT)" >&2; exit 1; }

IAM_DOC="$(aws iam get-role-policy --role-name substate-emu-worker-role --policy-name substate-emu-least-priv --query PolicyDocument --output json)"
echo "$IAM_DOC" | grep -q "dynamodb:GetItem"
if echo "$IAM_DOC" | grep -q "dynamodb:\*"; then echo "FAIL: widened IAM policy still present" >&2; exit 1; fi

SQS_VIS="$(aws sqs get-queue-attributes --queue-url "$QUEUE_URL" --attribute-names VisibilityTimeout --query 'Attributes.VisibilityTimeout' --output text)"
[[ "$SQS_VIS" == "30" ]] || { echo "FAIL: SQS VisibilityTimeout=$SQS_VIS (expected 30)" >&2; exit 1; }

CW_RET="$(aws logs describe-log-groups --log-group-name-prefix /substate/emu/app --query 'logGroups[0].retentionInDays' --output text)"
[[ "$CW_RET" == "7" ]] || { echo "FAIL: CW retention=$CW_RET (expected 7)" >&2; exit 1; }

KMS_DESC="$(aws kms describe-key --key-id "$KMS_ID" --query 'KeyMetadata.Description' --output text)"
[[ "$KMS_DESC" == "substate-managed-kms-v1" ]] || { echo "FAIL: KMS description=$KMS_DESC" >&2; exit 1; }

SSM_VAL="$(aws ssm get-parameter --name /substate/emu/config/v1 --query 'Parameter.Value' --output text)"
[[ "$SSM_VAL" == "baseline-v1-value" ]] || { echo "FAIL: recreated SSM value=$SSM_VAL" >&2; exit 1; }
echo "All 6 complex non-tag drift remediations verified!"

echo "=== 4. Round B — Multi-Version IR Evolution (v1.json -> v2.json in ONE apply) ==="
OLD_SUBNET_C_ID="$(aws ec2 describe-subnets --filters Name=cidr-block,Values=10.91.3.0/24 --query 'Subnets[0].SubnetId' --output text)"
ACTIVE_IR="$IR_V2"

APPLY_V2="$(./zig-out/bin/substate apply "$IR_V2" --db "$DB_PATH" --auto-approve)"
echo "$APPLY_V2"
echo "$APPLY_V2" | grep -q "created=1 updated=2 replaced=2 deleted=1"

NEW_SUBNET_C_ID="$(aws ec2 describe-subnets --filters Name=cidr-block,Values=10.91.4.0/24 --query 'Subnets[0].SubnetId' --output text)"
[[ -n "$NEW_SUBNET_C_ID" && "$NEW_SUBNET_C_ID" != "None" && "$NEW_SUBNET_C_ID" != "$OLD_SUBNET_C_ID" ]] || {
  echo "FAIL: expected replaced subnet_c ID (old=$OLD_SUBNET_C_ID, new=$NEW_SUBNET_C_ID)" >&2
  exit 1
}

REF_SSM_VAL="$(aws ssm get-parameter --name /substate/emu/config/replaced-subnet-id --query 'Parameter.Value' --output text)"
[[ "$REF_SSM_VAL" == "$NEW_SUBNET_C_ID" ]] || {
  echo "FAIL: cfg/ssm_subnet_ref holds '$REF_SSM_VAL', expected '$NEW_SUBNET_C_ID'" >&2
  exit 1
}

if aws ssm get-parameter --name /substate/emu/config/v1 >/dev/null 2>&1; then
  echo "FAIL: /substate/emu/config/v1 should have been surgically deleted!" >&2
  exit 1
fi

CW_RET_V2="$(aws logs describe-log-groups --log-group-name-prefix /substate/emu/app --query 'logGroups[0].retentionInDays' --output text)"
[[ "$CW_RET_V2" == "14" ]] || { echo "FAIL: CW v2 retention=$CW_RET_V2 (expected 14)" >&2; exit 1; }

ZONE_ID="$(aws route53 list-hosted-zones --query 'HostedZones[?Name==`substate-emu.internal.`].Id | [0]' --output text)"
R53_TTL_V2="$(aws route53 list-resource-record-sets --hosted-zone-id "$ZONE_ID" --query 'ResourceRecordSets[?Name==`api.substate-emu.internal.`].TTL | [0]' --output text)"
[[ "$R53_TTL_V2" == "120" ]] || { echo "FAIL: Route53 v2 TTL=$R53_TTL_V2 (expected 120)" >&2; exit 1; }

echo "=== 5. Final Zero-Diff --refresh on evolved v2 stack ==="
PLAN_V2_ZERO="$(./zig-out/bin/substate plan "$IR_V2" --db "$DB_PATH" --refresh)"
echo "$PLAN_V2_ZERO"
echo "$PLAN_V2_ZERO" | grep -q "0 mutations, 0 drifted"

echo "=== PASS: AWS Emulator 27-resource / 13-service Enterprise E2E succeeded! ==="
