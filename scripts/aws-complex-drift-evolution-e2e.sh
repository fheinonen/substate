#!/usr/bin/env bash
set -euo pipefail

# Live AWS Complex Drift & Multi-Version Applied Changes E2E Test ($0.00 Always-Free, auto-cleans on exit).
#
# Goes far beyond tag edits to prove real-world structural drift, out-of-band deletions, and
# cascading ForceNew replacements + IR evolution (`v1 -> v2`) against live AWS (`hashicorp/aws v6.75.0`):
#
#   Round A — 6 Simultaneous Non-Tag Drifts (caught by `substate observe`, remediated by `substate apply`):
#     1. Security Group rogue ingress rule (`0.0.0.0/0:22` SSH opened out-of-band) -> revoked in-place.
#     2. S3 Public Access Block weakened (`BlockPublicAcls=false`) -> restored to all-true.
#     3. IAM inline policy widened (`s3:ListAllMyBuckets` added) -> reverted to least privilege.
#     4. SQS numeric attributes drifted (`VisibilityTimeout=180`, `WaitTime=5`) -> restored (`30`, `20`).
#     5. Lambda runtime + env vars drifted (`memory=256`, `timeout=25`, tampered `QUEUE_URL`) -> restored.
#     6. SSM Parameter DELETED completely out-of-band -> recreated via `CREATE`!
#
#   Round B — Multi-Version Applied Changes (`v1.json -> v2.json` in a SINGLE `substate apply`):
#     1. Cascading ForceNew `REPLACE`: `net/subnet` CIDR changed (`10.79.1.0/24 -> 10.79.2.0/24`),
#        cascading `$unknown` to `net/rta` (`aws_route_table_association`) so Phase 1 reverse-DAG
#        destroys old `net/rta` before old `net/subnet` (zero DependencyViolation), then Phase 2
#        forward-DAG creates new `net/subnet` + new `net/rta`!
#     2. In-place Lambda code + config upgrade (`v1.zip -> v2.zip`, memory 128->192, timeout 10->15,
#        new env var) verified via live `aws lambda invoke` returning `"version": "v2"`.
#     3. New resource added (`CREATE`) referencing the BRAND-NEW replaced subnet ID via `$ref`.
#     4. Existing resource removed from IR (`DELETE`) surgically deleted from AWS.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-complex-drift-evolution-e2e.sh

export PATH="$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"
if [[ -n "${AWS_PROFILE:-}" ]]; then
  eval "$(aws configure export-credentials --profile "$AWS_PROFILE" --format env)"
  if [[ -z "${AWS_REGION:-}" ]]; then
    AWS_REGION="$(aws configure get region --profile "$AWS_PROFILE" || echo "eu-north-1")"
    export AWS_REGION
  fi
fi

if [[ -z "${AWS_ACCESS_KEY_ID:-}" || -z "${AWS_SECRET_ACCESS_KEY:-}" ]]; then
  echo "Missing AWS_PROFILE or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY." >&2
  exit 1
fi

REGION="${AWS_REGION:-eu-north-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
SUFFIX="$(date +%s)-$(( RANDOM % 9000 + 1000 ))"

BUCKET_NAME="substate-cdrift-bkt-${SUFFIX}"
ROLE_NAME="substate-cdrift-role-${SUFFIX}"
SQS_NAME="substate-cdrift-q-${SUFFIX}"
LAMBDA_NAME="substate-cdrift-fn-${SUFFIX}"
SG_NAME="substate-cdrift-sg-${SUFFIX}"
SSM_V1_NAME="/substate/cdrift/${SUFFIX}/v1-param"
SSM_SUBNET_REF="/substate/cdrift/${SUFFIX}/subnet-id"

WORK_DIR="$(mktemp -d /tmp/substate-aws-cdrift-XXXXXX)"
DB_PATH="${WORK_DIR}/cdrift.db"
IR_V1="${WORK_DIR}/v1.json"
IR_V2="${WORK_DIR}/v2.json"
ZIP_V1="${WORK_DIR}/lambda-v1.zip"
ZIP_V2="${WORK_DIR}/lambda-v2.zip"
ACTIVE_IR="$IR_V1"

python3 - "$ZIP_V1" "$ZIP_V2" <<'PYEOF'
import sys, zipfile
code_v1 = '''import os
def handler(event, context):
    return {"version": "v1", "queue_url": os.environ.get("QUEUE_URL", "")}
'''
code_v2 = '''import os
def handler(event, context):
    return {"version": "v2", "queue_url": os.environ.get("QUEUE_URL", ""), "extra": os.environ.get("EXTRA_FLAG", "")}
'''
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("index.py", code_v1)
with zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("index.py", code_v2)
PYEOF
SHA_V1="$(openssl dgst -sha256 -binary "$ZIP_V1" | base64 -w0)"
SHA_V2="$(openssl dgst -sha256 -binary "$ZIP_V2" | base64 -w0)"

cleanup() {
  echo "--- Cleanup: destroying all disposable complex-drift E2E resources ---"
  if [[ -f "$DB_PATH" && -f "$ACTIVE_IR" ]]; then
    ./zig-out/bin/substate destroy "$ACTIVE_IR" --db "$DB_PATH" || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_V1"
{
  "ir_version": 1,
  "providers": {
    "aws:e2e": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "net/vpc",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_vpc",
      "config": {
        "cidr_block": "10.79.0.0/16",
        "enable_dns_support": true,
        "enable_dns_hostnames": true,
        "tags": { "Name": "substate-cdrift-vpc-${SUFFIX}", "managed_by": "substate" }
      }
    },
    {
      "id": "net/subnet",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_subnet",
      "config": {
        "vpc_id": { "\$ref": "net/vpc", "attr": "id" },
        "cidr_block": "10.79.1.0/24",
        "tags": { "Name": "substate-cdrift-subnet-v1-${SUFFIX}", "managed_by": "substate" }
      }
    },
    {
      "id": "net/rt",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_route_table",
      "config": {
        "vpc_id": { "\$ref": "net/vpc", "attr": "id" },
        "tags": { "Name": "substate-cdrift-rt-${SUFFIX}", "managed_by": "substate" }
      }
    },
    {
      "id": "net/rta",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_route_table_association",
      "config": {
        "subnet_id": { "\$ref": "net/subnet", "attr": "id" },
        "route_table_id": { "\$ref": "net/rt", "attr": "id" }
      }
    },
    {
      "id": "net/sg",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_security_group",
      "config": {
        "name": "${SG_NAME}",
        "description": "Strict internal HTTPS SG",
        "vpc_id": { "\$ref": "net/vpc", "attr": "id" },
        "ingress": [
          {
            "description": "Internal HTTPS only",
            "from_port": 443,
            "to_port": 443,
            "protocol": "tcp",
            "cidr_blocks": ["10.79.0.0/16"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": false
          }
        ],
        "egress": [
          {
            "description": "Allow outbound",
            "from_port": 0,
            "to_port": 0,
            "protocol": "-1",
            "cidr_blocks": ["0.0.0.0/0"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": false
          }
        ],
        "tags": { "Name": "${SG_NAME}", "managed_by": "substate" }
      }
    },
    {
      "id": "sec/s3/bucket",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "sec/s3/pab",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_s3_bucket_public_access_block",
      "config": {
        "bucket": { "\$ref": "sec/s3/bucket", "attr": "id" },
        "block_public_acls": true,
        "block_public_policy": true,
        "ignore_public_acls": true,
        "restrict_public_buckets": true
      }
    },
    {
      "id": "sec/iam/role",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_iam_role",
      "config": {
        "name": "${ROLE_NAME}",
        "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}",
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "sec/iam/policy",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_iam_role_policy",
      "config": {
        "name": "least-privilege",
        "role": { "\$ref": "sec/iam/role", "attr": "id" },
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:GetCallerIdentity\"],\"Resource\":\"*\"}]}"
      }
    },
    {
      "id": "app/sqs/queue",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_sqs_queue",
      "config": {
        "name": "${SQS_NAME}",
        "visibility_timeout_seconds": 30,
        "receive_wait_time_seconds": 20,
        "message_retention_seconds": 86400,
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "app/lambda/fn",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_lambda_function",
      "depends_on": ["sec/iam/policy"],
      "config": {
        "function_name": "${LAMBDA_NAME}",
        "role": { "\$ref": "sec/iam/role", "attr": "arn" },
        "runtime": "python3.12",
        "architectures": ["arm64"],
        "handler": "index.handler",
        "filename": "${ZIP_V1}",
        "source_code_hash": "${SHA_V1}",
        "memory_size": 128,
        "timeout": 10,
        "environment": [
          {
            "variables": {
              "QUEUE_URL": { "\$ref": "app/sqs/queue", "attr": "url" }
            }
          }
        ],
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "app/ssm/param",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_ssm_parameter",
      "config": {
        "name": "${SSM_V1_NAME}",
        "type": "String",
        "tier": "Standard",
        "value": "config-v1",
        "tags": { "managed_by": "substate" }
      }
    }
  ]
}
EOF

# v2.json:
#  - net/subnet CIDR changed 10.79.1.0/24 -> 10.79.2.0/24 (ForceNew REPLACE cascading to net/rta!)
#  - app/lambda/fn upgraded to ZIP_V2, memory 128->192, timeout 10->15, new EXTRA_FLAG env var (in-place UPDATE)
#  - app/ssm/subnet_ref ADDED referencing the newly replaced net/subnet.id (CREATE)
#  - app/ssm/param REMOVED from IR (surgical DELETE)
cat <<EOF > "$IR_V2"
{
  "ir_version": 1,
  "providers": {
    "aws:e2e": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "net/vpc",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_vpc",
      "config": {
        "cidr_block": "10.79.0.0/16",
        "enable_dns_support": true,
        "enable_dns_hostnames": true,
        "tags": { "Name": "substate-cdrift-vpc-${SUFFIX}", "managed_by": "substate" }
      }
    },
    {
      "id": "net/subnet",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_subnet",
      "config": {
        "vpc_id": { "\$ref": "net/vpc", "attr": "id" },
        "cidr_block": "10.79.2.0/24",
        "tags": { "Name": "substate-cdrift-subnet-v2-${SUFFIX}", "managed_by": "substate" }
      }
    },
    {
      "id": "net/rt",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_route_table",
      "config": {
        "vpc_id": { "\$ref": "net/vpc", "attr": "id" },
        "tags": { "Name": "substate-cdrift-rt-${SUFFIX}", "managed_by": "substate" }
      }
    },
    {
      "id": "net/rta",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_route_table_association",
      "config": {
        "subnet_id": { "\$ref": "net/subnet", "attr": "id" },
        "route_table_id": { "\$ref": "net/rt", "attr": "id" }
      }
    },
    {
      "id": "net/sg",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_security_group",
      "config": {
        "name": "${SG_NAME}",
        "description": "Strict internal HTTPS SG",
        "vpc_id": { "\$ref": "net/vpc", "attr": "id" },
        "ingress": [
          {
            "description": "Internal HTTPS only",
            "from_port": 443,
            "to_port": 443,
            "protocol": "tcp",
            "cidr_blocks": ["10.79.0.0/16"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": false
          }
        ],
        "egress": [
          {
            "description": "Allow outbound",
            "from_port": 0,
            "to_port": 0,
            "protocol": "-1",
            "cidr_blocks": ["0.0.0.0/0"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": false
          }
        ],
        "tags": { "Name": "${SG_NAME}", "managed_by": "substate" }
      }
    },
    {
      "id": "sec/s3/bucket",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "sec/s3/pab",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_s3_bucket_public_access_block",
      "config": {
        "bucket": { "\$ref": "sec/s3/bucket", "attr": "id" },
        "block_public_acls": true,
        "block_public_policy": true,
        "ignore_public_acls": true,
        "restrict_public_buckets": true
      }
    },
    {
      "id": "sec/iam/role",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_iam_role",
      "config": {
        "name": "${ROLE_NAME}",
        "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}",
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "sec/iam/policy",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_iam_role_policy",
      "config": {
        "name": "least-privilege",
        "role": { "\$ref": "sec/iam/role", "attr": "id" },
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:GetCallerIdentity\"],\"Resource\":\"*\"}]}"
      }
    },
    {
      "id": "app/sqs/queue",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_sqs_queue",
      "config": {
        "name": "${SQS_NAME}",
        "visibility_timeout_seconds": 30,
        "receive_wait_time_seconds": 20,
        "message_retention_seconds": 86400,
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "app/lambda/fn",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_lambda_function",
      "depends_on": ["sec/iam/policy"],
      "config": {
        "function_name": "${LAMBDA_NAME}",
        "role": { "\$ref": "sec/iam/role", "attr": "arn" },
        "runtime": "python3.12",
        "architectures": ["arm64"],
        "handler": "index.handler",
        "filename": "${ZIP_V2}",
        "source_code_hash": "${SHA_V2}",
        "memory_size": 192,
        "timeout": 15,
        "environment": [
          {
            "variables": {
              "QUEUE_URL": { "\$ref": "app/sqs/queue", "attr": "url" },
              "EXTRA_FLAG": "added-in-v2"
            }
          }
        ],
        "tags": { "managed_by": "substate" }
      }
    },
    {
      "id": "app/ssm/subnet_ref",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:e2e",
      "type": "aws_ssm_parameter",
      "config": {
        "name": "${SSM_SUBNET_REF}",
        "type": "String",
        "tier": "Standard",
        "value": { "\$ref": "net/subnet", "attr": "id" },
        "tags": { "managed_by": "substate" }
      }
    }
  ]
}
EOF

echo "=== 1. Applying v1 stack (12 real AWS resources) ==="
APPLY_V1="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH")"
echo "$APPLY_V1"
grep -q "created=12" <<< "$APPLY_V1"

SG_ID="$(aws ec2 describe-security-groups --region "$REGION" --filters "Name=group-name,Values=${SG_NAME}" --query 'SecurityGroups[0].GroupId' --output text)"
OLD_SUBNET_ID="$(aws ec2 describe-subnets --region "$REGION" --filters "Name=tag:Name,Values=substate-cdrift-subnet-v1-${SUFFIX}" --query 'Subnets[0].SubnetId' --output text)"
QUEUE_URL="$(aws sqs get-queue-url --region "$REGION" --queue-name "$SQS_NAME" --query QueueUrl --output text)"

aws lambda invoke --region "$REGION" --function-name "$LAMBDA_NAME" "${WORK_DIR}/v1-out.json" >/dev/null
echo "v1 Lambda output: $(cat "${WORK_DIR}/v1-out.json")"
[[ "$(jq -r '.version' "${WORK_DIR}/v1-out.json")" == "v1" ]]

echo "=== 2. ROUND A: Injecting 6 simultaneous non-tag drifts (SG rogue SSH, S3 PAB, IAM policy, SQS attrs, Lambda config, SSM DELETE) ==="
# 2.1 Rogue SSH 0.0.0.0/0 ingress rule on Security Group
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
# 2.2 Weaken S3 Public Access Block
aws s3api put-public-access-block --region "$REGION" --bucket "$BUCKET_NAME" \
  --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=true,RestrictPublicBuckets=true
# 2.3 Widen IAM inline policy permissions
aws iam put-role-policy --role-name "$ROLE_NAME" --policy-name least-privilege \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:GetCallerIdentity","s3:ListAllMyBuckets"],"Resource":"*"}]}'
# 2.4 Drift SQS numeric attributes
aws sqs set-queue-attributes --region "$REGION" --queue-url "$QUEUE_URL" \
  --attributes VisibilityTimeout=180,ReceiveMessageWaitTimeSeconds=5
# 2.5 Drift Lambda memory, timeout, and env vars
aws lambda update-function-configuration --region "$REGION" --function-name "$LAMBDA_NAME" \
  --memory-size 256 --timeout 25 \
  --environment 'Variables={QUEUE_URL=https://tampered.invalid,ROGUE=1}' >/dev/null
aws lambda wait function-updated-v2 --region "$REGION" --function-name "$LAMBDA_NAME"
# 2.6 Delete SSM parameter completely behind substate's back!
aws ssm delete-parameter --region "$REGION" --name "$SSM_V1_NAME"

echo "=== 3. Catching all 6 complex drifts via substate observe -> plan -> apply ==="
OBS_A="$(./zig-out/bin/substate observe "$IR_V1" --db "$DB_PATH" --once)"
echo "$OBS_A"
! grep -q "drifted=0" <<< "$OBS_A"

PLAN_A="$(./zig-out/bin/substate plan "$IR_V1" --db "$DB_PATH")"
echo "$PLAN_A" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "6 mutations, 6 drifted" <<< "$PLAN_A"
grep -q "CREATE.*app/ssm/param.*\[DRIFTED\]" <<< "$PLAN_A"
grep -q "UPDATE.*net/sg.*\[DRIFTED\]" <<< "$PLAN_A"
grep -q "UPDATE.*sec/s3/pab.*\[DRIFTED\]" <<< "$PLAN_A"
grep -q "UPDATE.*sec/iam/policy.*\[DRIFTED\]" <<< "$PLAN_A"
grep -q "UPDATE.*app/sqs/queue.*\[DRIFTED\]" <<< "$PLAN_A"
grep -q "UPDATE.*app/lambda/fn.*\[DRIFTED\]" <<< "$PLAN_A"

APPLY_A="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH")"
echo "$APPLY_A"
grep -q "created=1" <<< "$APPLY_A"
grep -q "updated=5" <<< "$APPLY_A"
grep -q "replaced=0" <<< "$APPLY_A"
grep -q "noop=6" <<< "$APPLY_A"

echo "=== 4. Verifying all 6 live AWS remediations directly via AWS CLI ==="
# 4.1 Rogue SSH rule gone
SSH_COUNT="$(aws ec2 describe-security-groups --region "$REGION" --group-ids "$SG_ID" \
  --query 'length(SecurityGroups[0].IpPermissions[?FromPort==`22`])' --output text)"
[[ "$SSH_COUNT" == "0" ]]
# 4.2 S3 Public Access Block restored
PAB_BLOCK="$(aws s3api get-public-access-block --region "$REGION" --bucket "$BUCKET_NAME" \
  --query 'PublicAccessBlockConfiguration.BlockPublicAcls' --output text)"
[[ "$PAB_BLOCK" == "True" || "$PAB_BLOCK" == "true" ]]
# 4.3 IAM inline policy restored (no s3:ListAllMyBuckets)
IAM_DOC="$(aws iam get-role-policy --role-name "$ROLE_NAME" --policy-name least-privilege --query 'PolicyDocument' --output json)"
! grep -q "ListAllMyBuckets" <<< "$IAM_DOC"
# 4.4 SQS attributes restored
SQS_VIS="$(aws sqs get-queue-attributes --region "$REGION" --queue-url "$QUEUE_URL" --attribute-names VisibilityTimeout --query 'Attributes.VisibilityTimeout' --output text)"
[[ "$SQS_VIS" == "30" ]]
# 4.5 Lambda memory/timeout restored
L_MEM="$(aws lambda get-function-configuration --region "$REGION" --function-name "$LAMBDA_NAME" --query 'MemorySize' --output text)"
[[ "$L_MEM" == "128" ]]
# 4.6 Deleted SSM parameter recreated!
SSM_VAL="$(aws ssm get-parameter --region "$REGION" --name "$SSM_V1_NAME" --query 'Parameter.Value' --output text)"
[[ "$SSM_VAL" == "config-v1" ]]
echo "All 6 live structural/security/deletion remediations verified via AWS CLI!"

echo "=== 5. ROUND B: Applying v1 -> v2 IR evolution (cascading REPLACE + Lambda v2 + CREATE + DELETE) ==="
ACTIVE_IR="$IR_V2"
PLAN_B="$(./zig-out/bin/substate plan "$IR_V2" --db "$DB_PATH")"
echo "$PLAN_B" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "REPLACE.*net/subnet" <<< "$PLAN_B"
grep -q "REPLACE.*net/rta" <<< "$PLAN_B"
grep -q "UPDATE.*app/lambda/fn" <<< "$PLAN_B"
grep -q "CREATE.*app/ssm/subnet_ref" <<< "$PLAN_B"
grep -q "DELETE.*app/ssm/param" <<< "$PLAN_B"

APPLY_B="$(./zig-out/bin/substate apply "$IR_V2" --db "$DB_PATH")"
echo "$APPLY_B"
grep -q "created=1" <<< "$APPLY_B"
grep -q "updated=1" <<< "$APPLY_B"
grep -q "replaced=2" <<< "$APPLY_B"
grep -q "deleted=1" <<< "$APPLY_B"

echo "=== 6. Verifying v2 live AWS state (new subnet ID, Lambda v2 invoke, new SSM ref, old SSM deleted) ==="
NEW_SUBNET_ID="$(aws ec2 describe-subnets --region "$REGION" --filters "Name=tag:Name,Values=substate-cdrift-subnet-v2-${SUFFIX}" --query 'Subnets[0].SubnetId' --output text)"
echo "Subnet replaced: ${OLD_SUBNET_ID} -> ${NEW_SUBNET_ID}"
[[ -n "$NEW_SUBNET_ID" && "$NEW_SUBNET_ID" != "None" && "$NEW_SUBNET_ID" != "$OLD_SUBNET_ID" ]]

STORED_SUBNET_REF="$(aws ssm get-parameter --region "$REGION" --name "$SSM_SUBNET_REF" --query 'Parameter.Value' --output text)"
echo "SSM ref parameter value: ${STORED_SUBNET_REF}"
[[ "$STORED_SUBNET_REF" == "$NEW_SUBNET_ID" ]]

aws lambda invoke --region "$REGION" --function-name "$LAMBDA_NAME" "${WORK_DIR}/v2-out.json" >/dev/null
V2_RESP="$(cat "${WORK_DIR}/v2-out.json")"
echo "v2 Lambda output: ${V2_RESP}"
[[ "$(jq -r '.version' <<< "$V2_RESP")" == "v2" ]]
[[ "$(jq -r '.extra' <<< "$V2_RESP")" == "added-in-v2" ]]

if aws ssm get-parameter --region "$REGION" --name "$SSM_V1_NAME" >/dev/null 2>&1; then
  echo "FAIL: removed SSM parameter ${SSM_V1_NAME} still exists in AWS!" >&2
  exit 1
fi
echo "Confirmed removed SSM parameter ${SSM_V1_NAME} was cleanly deleted in AWS!"

REFRESH_FINAL="$(./zig-out/bin/substate plan "$IR_V2" --db "$DB_PATH" --refresh)"
echo "$REFRESH_FINAL" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_FINAL"

echo "=== PASS: Complex Drift (6 structural/security/deletion drifts) & Multi-Version IR Evolution (v1->v2) E2E succeeded! ==="
