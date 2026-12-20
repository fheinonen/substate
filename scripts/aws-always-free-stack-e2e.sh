#!/usr/bin/env bash
set -euo pipefail

# Live AWS Permanent Always-Free Multi-Service Stack E2E Test ($0.00 cost, auto-cleans on exit).
#
# Provisions 14 real AWS resources across 8 distinct Always-Free services in a single `substate` DAG:
#   - Amazon DynamoDB (nested attribute, global_secondary_index, ttl blocks)
#   - AWS Lambda (Python 3.12 arm64 zip deploy + $ref env var) + Lambda Function URL
#   - Amazon CloudWatch Log Group + Metric Alarm ($ref to Lambda function_name)
#   - Amazon SNS Topic -> Amazon SQS Queue (long-polling) Subscription fan-out
#   - AWS SSM Parameter Store (Standard tier SecureString — tests Sensitive handling)
#   - AWS Step Functions (Standard State Machine + IAM execution role)
#   - Amazon Cognito User Pool (nested password_policy) + User Pool Client
#
# Also executes live data-plane smoke tests (Lambda invoke, SNS->SQS publish/receive,
# Step Functions execution, DynamoDB put/get), verifies zero-diff `--refresh` across all 14
# resources, injects out-of-band drift on SSM SecureString + Lambda tags, catches via
# `substate observe --once`, surgically remediates (`updated=2, noop=12`), and destroys all 14.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-always-free-stack-e2e.sh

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

DDB_TABLE="substate-free-ddb-${SUFFIX}"
LAMBDA_ROLE="substate-free-lambda-role-${SUFFIX}"
LAMBDA_NAME="substate-free-fn-${SUFFIX}"
ALARM_NAME="substate-free-alarm-${SUFFIX}"
SNS_NAME="substate-free-topic-${SUFFIX}"
SQS_NAME="substate-free-q-${SUFFIX}"
SSM_NAME="/substate/free-e2e/${SUFFIX}/secret"
SFN_ROLE="substate-free-sfn-role-${SUFFIX}"
SFN_NAME="substate-free-sfn-${SUFFIX}"
COGNITO_NAME="substate-free-pool-${SUFFIX}"

SNS_ARN="arn:aws:sns:${REGION}:${ACCOUNT_ID}:${SNS_NAME}"
SQS_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:${SQS_NAME}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-free-stack-XXXXXX)"
DB_PATH="${WORK_DIR}/free-stack.db"
IR_PATH="${WORK_DIR}/free-stack.json"
ZIP_PATH="${WORK_DIR}/lambda.zip"

# Build minimal Python 3.12 Lambda zip package (zero external deps).
python3 - "$ZIP_PATH" <<'PYEOF'
import sys, zipfile
code = '''import json, os
def handler(event, context):
    return {"status": "ok", "table": os.environ.get("TABLE_NAME", ""), "echo": event.get("ping", "")}
'''
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("index.py", code)
PYEOF
ZIP_SHA256="$(openssl dgst -sha256 -binary "$ZIP_PATH" | base64 -w0)"

cleanup() {
  echo "--- Cleanup: destroying all 14 disposable Always-Free AWS resources ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:free": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "stack/ddb/table",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_dynamodb_table",
      "config": {
        "name": "${DDB_TABLE}",
        "billing_mode": "PROVISIONED",
        "read_capacity": 1,
        "write_capacity": 1,
        "hash_key": "pk",
        "range_key": "sk",
        "attribute": [
          { "name": "pk", "type": "S" },
          { "name": "sk", "type": "S" },
          { "name": "gsi_pk", "type": "S" }
        ],
        "global_secondary_index": [
          {
            "name": "gsi1",
            "hash_key": "gsi_pk",
            "projection_type": "KEYS_ONLY",
            "read_capacity": 1,
            "write_capacity": 1
          }
        ],
        "ttl": [
          {
            "attribute_name": "expires_at",
            "enabled": true
          }
        ],
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/iam/lambda_role",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_iam_role",
      "config": {
        "name": "${LAMBDA_ROLE}",
        "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}",
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/cw/log_group",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_cloudwatch_log_group",
      "config": {
        "name": "/aws/lambda/${LAMBDA_NAME}",
        "retention_in_days": 1,
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/lambda/fn",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_lambda_function",
      "depends_on": ["stack/cw/log_group"],
      "config": {
        "function_name": "${LAMBDA_NAME}",
        "role": { "\$ref": "stack/iam/lambda_role", "attr": "arn" },
        "runtime": "python3.12",
        "architectures": ["arm64"],
        "handler": "index.handler",
        "filename": "${ZIP_PATH}",
        "source_code_hash": "${ZIP_SHA256}",
        "memory_size": 128,
        "timeout": 10,
        "environment": [
          {
            "variables": {
              "TABLE_NAME": { "\$ref": "stack/ddb/table", "attr": "name" },
              "APP_ENV": "sandbox"
            }
          }
        ],
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/lambda/url",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_lambda_function_url",
      "config": {
        "function_name": { "\$ref": "stack/lambda/fn", "attr": "function_name" },
        "authorization_type": "AWS_IAM"
      }
    },
    {
      "id": "stack/cw/alarm",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_cloudwatch_metric_alarm",
      "config": {
        "alarm_name": "${ALARM_NAME}",
        "comparison_operator": "GreaterThanThreshold",
        "evaluation_periods": 1,
        "metric_name": "Errors",
        "namespace": "AWS/Lambda",
        "period": 60,
        "statistic": "Sum",
        "threshold": 1,
        "treat_missing_data": "notBreaching",
        "dimensions": {
          "FunctionName": { "\$ref": "stack/lambda/fn", "attr": "function_name" }
        },
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/sns/topic",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_sns_topic",
      "config": {
        "name": "${SNS_NAME}",
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/sqs/queue",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_sqs_queue",
      "depends_on": ["stack/sns/topic"],
      "config": {
        "name": "${SQS_NAME}",
        "receive_wait_time_seconds": 20,
        "message_retention_seconds": 86400,
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"AllowSNSToSQS\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"sns.amazonaws.com\"},\"Action\":\"sqs:SendMessage\",\"Resource\":\"${SQS_ARN}\",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"${SNS_ARN}\"}}}]}",
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/sns/sub",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_sns_topic_subscription",
      "config": {
        "topic_arn": { "\$ref": "stack/sns/topic", "attr": "arn" },
        "protocol": "sqs",
        "endpoint": { "\$ref": "stack/sqs/queue", "attr": "arn" },
        "raw_message_delivery": true
      }
    },
    {
      "id": "stack/ssm/secret",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_ssm_parameter",
      "config": {
        "name": "${SSM_NAME}",
        "type": "SecureString",
        "tier": "Standard",
        "value": "substate-secret-v1-${SUFFIX}",
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/iam/sfn_role",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_iam_role",
      "config": {
        "name": "${SFN_ROLE}",
        "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"states.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}",
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/sfn/workflow",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_sfn_state_machine",
      "config": {
        "name": "${SFN_NAME}",
        "type": "STANDARD",
        "role_arn": { "\$ref": "stack/iam/sfn_role", "attr": "arn" },
        "definition": "{\"Comment\":\"Substate Always-Free Smoke Test\",\"StartAt\":\"PassStep\",\"States\":{\"PassStep\":{\"Type\":\"Pass\",\"Result\":{\"ok\":true},\"End\":true}}}",
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/cognito/pool",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_cognito_user_pool",
      "config": {
        "name": "${COGNITO_NAME}",
        "password_policy": [
          {
            "minimum_length": 12,
            "require_lowercase": true,
            "require_numbers": true,
            "require_symbols": false,
            "require_uppercase": true,
            "temporary_password_validity_days": 7
          }
        ],
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "stack/cognito/client",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:free",
      "type": "aws_cognito_user_pool_client",
      "config": {
        "name": "web-client",
        "user_pool_id": { "\$ref": "stack/cognito/pool", "attr": "id" },
        "generate_secret": false,
        "explicit_auth_flows": ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning 14 Always-Free AWS resources across 8 services via substate apply ==="
APPLY_1="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_1"
grep -q "created=14" <<< "$APPLY_1"

echo "=== 2. Live data-plane smoke tests (Lambda invoke, SNS->SQS, Step Functions, DynamoDB) ==="
# 2a. Lambda invoke (verifies $ref TABLE_NAME env var reached live function)
aws lambda invoke --region "$REGION" --function-name "$LAMBDA_NAME" \
  --cli-binary-format raw-in-base64-out --payload '{"ping":"substate"}' "${WORK_DIR}/lambda-out.json" >/dev/null
LAMBDA_RESP="$(cat "${WORK_DIR}/lambda-out.json")"
echo "Lambda invoke response: ${LAMBDA_RESP}"
[[ "$(jq -r '.status' <<< "$LAMBDA_RESP")" == "ok" ]]
[[ "$(jq -r '.table' <<< "$LAMBDA_RESP")" == "$DDB_TABLE" ]]

# 2b. SNS -> SQS fan-out delivery
QUEUE_URL="$(aws sqs get-queue-url --region "$REGION" --queue-name "$SQS_NAME" --query QueueUrl --output text)"
aws sns publish --region "$REGION" --topic-arn "$SNS_ARN" --message "hello-from-substate-sns" >/dev/null
SQS_BODY="$(aws sqs receive-message --region "$REGION" --queue-url "$QUEUE_URL" --wait-time-seconds 10 --query 'Messages[0].Body' --output text)"
echo "SNS -> SQS received body: ${SQS_BODY}"
[[ "$SQS_BODY" == "hello-from-substate-sns" ]]

# 2c. Step Functions execution
SFN_ARN="arn:aws:states:${REGION}:${ACCOUNT_ID}:stateMachine:${SFN_NAME}"
EXEC_ARN="$(aws stepfunctions start-execution --region "$REGION" --state-machine-arn "$SFN_ARN" --query executionArn --output text)"
sleep 2
SFN_STATUS="$(aws stepfunctions describe-execution --region "$REGION" --execution-arn "$EXEC_ARN" --query status --output text)"
echo "Step Functions execution status: ${SFN_STATUS}"
[[ "$SFN_STATUS" == "SUCCEEDED" ]]

# 2d. DynamoDB PutItem + GetItem
aws dynamodb put-item --region "$REGION" --table-name "$DDB_TABLE" \
  --item '{"pk":{"S":"node#1"},"sk":{"S":"v1"},"gsi_pk":{"S":"acct#1"}}'
DDB_PK="$(aws dynamodb get-item --region "$REGION" --table-name "$DDB_TABLE" \
  --key '{"pk":{"S":"node#1"},"sk":{"S":"v1"}}' --query 'Item.pk.S' --output text)"
echo "DynamoDB GetItem pk: ${DDB_PK}"
[[ "$DDB_PK" == "node#1" ]]

echo "=== 3. Verifying zero-diff --refresh across ALL 14 live resources ==="
REFRESH_1="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_1" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_1"

echo "=== 4. Injecting out-of-band drift on SSM SecureString + Lambda tags, catching via observe, & remediating ==="
aws ssm put-parameter --region "$REGION" --name "$SSM_NAME" --type SecureString --value "tampered-value" --overwrite >/dev/null
LAMBDA_ARN="arn:aws:lambda:${REGION}:${ACCOUNT_ID}:function:${LAMBDA_NAME}"
aws lambda tag-resource --region "$REGION" --resource "$LAMBDA_ARN" --tags drift=console-edit

OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" --db "$DB_PATH" --once)"
echo "$OBS_OUT"
! grep -q "drifted=0" <<< "$OBS_OUT"

PLAN_DRIFT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_DRIFT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "2 mutations, 2 drifted" <<< "$PLAN_DRIFT"
grep -q "UPDATE.*stack/ssm/secret.*\[DRIFTED\]" <<< "$PLAN_DRIFT"
grep -q "UPDATE.*stack/lambda/fn.*\[DRIFTED\]" <<< "$PLAN_DRIFT"

APPLY_2="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_2"
grep -q "updated=2" <<< "$APPLY_2"
grep -q "replaced=0" <<< "$APPLY_2"
grep -q "noop=12" <<< "$APPLY_2"

RESTORED_VAL="$(aws ssm get-parameter --region "$REGION" --name "$SSM_NAME" --with-decryption --query 'Parameter.Value' --output text)"
[[ "$RESTORED_VAL" == "substate-secret-v1-${SUFFIX}" ]]

REFRESH_2="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_2" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_2"

echo "=== PASS: Live Always-Free 14-resource 8-service AWS stack E2E succeeded! ==="
