#!/usr/bin/env bash
set -euo pipefail

# Live AWS Proof #1: End-to-end CloudTrail -> EventBridge -> SQS -> substate observe AUTO-DELIVERY.
# NO synthetic SQS injection: creates a disposable 1st management trail ($0 free tier, single region,
# management events only, zero Data Events / Insights), mutates an S3 bucket out-of-band via AWS CLI,
# and waits for AWS CloudTrail itself to deliver the PutBucketTagging event through EventBridge -> SQS
# into `substate observe --sqs-queue-url ... --drifted-only --once`, then remediates & destroys everything.
#
# Guardrail (AGENTS.md #2): Refuses to run if a CloudTrail trail already exists in the region so it
# can NEVER create a billable second management trail copy.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-cloudtrail-observe-e2e.sh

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

# AGENTS.md Rule #2: NEVER create a second CloudTrail management trail.
EXISTING_TRAILS="$(aws cloudtrail describe-trails --region "$REGION" --include-shadow-trails --query 'length(trailList)' --output text)"
if [[ "$EXISTING_TRAILS" != "0" ]]; then
  echo "ABORT (AGENTS.md #2): Region ${REGION} already has ${EXISTING_TRAILS} CloudTrail trail(s)." >&2
  echo "Refusing to create a second management trail copy. Use scripts/aws-observe-e2e.sh instead." >&2
  exit 1
fi

PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
SUFFIX="$(date +%s)-$(( RANDOM % 9000 + 1000 ))"

LOG_BUCKET="substate-ct-logs-${SUFFIX}"
TRAIL_NAME="substate-ct-trail-${SUFFIX}"
RULE_NAME="substate-ct-rule-${SUFFIX}"
QUEUE_NAME="substate-ct-q-${SUFFIX}"
TARGET_BUCKET="substate-ct-target-${SUFFIX}"

QUEUE_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:${QUEUE_NAME}"
RULE_ARN="arn:aws:events:${REGION}:${ACCOUNT_ID}:rule/${RULE_NAME}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-ct-observe-XXXXXX)"
DB_PATH="${WORK_DIR}/ct-observe.db"
IR_PATH="${WORK_DIR}/ct-observe.json"

cleanup() {
  echo "--- Cleanup: destroying disposable CloudTrail + EventBridge + SQS + S3 resources ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  aws cloudtrail delete-trail --name "$TRAIL_NAME" --region "$REGION" >/dev/null 2>&1 || true
  aws events remove-targets --rule "$RULE_NAME" --ids substate-sqs --region "$REGION" >/dev/null 2>&1 || true
  aws events delete-rule --name "$RULE_NAME" --region "$REGION" >/dev/null 2>&1 || true
  local qurl
  qurl="$(aws sqs get-queue-url --queue-name "$QUEUE_NAME" --region "$REGION" --query QueueUrl --output text 2>/dev/null || true)"
  if [[ -n "$qurl" ]]; then
    aws sqs delete-queue --queue-url "$qurl" --region "$REGION" >/dev/null 2>&1 || true
  fi
  aws s3 rb "s3://${LOG_BUCKET}" --force --region "$REGION" >/dev/null 2>&1 || true
  aws s3 rb "s3://${TARGET_BUCKET}" --force --region "$REGION" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:observe": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "ct/s3/logs",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${LOG_BUCKET}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "test": "cloudtrail-auto-delivery" }
      }
    },
    {
      "id": "ct/s3/policy",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_s3_bucket_policy",
      "config": {
        "bucket": { "\$ref": "ct/s3/logs", "attr": "id" },
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"AWSCloudTrailAclCheck\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:GetBucketAcl\",\"Resource\":\"arn:aws:s3:::${LOG_BUCKET}\"},{\"Sid\":\"AWSCloudTrailWrite\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::${LOG_BUCKET}/AWSLogs/${ACCOUNT_ID}/*\",\"Condition\":{\"StringEquals\":{\"s3:x-amz-acl\":\"bucket-owner-full-control\"}}}]}"
      }
    },
    {
      "id": "ct/trail/mgmt",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_cloudtrail",
      "depends_on": ["ct/s3/policy"],
      "config": {
        "name": "${TRAIL_NAME}",
        "s3_bucket_name": { "\$ref": "ct/s3/logs", "attr": "id" },
        "is_multi_region_trail": false,
        "include_global_service_events": false,
        "enable_logging": true,
        "tags": { "managed_by": "substate", "test": "cloudtrail-auto-delivery" }
      }
    },
    {
      "id": "observe/eb/rule",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_cloudwatch_event_rule",
      "config": {
        "name": "${RULE_NAME}",
        "state": "ENABLED",
        "description": "Option B live CloudTrail auto-delivery test (readOnly=false mutating S3 calls)",
        "event_pattern": "{\"detail-type\":[\"AWS API Call via CloudTrail\"],\"detail\":{\"readOnly\":[false],\"eventSource\":[\"s3.amazonaws.com\"]}}",
        "tags": { "managed_by": "substate", "test": "cloudtrail-auto-delivery" }
      }
    },
    {
      "id": "observe/sqs/events",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_sqs_queue",
      "depends_on": ["observe/eb/rule"],
      "config": {
        "name": "${QUEUE_NAME}",
        "receive_wait_time_seconds": 20,
        "message_retention_seconds": 86400,
        "visibility_timeout_seconds": 60,
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"AllowEventBridge\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"events.amazonaws.com\"},\"Action\":\"sqs:SendMessage\",\"Resource\":\"${QUEUE_ARN}\",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"${RULE_ARN}\"}}}]}",
        "tags": { "managed_by": "substate", "test": "cloudtrail-auto-delivery" }
      }
    },
    {
      "id": "observe/eb/target",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_cloudwatch_event_target",
      "config": {
        "rule": { "\$ref": "observe/eb/rule", "attr": "name" },
        "target_id": "substate-sqs",
        "arn": { "\$ref": "observe/sqs/events", "attr": "arn" }
      }
    },
    {
      "id": "observe/s3/target",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_s3_bucket",
      "depends_on": ["ct/trail/mgmt", "observe/eb/target"],
      "config": {
        "bucket": "${TARGET_BUCKET}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "env": "sandbox" }
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning 1st free CloudTrail trail + EventBridge -> SQS + target S3 bucket ==="
./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH"

QUEUE_URL="$(aws sqs get-queue-url --queue-name "$QUEUE_NAME" --region "$REGION" --query QueueUrl --output text)"
echo "Waiting 20s for brand-new CloudTrail -> EventBridge pipeline warm-up..."
sleep 20

echo "=== 2. Performing REAL out-of-band aws s3api put-bucket-tagging + polling SQS (ZERO synthetic events) ==="
DRIFT_FOUND=0
for round in 1 2 3 4; do
  echo "  Round ${round}/4: applying real out-of-band PutBucketTagging on target bucket..."
  aws s3api put-bucket-tagging \
    --bucket "$TARGET_BUCKET" \
    --region "$REGION" \
    --tagging "TagSet=[{Key=managed_by,Value=substate},{Key=env,Value=sandbox},{Key=drift,Value=live-cloudtrail-r${round}}]"

  for poll in 1 2; do
    echo "    SQS long-poll ${poll}/2 (WaitTimeSeconds=20)..."
    OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" \
      --db "$DB_PATH" \
      --sqs-queue-url "$QUEUE_URL" \
      --region "$REGION" \
      --wait-sec 20 \
      --drifted-only \
      --once)"
    echo "$OBS_OUT"
    if grep -q "drifted=1" <<< "$OBS_OUT"; then
      DRIFT_FOUND=1
      break 2
    fi
  done
done

if [[ "$DRIFT_FOUND" -ne 1 ]]; then
  echo "FAIL: Native CloudTrail -> EventBridge -> SQS event did not trigger drifted=1." >&2
  exit 1
fi

echo "=== 4. Confirming substate status shows DRIFTED and plan schedules UPDATE ==="
STATUS_OUT="$(./zig-out/bin/substate status --db "$DB_PATH")"
echo "$STATUS_OUT"
grep -q "observe/s3/target.*\[DRIFTED\]" <<< "$STATUS_OUT"

PLAN_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_OUT"
grep -q "UPDATE.*observe/s3/target" <<< "$PLAN_OUT"

echo "=== 5. Remediating live drift via substate apply and verifying zero-diff refresh ==="
APPLY_OUT="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_OUT"
grep -q "updated=1" <<< "$APPLY_OUT"

REFRESH_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_OUT"
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_OUT"

echo "=== PASS: Proof #1 (Native AWS CloudTrail -> EventBridge -> SQS -> substate observe) succeeded! ==="
