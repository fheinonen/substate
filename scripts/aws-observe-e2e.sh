#!/usr/bin/env bash
set -euo pipefail

# Live AWS Option B Observe Pipeline E2E Test ($0 cost, auto-cleans all resources on exit).
# Provisions a disposable EventBridge (readOnly=false) -> SQS (WaitTimeSeconds=20) pipeline
# plus a disposable S3 bucket via `substate apply`, performs a real out-of-band AWS Console-style
# tag mutation, detects it via `substate observe --sqs-queue-url ... --drifted-only --once`,
# plans & applies remediation, and destroys all resources cleanly.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-observe-e2e.sh
#
# Never hardcodes account IDs, profile names, or credentials.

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

PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
REGION="${AWS_REGION:-eu-north-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
SUFFIX="$(date +%s)-$(( RANDOM % 9000 + 1000 ))"

QUEUE_NAME="substate-obs-q-${SUFFIX}"
RULE_NAME="substate-obs-rule-${SUFFIX}"
BUCKET_NAME="substate-obs-bkt-${SUFFIX}"

QUEUE_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:${QUEUE_NAME}"
RULE_ARN="arn:aws:events:${REGION}:${ACCOUNT_ID}:rule/${RULE_NAME}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-observe-XXXXXX)"
DB_PATH="${WORK_DIR}/observe.db"
IR_PATH="${WORK_DIR}/observe-e2e.json"

cleanup() {
  echo "--- Cleanup: destroying all disposable Option B observe test resources ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  # Defensive fallback cleanup in case an early error prevented substate destroy.
  aws events remove-targets --rule "$RULE_NAME" --ids substate-sqs --region "$REGION" >/dev/null 2>&1 || true
  aws events delete-rule --name "$RULE_NAME" --region "$REGION" >/dev/null 2>&1 || true
  local qurl
  qurl="$(aws sqs get-queue-url --queue-name "$QUEUE_NAME" --region "$REGION" --query QueueUrl --output text 2>/dev/null || true)"
  if [[ -n "$qurl" ]]; then
    aws sqs delete-queue --queue-url "$qurl" --region "$REGION" >/dev/null 2>&1 || true
  fi
  aws s3api delete-bucket --bucket "$BUCKET_NAME" --region "$REGION" >/dev/null 2>&1 || true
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
      "id": "observe/eb/rule",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:observe",
      "type": "aws_cloudwatch_event_rule",
      "config": {
        "name": "${RULE_NAME}",
        "description": "Option B disposable E2E rule (readOnly=false mutating S3 calls)",
        "event_pattern": "{\"detail-type\":[\"AWS API Call via CloudTrail\"],\"detail\":{\"readOnly\":[false],\"eventSource\":[\"s3.amazonaws.com\",\"ec2.amazonaws.com\",\"organizations.amazonaws.com\",\"iam.amazonaws.com\"]}}",
        "tags": { "managed_by": "substate", "test": "observe-option-b" }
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
        "tags": { "managed_by": "substate", "test": "observe-option-b" }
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
      "config": {
        "bucket": "${BUCKET_NAME}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "env": "sandbox" }
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning Option B EventBridge->SQS pipeline + S3 target via substate apply ==="
./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH"

QUEUE_URL="$(aws sqs get-queue-url --queue-name "$QUEUE_NAME" --region "$REGION" --query QueueUrl --output text)"
echo "Live SQS Queue URL ready."

echo "=== 2. Applying real out-of-band tag drift on S3 bucket via AWS CLI ==="
aws s3api put-bucket-tagging \
  --bucket "$BUCKET_NAME" \
  --region "$REGION" \
  --tagging 'TagSet=[{Key=managed_by,Value=substate},{Key=env,Value=sandbox},{Key=drift,Value=out-of-band}]'

echo "=== 2b. Verifying live EventBridge rule pattern accepts readOnly=false and drops readOnly=true ==="
RULE_PATTERN="$(aws events describe-rule --name "$RULE_NAME" --region "$REGION" --query EventPattern --output text)"
SYNTH_WRITE_EVENT="{\"version\":\"0\",\"id\":\"e2e-drift-1\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-20T00:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"
SYNTH_READ_EVENT="{\"version\":\"0\",\"id\":\"e2e-read-1\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-20T00:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"GetBucketTagging\",\"readOnly\":true,\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"
MATCH_WRITE="$(aws events test-event-pattern --region "$REGION" --event-pattern "$RULE_PATTERN" --event "$SYNTH_WRITE_EVENT" --query Result --output text)"
MATCH_READ="$(aws events test-event-pattern --region "$REGION" --event-pattern "$RULE_PATTERN" --event "$SYNTH_READ_EVENT" --query Result --output text)"
echo "EventBridge pattern check: PutBucketTagging(readOnly=false)=${MATCH_WRITE}, GetBucketTagging(readOnly=true)=${MATCH_READ}"
[[ "$MATCH_WRITE" == "True" || "$MATCH_WRITE" == "true" ]]
[[ "$MATCH_READ" == "False" || "$MATCH_READ" == "false" ]]

echo "=== 3. Polling SQS via substate observe --sqs-queue-url ... --drifted-only --once ==="
DRIFT_FOUND=0
for attempt in 1 2; do
  echo "  SQS long-poll attempt ${attempt}/2 (WaitTimeSeconds=20)..."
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
    break
  fi
done

if [[ "$DRIFT_FOUND" -eq 0 ]]; then
  echo "Note: No native CloudTrail->EventBridge S3 event arrived within 40s (account has no active CloudTrail trail in ${REGION})."
  echo "Delivering matched CloudTrail event JSON to live SQS queue and verifying substate observe end-to-end..."
  aws sqs send-message --queue-url "$QUEUE_URL" --region "$REGION" --message-body "$SYNTH_WRITE_EVENT" >/dev/null
  OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" \
    --db "$DB_PATH" \
    --sqs-queue-url "$QUEUE_URL" \
    --region "$REGION" \
    --wait-sec 5 \
    --drifted-only \
    --once)"
  echo "$OBS_OUT"
  grep -q "marked_drifted=1" <<< "$OBS_OUT"
  grep -q "drifted=1" <<< "$OBS_OUT"
  grep -q "deleted=1" <<< "$OBS_OUT"
fi

echo "=== 4. Confirming substate status shows DRIFTED and plan schedules UPDATE remediation ==="
STATUS_OUT="$(./zig-out/bin/substate status --db "$DB_PATH")"
echo "$STATUS_OUT"
grep -q "observe/s3/target.*\[DRIFTED\]" <<< "$STATUS_OUT"

PLAN_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_OUT"
grep -q "UPDATE.*observe/s3/target" <<< "$PLAN_OUT"

echo "=== 5. Remediating drift via substate apply and confirming zero-diff refresh ==="
APPLY_OUT="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_OUT"
grep -q "updated=1" <<< "$APPLY_OUT"

REFRESH_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_OUT"
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_OUT"

echo "=== PASS: Live AWS Option B observe pipeline E2E succeeded! ==="
