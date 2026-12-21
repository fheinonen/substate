#!/usr/bin/env bash
set -euo pipefail

# Live AWS Proof #2: True Cross-Account STS AssumeRole + Cross-Account EventBridge -> SQS Observe
# across TWO REAL AWS Accounts in your AWS Organization ($0 cost, auto-cleans both accounts on exit).
#
# What it proves live in a single unified substate Graph IR:
#   1. Provider multiplexing: aws:mgmt (management account) + aws:workload (STS AssumeRole into 2nd account).
#   2. Single `substate apply` provisions resources in BOTH real AWS accounts simultaneously:
#      - Management account: EventBridge bus policy, EventBridge rule, long-polled SQS queue, S3 bucket.
#      - Workload account (via STS AssumeRole): 1st free CloudTrail trail, IAM EventBridge-forward role,
#        source-filtered EventBridge rule (readOnly=false, AGENTS.md #4) targeting Management default bus,
#        and a workload S3 bucket.
#   3. Real out-of-band `aws s3api put-bucket-tagging` inside Account B (workload) triggers:
#        Account B CloudTrail -> Account B EventBridge (filtered) -> CROSS-ACCOUNT to Account A EventBridge
#        -> Account A SQS -> `substate observe --sqs-queue-url ... --drifted-only --once`
#        -> cross-account `resource.read` via STS AssumeRole -> marks ONLY Account B's bucket DRIFTED.
#   4. `substate apply` remediates Account B's bucket via STS AssumeRole, verifies zero-diff refresh
#      across both accounts, and `trap cleanup EXIT` destroys ALL disposable resources in BOTH accounts.
#
# Usage:
#   AWS_PROFILE=<mgmt-profile> [SUBSTATE_WORKLOAD_ACCOUNT_ID=<id>] ./scripts/aws-multi-account-e2e.sh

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
MGMT_ACCT="$(aws sts get-caller-identity --query Account --output text)"
WORKLOAD_ROLE_NAME="${SUBSTATE_WORKLOAD_ROLE_NAME:-OrganizationAccountAccessRole}"

if [[ -n "${SUBSTATE_WORKLOAD_ACCOUNT_ID:-}" ]]; then
  WORKLOAD_ACCT="$SUBSTATE_WORKLOAD_ACCOUNT_ID"
else
  WORKLOAD_ACCT="$(aws organizations list-accounts \
    --query "Accounts[?Status=='ACTIVE' && Id!='${MGMT_ACCT}'].Id | [0]" \
    --output text)"
fi

if [[ -z "$WORKLOAD_ACCT" || "$WORKLOAD_ACCT" == "None" ]]; then
  echo "No active 2nd AWS Organization member account found. Set SUBSTATE_WORKLOAD_ACCOUNT_ID or create a sandbox account." >&2
  exit 1
fi

WORKLOAD_ROLE_ARN="arn:aws:iam::${WORKLOAD_ACCT}:role/${WORKLOAD_ROLE_NAME}"
echo "Resolved 2 distinct AWS accounts in ${REGION} (management + workload via STS AssumeRole)."

# Assume role into workload account for guardrail check, out-of-band drift edit, and defensive cleanup.
assume_workload() {
  local creds
  creds="$(aws sts assume-role \
    --role-arn "$WORKLOAD_ROLE_ARN" \
    --role-session-name "substate-multi-acct-helper" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text)"
  local ak sk st
  read -r ak sk st <<< "$creds"
  env -u AWS_PROFILE AWS_ACCESS_KEY_ID="$ak" AWS_SECRET_ACCESS_KEY="$sk" AWS_SESSION_TOKEN="$st" "$@"
}

# AGENTS.md Rule #2: NEVER create a second CloudTrail trail in workload account.
WORKLOAD_TRAILS="$(assume_workload aws cloudtrail describe-trails --region "$REGION" --include-shadow-trails --query 'length(trailList)' --output text)"
if [[ "$WORKLOAD_TRAILS" != "0" ]]; then
  echo "ABORT (AGENTS.md #2): Workload account already has ${WORKLOAD_TRAILS} CloudTrail trail(s) in ${REGION}." >&2
  exit 1
fi

PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
SUFFIX="$(date +%s)-$(( RANDOM % 9000 + 1000 ))"

MGMT_BUCKET="substate-xa-mgmt-bkt-${SUFFIX}"
MGMT_RULE="substate-xa-mgmt-rule-${SUFFIX}"
MGMT_QUEUE="substate-xa-mgmt-q-${SUFFIX}"
MGMT_BUS_SID="SubstateAllowWorkloadPutEvents${SUFFIX//-/}"

WL_LOG_BUCKET="substate-xa-wl-ctlogs-${SUFFIX}"
WL_TRAIL="substate-xa-wl-trail-${SUFFIX}"
WL_FWD_ROLE="substate-xa-wl-eb-fwd-${SUFFIX}"
WL_RULE="substate-xa-wl-rule-${SUFFIX}"
WL_BUCKET="substate-xa-wl-bkt-${SUFFIX}"

MGMT_QUEUE_ARN="arn:aws:sqs:${REGION}:${MGMT_ACCT}:${MGMT_QUEUE}"
MGMT_RULE_ARN="arn:aws:events:${REGION}:${MGMT_ACCT}:rule/${MGMT_RULE}"
MGMT_BUS_ARN="arn:aws:events:${REGION}:${MGMT_ACCT}:event-bus/default"

WORK_DIR="$(mktemp -d /tmp/substate-aws-multi-acct-XXXXXX)"
DB_PATH="${WORK_DIR}/multi-acct.db"
IR_PATH="${WORK_DIR}/multi-acct.json"

cleanup() {
  echo "--- Cleanup: destroying disposable cross-account resources in BOTH AWS accounts ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  # Defensive cleanup in management account
  aws events remove-targets --rule "$MGMT_RULE" --ids mgmt-sqs --region "$REGION" >/dev/null 2>&1 || true
  aws events delete-rule --name "$MGMT_RULE" --region "$REGION" >/dev/null 2>&1 || true
  aws events remove-permission --statement-id "$MGMT_BUS_SID" --region "$REGION" >/dev/null 2>&1 || true
  local qurl
  qurl="$(aws sqs get-queue-url --queue-name "$MGMT_QUEUE" --region "$REGION" --query QueueUrl --output text 2>/dev/null || true)"
  if [[ -n "$qurl" ]]; then
    aws sqs delete-queue --queue-url "$qurl" --region "$REGION" >/dev/null 2>&1 || true
  fi
  aws s3 rb "s3://${MGMT_BUCKET}" --force --region "$REGION" >/dev/null 2>&1 || true

  # Defensive cleanup in workload account
  assume_workload aws cloudtrail delete-trail --name "$WL_TRAIL" --region "$REGION" >/dev/null 2>&1 || true
  assume_workload aws events remove-targets --rule "$WL_RULE" --ids fwd-to-mgmt-bus --region "$REGION" >/dev/null 2>&1 || true
  assume_workload aws events delete-rule --name "$WL_RULE" --region "$REGION" >/dev/null 2>&1 || true
  assume_workload aws iam delete-role-policy --role-name "$WL_FWD_ROLE" --policy-name allow-put-events >/dev/null 2>&1 || true
  assume_workload aws iam delete-role --role-name "$WL_FWD_ROLE" >/dev/null 2>&1 || true
  assume_workload aws s3 rb "s3://${WL_LOG_BUCKET}" --force --region "$REGION" >/dev/null 2>&1 || true
  assume_workload aws s3 rb "s3://${WL_BUCKET}" --force --region "$REGION" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:mgmt": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    },
    "aws:workload": {
      "binary": "${PROVIDER_BIN}",
      "config": {
        "region": "${REGION}",
        "assume_role": [
          {
            "role_arn": "${WORKLOAD_ROLE_ARN}",
            "session_name": "substate-multi-acct-e2e"
          }
        ]
      }
    }
  },
  "nodes": [
    {
      "id": "mgmt/s3/control",
      "account_id": "${MGMT_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:mgmt",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${MGMT_BUCKET}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "account_role": "management" }
      }
    },
    {
      "id": "mgmt/eb/permission",
      "account_id": "${MGMT_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:mgmt",
      "type": "aws_cloudwatch_event_permission",
      "config": {
        "principal": "${WORKLOAD_ACCT}",
        "statement_id": "${MGMT_BUS_SID}",
        "action": "events:PutEvents",
        "event_bus_name": "default"
      }
    },
    {
      "id": "mgmt/eb/rule",
      "account_id": "${MGMT_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:mgmt",
      "type": "aws_cloudwatch_event_rule",
      "config": {
        "name": "${MGMT_RULE}",
        "state": "ENABLED",
        "description": "Receive cross-account mutating CloudTrail S3 events (readOnly=false) from workload account",
        "event_pattern": "{\"account\":[\"${WORKLOAD_ACCT}\"],\"detail-type\":[\"AWS API Call via CloudTrail\"],\"detail\":{\"readOnly\":[false],\"eventSource\":[\"s3.amazonaws.com\"]}}",
        "tags": { "managed_by": "substate", "test": "cross-account" }
      }
    },
    {
      "id": "mgmt/sqs/events",
      "account_id": "${MGMT_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:mgmt",
      "type": "aws_sqs_queue",
      "depends_on": ["mgmt/eb/rule"],
      "config": {
        "name": "${MGMT_QUEUE}",
        "receive_wait_time_seconds": 20,
        "message_retention_seconds": 86400,
        "visibility_timeout_seconds": 60,
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"AllowMgmtEventBridge\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"events.amazonaws.com\"},\"Action\":\"sqs:SendMessage\",\"Resource\":\"${MGMT_QUEUE_ARN}\",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"${MGMT_RULE_ARN}\"}}}]}",
        "tags": { "managed_by": "substate", "test": "cross-account" }
      }
    },
    {
      "id": "mgmt/eb/target",
      "account_id": "${MGMT_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:mgmt",
      "type": "aws_cloudwatch_event_target",
      "config": {
        "rule": { "\$ref": "mgmt/eb/rule", "attr": "name" },
        "target_id": "mgmt-sqs",
        "arn": { "\$ref": "mgmt/sqs/events", "attr": "arn" }
      }
    },
    {
      "id": "workload/s3/ctlogs",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${WL_LOG_BUCKET}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "account_role": "workload" }
      }
    },
    {
      "id": "workload/s3/ctlogs_policy",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_s3_bucket_policy",
      "config": {
        "bucket": { "\$ref": "workload/s3/ctlogs", "attr": "id" },
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"AWSCloudTrailAclCheck\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:GetBucketAcl\",\"Resource\":\"arn:aws:s3:::${WL_LOG_BUCKET}\"},{\"Sid\":\"AWSCloudTrailWrite\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::${WL_LOG_BUCKET}/AWSLogs/${WORKLOAD_ACCT}/*\",\"Condition\":{\"StringEquals\":{\"s3:x-amz-acl\":\"bucket-owner-full-control\"}}}]}"
      }
    },
    {
      "id": "workload/ct/trail",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_cloudtrail",
      "depends_on": ["workload/s3/ctlogs_policy"],
      "config": {
        "name": "${WL_TRAIL}",
        "s3_bucket_name": { "\$ref": "workload/s3/ctlogs", "attr": "id" },
        "is_multi_region_trail": false,
        "include_global_service_events": false,
        "enable_logging": true,
        "tags": { "managed_by": "substate", "account_role": "workload" }
      }
    },
    {
      "id": "workload/iam/eb_fwd_role",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_iam_role",
      "config": {
        "name": "${WL_FWD_ROLE}",
        "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"events.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}",
        "tags": { "managed_by": "substate", "account_role": "workload" }
      }
    },
    {
      "id": "workload/iam/eb_fwd_policy",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_iam_role_policy",
      "config": {
        "name": "allow-put-events",
        "role": { "\$ref": "workload/iam/eb_fwd_role", "attr": "id" },
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"events:PutEvents\",\"Resource\":\"${MGMT_BUS_ARN}\"}]}"
      }
    },
    {
      "id": "workload/eb/rule",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_cloudwatch_event_rule",
      "config": {
        "name": "${WL_RULE}",
        "state": "ENABLED",
        "description": "Filter mutating S3 CloudTrail calls (readOnly=false) BEFORE cross-account delivery",
        "event_pattern": "{\"detail-type\":[\"AWS API Call via CloudTrail\"],\"detail\":{\"readOnly\":[false],\"eventSource\":[\"s3.amazonaws.com\"]}}",
        "tags": { "managed_by": "substate", "account_role": "workload" }
      }
    },
    {
      "id": "workload/eb/target",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_cloudwatch_event_target",
      "depends_on": ["mgmt/eb/permission", "workload/iam/eb_fwd_policy"],
      "config": {
        "rule": { "\$ref": "workload/eb/rule", "attr": "name" },
        "target_id": "fwd-to-mgmt-bus",
        "arn": "${MGMT_BUS_ARN}",
        "role_arn": { "\$ref": "workload/iam/eb_fwd_role", "attr": "arn" }
      }
    },
    {
      "id": "workload/s3/target",
      "account_id": "${WORKLOAD_ACCT}",
      "region": "${REGION}",
      "provider_key": "aws:workload",
      "type": "aws_s3_bucket",
      "depends_on": ["workload/ct/trail", "workload/eb/target", "mgmt/eb/target"],
      "config": {
        "bucket": "${WL_BUCKET}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "account_role": "workload", "env": "sandbox" }
      }
    }
  ]
}
EOF

echo "=== 1. Applying 13-node unified graph across TWO real AWS accounts (mgmt + workload via STS AssumeRole) ==="
./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH"

echo "=== 2. Confirming workload S3 bucket lives genuinely inside Account B via STS AssumeRole ==="
assume_workload aws s3api head-bucket --bucket "$WL_BUCKET" --region "$REGION"
echo "Verified: workload S3 bucket is live in Account B."

QUEUE_URL="$(aws sqs get-queue-url --queue-name "$MGMT_QUEUE" --region "$REGION" --query QueueUrl --output text)"
echo "Waiting 20s for Account B CloudTrail + IAM + cross-account EventBridge warm-up..."
sleep 20

echo "=== 3. Applying real out-of-band tag mutation in Account B & polling Account A SQS via substate observe ==="
DRIFT_FOUND=0
for round in 1 2 3 4; do
  echo "  Round ${round}/4: applying real PutBucketTagging inside Account B (workload)..."
  assume_workload aws s3api put-bucket-tagging \
    --bucket "$WL_BUCKET" \
    --region "$REGION" \
    --tagging "TagSet=[{Key=managed_by,Value=substate},{Key=account_role,Value=workload},{Key=env,Value=sandbox},{Key=drift,Value=cross-account-r${round}}]"

  for poll in 1 2; do
    echo "    Cross-account SQS long-poll ${poll}/2 (WaitTimeSeconds=20)..."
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
  echo "FAIL: Cross-account CloudTrail -> EventBridge -> SQS event did not trigger drifted=1." >&2
  exit 1
fi

echo "=== 5. Verifying ONLY Account B's S3 bucket is DRIFTED (Account A control bucket stays CLEAN) ==="
STATUS_OUT="$(./zig-out/bin/substate status --db "$DB_PATH")"
echo "$STATUS_OUT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "workload/s3/target.*\[DRIFTED\]" <<< "$STATUS_OUT"
grep -q "mgmt/s3/control.*\[CLEAN\]" <<< "$STATUS_OUT"

PLAN_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_OUT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "UPDATE.*workload/s3/target" <<< "$PLAN_OUT"

echo "=== 6. Remediating Account B bucket via cross-account STS substate apply & confirming zero-diff refresh ==="
APPLY_OUT="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_OUT"
grep -q "updated=1" <<< "$APPLY_OUT"

REFRESH_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_OUT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_OUT"

echo "=== PASS: Proof #2 (Live Cross-Account STS AssumeRole + Cross-Account EventBridge -> SQS) succeeded! ==="
