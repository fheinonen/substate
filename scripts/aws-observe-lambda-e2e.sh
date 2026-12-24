#!/usr/bin/env bash
set -euo pipefail

# Live Real-AWS End-to-End Test: Real CloudTrail -> EventBridge -> SQS (+ DLQ) -> ARM64 observe-lambda
#                                  + PostgreSQL 16 (TLS) + Decoupled Mode 1 Reconciler
#
# Cost: $0.00 (Free Tier / $0 first copy of management events in the Region, $0 default EventBridge bus,
# 128MB ARM64 Lambda, SQS, S3 — NEVER creates a second CloudTrail management trail, zero Data Events,
# zero Insights, zero AWS Config, zero RDS/NAT Gateway).
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-observe-lambda-e2e.sh
#
# Always tears down every disposable AWS resource (including the temporary single-region trail if created
# by this script) via `substate destroy` + defensive AWS CLI fallbacks inside `trap cleanup EXIT`.

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

command -v aws >/dev/null 2>&1 || { echo "ERROR: aws CLI not found on PATH." >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found on PATH." >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "ERROR: go not found on PATH." >&2; exit 1; }

if [[ -z "${AWS_PROFILE:-}" ]]; then
  AWS_PROFILE="$(aws configure list-profiles 2>/dev/null | head -n 1 || true)"
fi
if [[ -z "${AWS_PROFILE:-}" ]]; then
  echo "ERROR: set AWS_PROFILE (or configure a profile via 'aws login') before running." >&2
  exit 1
fi
export AWS_PROFILE
REGION="${AWS_REGION:-$(aws configure get region --profile "${AWS_PROFILE}" 2>/dev/null || echo eu-north-1)}"
export AWS_REGION="${REGION}"
export AWS_DEFAULT_REGION="${REGION}"
export AWS_PAGER=""

ACCOUNT_ID="$(aws sts get-caller-identity --profile "${AWS_PROFILE}" --query Account --output text)"
CALLER_ARN="$(aws sts get-caller-identity --profile "${AWS_PROFILE}" --query Arn --output text)"
echo "Authenticated to real AWS (region=${REGION}, caller verified)"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/substate-aws-olam-e2e-XXXXXX)"
RUN_TAG="substate-olam-$(date -u +%Y%m%d%H%M%S)"
BUCKET_NAME="${RUN_TAG}-bucket"
CT_BUCKET_NAME="${RUN_TAG}-ctlogs"
CT_TRAIL_NAME="${RUN_TAG}-trail"
DLQ_NAME="${RUN_TAG}-dlq"
QUEUE_NAME="${RUN_TAG}-events"
RULE_NAME="${RUN_TAG}-rule"
CANARY_RULE_NAME="${RUN_TAG}-canary"
ROLE_NAME="${RUN_TAG}-lambda-role"
LAMBDA_NAME="${RUN_TAG}-marker"
CONTAINER_NAME="substate-aws-olam-pg-$$"

PG_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
TLS_DIR="${WORK_DIR}/tls"
mkdir -p "${TLS_DIR}"
openssl req -x509 -nodes -newkey rsa:2048 \
  -keyout "${TLS_DIR}/server.key" \
  -out "${TLS_DIR}/server.crt" \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -days 1 >/dev/null 2>&1
chmod 644 "${TLS_DIR}/server.crt" "${TLS_DIR}/server.key"

PG_URL="postgres://substate:substate-test-pw@127.0.0.1:${PG_PORT}/substate?sslmode=verify-full&sslrootcert=${TLS_DIR}/server.crt&pool_max=4"
SUBSTATE="${REPO_ROOT}/zig-out/bin/substate"
LAMBDA_LOCAL_BIN="${WORK_DIR}/observe-lambda-host"
LAMBDA_ARM64_ZIP="${WORK_DIR}/observe-lambda-arm64.zip"
ACTIVE_IR=""
ESM_UUID=""
CREATED_TRAIL=""
CREATED_CT_BUCKET=""

cleanup() {
  local rc=$?
  echo ""
  echo "=== Cleanup: destroying all disposable AWS resources & ephemeral Postgres ==="
  if [[ -n "${ESM_UUID}" ]]; then
    aws lambda update-event-source-mapping --profile "${AWS_PROFILE}" --region "${REGION}" --uuid "${ESM_UUID}" --no-enabled >/dev/null 2>&1 || true
  fi
  if [[ -n "${ACTIVE_IR}" && -f "${ACTIVE_IR}" && -x "${SUBSTATE}" ]]; then
    "${SUBSTATE}" destroy "${ACTIVE_IR}" --db "${PG_URL}" --auto-approve --no-refresh >/dev/null 2>&1 || true
  fi

  # Delete temporary single-region CloudTrail trail & its log bucket ONLY if this script created them.
  if [[ -n "${CREATED_TRAIL}" ]]; then
    aws cloudtrail stop-logging --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CREATED_TRAIL}" >/dev/null 2>&1 || true
    aws cloudtrail delete-trail --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CREATED_TRAIL}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${CREATED_CT_BUCKET}" ]]; then
    aws s3 rm "s3://${CREATED_CT_BUCKET}" --recursive --profile "${AWS_PROFILE}" --region "${REGION}" >/dev/null 2>&1 || true
    aws s3api delete-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CREATED_CT_BUCKET}" >/dev/null 2>&1 || true
  fi

  # Defensive AWS CLI fallbacks so ZERO billable or leftover resources can ever remain (AGENTS.md #4).
  if [[ -n "${ESM_UUID}" ]]; then
    aws lambda delete-event-source-mapping --profile "${AWS_PROFILE}" --region "${REGION}" --uuid "${ESM_UUID}" >/dev/null 2>&1 || true
  fi
  aws lambda delete-function --profile "${AWS_PROFILE}" --region "${REGION}" --function-name "${LAMBDA_NAME}" >/dev/null 2>&1 || true
  aws logs delete-log-group --profile "${AWS_PROFILE}" --region "${REGION}" --log-group-name "/aws/lambda/${LAMBDA_NAME}" >/dev/null 2>&1 || true
  aws events remove-targets --profile "${AWS_PROFILE}" --region "${REGION}" --rule "${RULE_NAME}" --ids "substate-sqs" >/dev/null 2>&1 || true
  aws events delete-rule --profile "${AWS_PROFILE}" --region "${REGION}" --name "${RULE_NAME}" >/dev/null 2>&1 || true
  aws events remove-targets --profile "${AWS_PROFILE}" --region "${REGION}" --rule "${CANARY_RULE_NAME}" --ids "substate-canary-sqs" >/dev/null 2>&1 || true
  aws events delete-rule --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CANARY_RULE_NAME}" >/dev/null 2>&1 || true
  local qurl dlqurl
  qurl="$(aws sqs get-queue-url --profile "${AWS_PROFILE}" --region "${REGION}" --queue-name "${QUEUE_NAME}" --query QueueUrl --output text 2>/dev/null || true)"
  [[ -n "${qurl}" ]] && aws sqs delete-queue --profile "${AWS_PROFILE}" --region "${REGION}" --queue-url "${qurl}" >/dev/null 2>&1 || true
  dlqurl="$(aws sqs get-queue-url --profile "${AWS_PROFILE}" --region "${REGION}" --queue-name "${DLQ_NAME}" --query QueueUrl --output text 2>/dev/null || true)"
  [[ -n "${dlqurl}" ]] && aws sqs delete-queue --profile "${AWS_PROFILE}" --region "${REGION}" --queue-url "${dlqurl}" >/dev/null 2>&1 || true
  aws iam delete-role-policy --profile "${AWS_PROFILE}" --role-name "${ROLE_NAME}" --policy-name "${ROLE_NAME}-sqs-logs" >/dev/null 2>&1 || true
  aws iam delete-role --profile "${AWS_PROFILE}" --role-name "${ROLE_NAME}" >/dev/null 2>&1 || true
  aws s3 rm "s3://${BUCKET_NAME}" --recursive --profile "${AWS_PROFILE}" --region "${REGION}" >/dev/null 2>&1 || true
  aws s3api delete-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${BUCKET_NAME}" >/dev/null 2>&1 || true

  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  echo "Cleanup complete (exit=${rc})."
  exit "${rc}"
}
trap cleanup EXIT

if [[ ! -x "${SUBSTATE}" ]]; then
  echo "=== 0. Building substate & tfshim ==="
  (cd "${REPO_ROOT}" && zig build)
fi
PROVIDER_BIN="$("${SUBSTATE}" provider fetch hashicorp/aws 6.75.0)"

echo "=== 1. Building observe-lambda (host binary + ARM64 provided.al2023 ZIP) ==="
(
  cd "${REPO_ROOT}/observe-lambda"
  go build -o "${LAMBDA_LOCAL_BIN}" .
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${WORK_DIR}/bootstrap" .
)
python3 - "${WORK_DIR}/bootstrap" "${LAMBDA_ARM64_ZIP}" <<'PY'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zi = zipfile.ZipInfo("bootstrap")
    zi.external_attr = 0o755 << 16
    with open(src, "rb") as f:
        zf.writestr(zi, f.read())
print(f"Built ARM64 Lambda ZIP: {os.path.getsize(dst):,} bytes")
PY

echo "=== 2. Starting ephemeral PostgreSQL 16 (TLS verify-full + SCRAM-SHA-256) ==="
PG_IMAGE="${SUBSTATE_PG_IMAGE:-mirror.gcr.io/library/postgres:16-alpine}"
docker run -d --rm \
  --name "${CONTAINER_NAME}" \
  -p "127.0.0.1:${PG_PORT}:5432" \
  -v "${TLS_DIR}:/tls:ro" \
  -e POSTGRES_USER=substate \
  -e POSTGRES_PASSWORD=substate-test-pw \
  -e POSTGRES_DB=substate \
  -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256" \
  --entrypoint sh \
  "${PG_IMAGE}" \
  -c 'mkdir -p /tmp/pg_ssl && cp /tls/server.crt /tls/server.key /tmp/pg_ssl/ && chown postgres:postgres /tmp/pg_ssl/server.crt /tmp/pg_ssl/server.key && chmod 600 /tmp/pg_ssl/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pg_ssl/server.crt -c ssl_key_file=/tmp/pg_ssl/server.key' >/dev/null

for _ in $(seq 1 40); do
  if docker exec "${CONTAINER_NAME}" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
docker exec "${CONTAINER_NAME}" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null

echo "=== 2b. Ensuring single \$0 CloudTrail management trail in ${REGION} (AGENTS.md Rule #2) ==="
EXISTING_TRAIL="$(aws cloudtrail describe-trails --profile "${AWS_PROFILE}" --region "${REGION}" --include-shadow-trails \
  --query "trailList[?IsMultiRegionTrail==\`true\` || HomeRegion==\`${REGION}\`].Name | [0]" --output text 2>/dev/null || true)"
if [[ -n "${EXISTING_TRAIL}" && "${EXISTING_TRAIL}" != "None" ]]; then
  IS_LOGGING="$(aws cloudtrail get-trail-status --profile "${AWS_PROFILE}" --region "${REGION}" --name "${EXISTING_TRAIL}" --query IsLogging --output text 2>/dev/null || echo False)"
  echo "Reusing existing CloudTrail trail '${EXISTING_TRAIL}' (IsLogging=${IS_LOGGING}; creating ZERO new trails)"
  if [[ "${IS_LOGGING}" != "True" ]]; then
    echo "ERROR: existing trail '${EXISTING_TRAIL}' is not logging; refusing to create a second trail (AGENTS.md Rule #2)." >&2
    exit 1
  fi
else
  echo "No existing CloudTrail trail covers ${REGION}; creating ONE temporary single-region management-only trail (\$0 first copy, zero Data Events, zero Insights)"
  if [[ "${REGION}" == "us-east-1" ]]; then
    aws s3api create-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CT_BUCKET_NAME}" >/dev/null
  else
    aws s3api create-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CT_BUCKET_NAME}" \
      --create-bucket-configuration "LocationConstraint=${REGION}" >/dev/null
  fi
  CREATED_CT_BUCKET="${CT_BUCKET_NAME}"

  CT_POLICY_FILE="${WORK_DIR}/ct_bucket_policy.json"
  cat > "${CT_POLICY_FILE}" <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AWSCloudTrailAclCheck",
      "Effect": "Allow",
      "Principal": {"Service": "cloudtrail.amazonaws.com"},
      "Action": "s3:GetBucketAcl",
      "Resource": "arn:aws:s3:::${CT_BUCKET_NAME}",
      "Condition": {
        "StringEquals": {
          "aws:SourceArn": "arn:aws:cloudtrail:${REGION}:${ACCOUNT_ID}:trail/${CT_TRAIL_NAME}"
        }
      }
    },
    {
      "Sid": "AWSCloudTrailWrite",
      "Effect": "Allow",
      "Principal": {"Service": "cloudtrail.amazonaws.com"},
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::${CT_BUCKET_NAME}/AWSLogs/${ACCOUNT_ID}/*",
      "Condition": {
        "StringEquals": {
          "s3:x-amz-acl": "bucket-owner-full-control",
          "aws:SourceArn": "arn:aws:cloudtrail:${REGION}:${ACCOUNT_ID}:trail/${CT_TRAIL_NAME}"
        }
      }
    }
  ]
}
EOF
  aws s3api put-bucket-policy --profile "${AWS_PROFILE}" --region "${REGION}" \
    --bucket "${CT_BUCKET_NAME}" --policy "file://${CT_POLICY_FILE}" >/dev/null

  aws cloudtrail create-trail --profile "${AWS_PROFILE}" --region "${REGION}" \
    --name "${CT_TRAIL_NAME}" \
    --s3-bucket-name "${CT_BUCKET_NAME}" \
    --no-is-multi-region-trail \
    --no-include-global-service-events >/dev/null
  CREATED_TRAIL="${CT_TRAIL_NAME}"
  aws cloudtrail start-logging --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CT_TRAIL_NAME}" >/dev/null
  IS_LOGGING="$(aws cloudtrail get-trail-status --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CT_TRAIL_NAME}" --query IsLogging --output text)"
  echo "Temporary single-region CloudTrail trail '${CT_TRAIL_NAME}' active (IsLogging=${IS_LOGGING}, deleted on EXIT)"
fi

echo "=== 3. Phase A: Provisioning managed real-AWS S3 bucket into PostgreSQL 16 ==="
PHASE_A_IR="${WORK_DIR}/phase-a.json"
cat > "${PHASE_A_IR}" <<EOF
{
  "ir_version": 1,
  "providers": {
    "aws:${ACCOUNT_ID}": {
      "binary": "${PROVIDER_BIN}",
      "config": {
        "region": "${REGION}",
        "profile": "${AWS_PROFILE}"
      }
    }
  },
  "nodes": [
    {
      "id": "s3/workload",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "force_destroy": true,
        "tags": {
          "managed_by": "substate",
          "env": "live-e2e"
        }
      }
    }
  ]
}
EOF
ACTIVE_IR="${PHASE_A_IR}"
"${SUBSTATE}" apply "${PHASE_A_IR}" --db "${PG_URL}" --auto-approve --no-refresh

EXT_A="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT count(*) FROM node_external_ids WHERE node_id='s3/workload';")"
echo "Indexed external IDs for s3/workload in PostgreSQL 16: ${EXT_A}"
if [[ "${EXT_A}" -lt 2 ]]; then
  echo "ERROR: expected >= 2 indexed external IDs for s3/workload, got ${EXT_A}" >&2
  exit 1
fi

echo "=== 4. Deriving minimal EventBridge & Lambda ESM filters via substate observe-pattern ==="
DEPLOYER_PREFIX="arn:aws:iam::${ACCOUNT_ID}:role/substate-ci-deployer"
REGIONAL_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --region-scope regional --ignore-principal "${DEPLOYER_PREFIX}")"
ESM_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --esm-filter --ignore-principal "${DEPLOYER_PREFIX}")"
echo "Generated EventBridge pattern: ${REGIONAL_PAT}"

# Validate against LIVE AWS EventBridge production matcher (`aws events test-event-pattern`)!
EV_WRITE="{\"version\":\"0\",\"id\":\"live-1\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"${CALLER_ARN}\"},\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"
EV_READ="{\"version\":\"0\",\"id\":\"live-2\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"GetBucketTagging\",\"readOnly\":true,\"userIdentity\":{\"arn\":\"${CALLER_ARN}\"},\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"
EV_UNMANAGED="{\"version\":\"0\",\"id\":\"live-3\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.dynamodb\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"dynamodb.amazonaws.com\",\"eventName\":\"UpdateTable\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"${CALLER_ARN}\"}}}"
EV_DEPLOYER="{\"version\":\"0\",\"id\":\"live-4\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"arn:aws:sts::${ACCOUNT_ID}:assumed-role/substate-ci-deployer/ci-1\"},\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"

R_WRITE="$(aws events test-event-pattern --profile "${AWS_PROFILE}" --region "${REGION}" --event-pattern "${REGIONAL_PAT}" --event "${EV_WRITE}" --query Result --output text)"
R_READ="$(aws events test-event-pattern --profile "${AWS_PROFILE}" --region "${REGION}" --event-pattern "${REGIONAL_PAT}" --event "${EV_READ}" --query Result --output text)"
R_UNMANAGED="$(aws events test-event-pattern --profile "${AWS_PROFILE}" --region "${REGION}" --event-pattern "${REGIONAL_PAT}" --event "${EV_UNMANAGED}" --query Result --output text)"
R_DEPLOYER="$(aws events test-event-pattern --profile "${AWS_PROFILE}" --region "${REGION}" --event-pattern "${REGIONAL_PAT}" --event "${EV_DEPLOYER}" --query Result --output text)"
echo "LIVE AWS EventBridge test-event-pattern: write=${R_WRITE} readOnly=${R_READ} unmanagedSvc=${R_UNMANAGED} deployerEcho=${R_DEPLOYER}"
if [[ "${R_WRITE}" != "True" || "${R_READ}" != "False" || "${R_UNMANAGED}" != "False" || "${R_DEPLOYER}" != "False" ]]; then
  echo "ERROR: Live AWS EventBridge pattern check failed!" >&2
  exit 1
fi

echo "=== 5. Phase B: Deploying real AWS EventBridge + Canary + SQS/DLQ + ARM64 Lambda + ESM ==="
PHASE_B_IR="${WORK_DIR}/phase-b.json"
python3 - "${PHASE_B_IR}" "${PROVIDER_BIN}" "${ACCOUNT_ID}" "${REGION}" "${AWS_PROFILE}" \
  "${BUCKET_NAME}" "${DLQ_NAME}" "${QUEUE_NAME}" "${RULE_NAME}" "${CANARY_RULE_NAME}" \
  "${ROLE_NAME}" "${LAMBDA_NAME}" "${LAMBDA_ARM64_ZIP}" "${REGIONAL_PAT}" "${ESM_PAT}" "${DEPLOYER_PREFIX}" <<'PY'
import json, sys

(
    out_path, prov_bin, acct, region, prof,
    bucket, dlq, queue, rule, canary_rule,
    role, lam, lam_zip, reg_pat, esm_pat_json, deployer_pref,
) = sys.argv[1:]

esm_filters = json.loads(esm_pat_json)["Filters"]
filter_blocks = [{"pattern": f["Pattern"]} for f in esm_filters]

queue_arn = f"arn:aws:sqs:{region}:{acct}:{queue}"
rule_arn = f"arn:aws:events:{region}:{acct}:rule/{rule}"
canary_arn = f"arn:aws:events:{region}:{acct}:rule/{canary_rule}"

doc = {
    "ir_version": 1,
    "providers": {
        f"aws:{acct}": {
            "binary": prov_bin,
            "config": {"region": region, "profile": prof},
        }
    },
    "nodes": [
        {
            "id": "s3/workload",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_s3_bucket",
            "config": {
                "bucket": bucket,
                "force_destroy": True,
                "tags": {"managed_by": "substate", "env": "live-e2e"},
            },
        },
        {
            "id": "observe/sqs/dlq",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_sqs_queue",
            "config": {
                "name": dlq,
                "message_retention_seconds": 1209600,
                "tags": {"managed_by": "substate", "test": "observe-lambda-live"},
            },
        },
        {
            "id": "observe/sqs/events",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_sqs_queue",
            "depends_on": ["observe/sqs/dlq"],
            "config": {
                "name": queue,
                "receive_wait_time_seconds": 20,
                "message_retention_seconds": 345600,
                "visibility_timeout_seconds": 60,
                "redrive_policy": {
                    "$concat": [
                        '{"deadLetterTargetArn":"',
                        {"$ref": "observe/sqs/dlq", "attr": "arn"},
                        '","maxReceiveCount":5}',
                    ]
                },
                "policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Sid": "AllowObserveEventBridge",
                        "Effect": "Allow",
                        "Principal": {"Service": "events.amazonaws.com"},
                        "Action": "sqs:SendMessage",
                        "Resource": queue_arn,
                        "Condition": {"ArnEquals": {"aws:SourceArn": [rule_arn, canary_arn]}},
                    }],
                }),
                "tags": {"managed_by": "substate", "test": "observe-lambda-live"},
            },
        },
        {
            "id": "observe/eb/rule",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_cloudwatch_event_rule",
            "config": {
                "name": rule,
                "state": "ENABLED",
                "description": "Live observe-lambda E2E: readOnly=false managed eventSource allowlist",
                "event_pattern": reg_pat,
                "tags": {"managed_by": "substate", "test": "observe-lambda-live"},
            },
        },
        {
            "id": "observe/eb/canary",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_cloudwatch_event_rule",
            "config": {
                "name": canary_rule,
                "state": "ENABLED",
                "description": "Live observe-lambda E2E: 15m synthetic liveness canary",
                "schedule_expression": "rate(15 minutes)",
                "tags": {"managed_by": "substate", "test": "observe-lambda-live"},
            },
        },
        {
            "id": "observe/eb/target",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_cloudwatch_event_target",
            "config": {
                "rule": {"$ref": "observe/eb/rule", "attr": "name"},
                "target_id": "substate-sqs",
                "arn": {"$ref": "observe/sqs/events", "attr": "arn"},
            },
        },
        {
            "id": "observe/eb/canary_target",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_cloudwatch_event_target",
            "config": {
                "rule": {"$ref": "observe/eb/canary", "attr": "name"},
                "target_id": "substate-canary-sqs",
                "arn": {"$ref": "observe/sqs/events", "attr": "arn"},
                "input": json.dumps({
                    "source": "substate.observe",
                    "detail-type": "substate.observe.canary",
                    "detail": {},
                }),
            },
        },
        {
            "id": "observe/iam/role",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_iam_role",
            "config": {
                "name": role,
                "assume_role_policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }],
                }),
                "tags": {"managed_by": "substate", "test": "observe-lambda-live"},
            },
        },
        {
            "id": "observe/iam/policy",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_iam_role_policy",
            "config": {
                "name": f"{role}-sqs-logs",
                "role": {"$ref": "observe/iam/role", "attr": "id"},
                "policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                            "Resource": queue_arn,
                        },
                        {
                            "Effect": "Allow",
                            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                            "Resource": f"arn:aws:logs:{region}:{acct}:log-group:/aws/lambda/{lam}:*",
                        },
                    ],
                }),
            },
        },
        {
            "id": "observe/lambda/marker",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_lambda_function",
            "depends_on": ["observe/iam/policy"],
            "config": {
                "function_name": lam,
                "role": {"$ref": "observe/iam/role", "attr": "arn"},
                "runtime": "provided.al2023",
                "handler": "bootstrap",
                "architectures": ["arm64"],
                "filename": lam_zip,
                "memory_size": 128,
                "timeout": 10,
                "environment": [{
                    "variables": {
                        "SUBSTATE_DB_URL": "postgres://substate:placeholder@127.0.0.1:1/substate?sslmode=disable",
                        "SUBSTATE_OBSERVER_ID": f"lambda-sqs-{region}",
                        "SUBSTATE_HEARTBEAT_TTL_SEC": "1800",
                        "SUBSTATE_CACHE_TTL_SEC": "60",
                        "SUBSTATE_IGNORE_PRINCIPALS": deployer_pref,
                    }
                }],
                "tags": {"managed_by": "substate", "test": "observe-lambda-live"},
            },
        },
        {
            "id": "observe/lambda/esm",
            "account_id": acct,
            "region": region,
            "provider_key": f"aws:{acct}",
            "type": "aws_lambda_event_source_mapping",
            "config": {
                "event_source_arn": {"$ref": "observe/sqs/events", "attr": "arn"},
                "function_name": {"$ref": "observe/lambda/marker", "attr": "arn"},
                "batch_size": 10,
                "maximum_batching_window_in_seconds": 5,
                "enabled": False,
                "function_response_types": ["ReportBatchItemFailures"],
                "filter_criteria": [{"filter": filter_blocks}],
            },
        },
    ],
}

with open(out_path, "w") as f:
    json.dump(doc, f, indent=2)
PY

ACTIVE_IR="${PHASE_B_IR}"
# IAM role propagation for Lambda CreateFunction can take ~5-8s in AWS.
"${SUBSTATE}" apply "${PHASE_B_IR}" --db "${PG_URL}" --auto-approve --no-refresh --max-retries 6
ESM_UUID="$(aws lambda list-event-source-mappings --profile "${AWS_PROFILE}" --region "${REGION}" --function-name "${LAMBDA_NAME}" --query 'EventSourceMappings[0].UUID' --output text)"
echo "Live AWS Lambda ARM64 deployed (${LAMBDA_NAME}) + ESM validated by AWS (uuid=${ESM_UUID})"

echo "=== 6. Invoking REAL deployed ARM64 observe-lambda on AWS Graviton2 ==="
LIVE_INV_PAYLOAD="${WORK_DIR}/aws_invoke.json"
LIVE_INV_OUT="${WORK_DIR}/aws_invoke_out.json"
cat > "${LIVE_INV_PAYLOAD}" <<EOF
{
  "Records": [
    {
      "messageId": "aws-msg-readonly",
      "body": "{\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"detail\":{\"eventName\":\"GetBucketTagging\",\"readOnly\":true,\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"
    },
    {
      "messageId": "aws-msg-deployer",
      "body": "{\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"detail\":{\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"arn:aws:sts::${ACCOUNT_ID}:assumed-role/substate-ci-deployer/run-99\"},\"requestParameters\":{\"bucketName\":\"${BUCKET_NAME}\"}}}"
    },
    {
      "messageId": "aws-msg-corrupt",
      "body": "{corrupt-on-real-aws-lambda"
    }
  ]
}
EOF
INV_META="$(aws lambda invoke \
  --profile "${AWS_PROFILE}" \
  --region "${REGION}" \
  --function-name "${LAMBDA_NAME}" \
  --cli-binary-format raw-in-base64-out \
  --payload "file://${LIVE_INV_PAYLOAD}" \
  "${LIVE_INV_OUT}" \
  --output json)"
echo "Real AWS Graviton2 Lambda invoke metadata: ${INV_META}"
echo "Real AWS Graviton2 Lambda response: $(cat "${LIVE_INV_OUT}")"
python3 - "${LIVE_INV_OUT}" <<'PY'
import json, sys
resp = json.load(open(sys.argv[1]))
fails = [f["itemIdentifier"] for f in resp.get("batchItemFailures", [])]
assert fails == ["aws-msg-corrupt"], f"expected ONLY aws-msg-corrupt in batchItemFailures on real AWS Lambda, got {fails}"
print("PASS: Real AWS ARM64 Graviton2 Lambda executed our Go binary cleanly & isolated poison pill!")
PY

echo "=== 7. Inducing REAL out-of-band AWS S3 drift & waiting for REAL AWS CloudTrail -> EventBridge -> SQS ==="
QUEUE_URL="$(aws sqs get-queue-url --profile "${AWS_PROFILE}" --region "${REGION}" --queue-name "${QUEUE_NAME}" --query QueueUrl --output text)"

# Brief settle window for EventBridge rule & SQS resource policy propagation, then drain any prior Phase A/B messages.
sleep 5
python3 - "${AWS_PROFILE}" "${REGION}" "${QUEUE_URL}" <<'PY'
import json, subprocess, sys
prof, reg, qurl = sys.argv[1:]
drained = 0
for _ in range(3):
    raw = subprocess.check_output([
        "aws", "sqs", "receive-message",
        "--profile", prof, "--region", reg,
        "--queue-url", qurl,
        "--max-number-of-messages", "10",
        "--wait-time-seconds", "1",
        "--output", "json",
    ], text=True).strip()
    if not raw:
        break
    msgs = json.loads(raw).get("Messages", [])
    if not msgs:
        break
    for m in msgs:
        subprocess.run([
            "aws", "sqs", "delete-message",
            "--profile", prof, "--region", reg,
            "--queue-url", qurl,
            "--receipt-handle", m["ReceiptHandle"],
        ], check=False)
        drained += 1
if drained:
    print(f"Drained {drained} pre-drift message(s) from SQS")
PY

# 7a-7b. Induce REAL out-of-band S3 drift (NO manual sqs send-message for drift!).
# Brand-new EventBridge rules / CloudTrail trails can take ~45-60s to finish propagating in AWS,
# so we also issue a readOnly GetBucketTagging (must NEVER leak into SQS) and re-apply the real
# PutBucketTagging mutation every ~25s until the rule is active and CloudTrail delivers to SQS.
DRIFT_EPOCH="$(date -u +%s)"
LAMBDA_BATCH_FILE="${WORK_DIR}/real_cloudtrail_sqs_batch.json"
POISON_ID="synthetic-poison-pill-1"
python3 - "${AWS_PROFILE}" "${REGION}" "${QUEUE_URL}" "${BUCKET_NAME}" "${DRIFT_EPOCH}" "${LAMBDA_BATCH_FILE}" "${POISON_ID}" <<'PY'
import datetime, json, subprocess, sys, time

prof, reg, qurl, bucket, drift_epoch_s, outp, poison_id = sys.argv[1:]
drift_epoch = int(drift_epoch_s) - 10  # small clock-skew slack
deadline = time.time() + 180
real_drift_msg = None
readonly_seen = []
other_events = []
last_mutate = 0.0
attempt = 0

while time.time() < deadline and real_drift_msg is None:
    now = time.time()
    if now - last_mutate >= 25:
        attempt += 1
        # Read-only call: must NEVER be delivered to SQS (EventBridge ENABLED + readOnly=false).
        subprocess.run([
            "aws", "s3api", "get-bucket-tagging",
            "--profile", prof, "--region", reg, "--bucket", bucket,
        ], stdout=subprocess.DEVNULL, check=True)
        # Real out-of-band write mutation on S3:
        subprocess.run([
            "aws", "s3api", "put-bucket-tagging",
            "--profile", prof, "--region", reg, "--bucket", bucket,
            "--tagging", f"TagSet=[{{Key=managed_by,Value=substate}},{{Key=env,Value=live-e2e}},{{Key=drift,Value=real-cloudtrail-edit-{attempt}}}]",
        ], check=True)
        last_mutate = time.time()
        print(f"[attempt {attempt}] Applied real S3 tag drift (drift=real-cloudtrail-edit-{attempt}); waiting for CloudTrail -> EventBridge -> SQS...", flush=True)

    raw = subprocess.check_output([
        "aws", "sqs", "receive-message",
        "--profile", prof, "--region", reg,
        "--queue-url", qurl,
        "--max-number-of-messages", "10",
        "--wait-time-seconds", "10",
        "--output", "json",
    ], text=True).strip()
    if not raw:
        continue
    for m in json.loads(raw).get("Messages", []):
        subprocess.run([
            "aws", "sqs", "delete-message",
            "--profile", prof, "--region", reg,
            "--queue-url", qurl,
            "--receipt-handle", m["ReceiptHandle"],
        ], check=False)
        body = m.get("Body", "")
        try:
            ev = json.loads(body)
        except Exception:
            continue
        det = ev.get("detail") or {}
        ev_name = det.get("eventName", "")
        if det.get("readOnly") is True or ev_name == "GetBucketTagging":
            readonly_seen.append(ev_name)
            continue
        req = det.get("requestParameters") or {}
        if (
            ev.get("detail-type") == "AWS API Call via CloudTrail"
            and det.get("eventSource") == "s3.amazonaws.com"
            and ev_name == "PutBucketTagging"
            and req.get("bucketName") == bucket
        ):
            ev_time_s = det.get("eventTime", "")
            ev_ts = int(datetime.datetime.fromisoformat(ev_time_s.replace("Z", "+00:00")).timestamp()) if ev_time_s else 0
            if ev_ts >= drift_epoch:
                real_drift_msg = (m, ev)
                break
        other_events.append(f"{ev.get('detail-type')}:{ev_name}")

assert not readonly_seen, f"FAIL: readOnly CloudTrail event(s) leaked into SQS: {readonly_seen}"
assert real_drift_msg is not None, f"TIMEOUT (180s): real AWS CloudTrail PutBucketTagging event never arrived in SQS (saw other={other_events})"

m, ev = real_drift_msg
det = ev["detail"]
assert det.get("readOnly") is False, f"expected readOnly=false, got {det.get('readOnly')}"
assert det.get("managementEvent") is True, f"expected managementEvent=true, got {det.get('managementEvent')}"
assert det.get("eventID"), "missing genuine CloudTrail eventID"
assert det.get("requestID"), "missing genuine CloudTrail requestID"
ev_ts = int(datetime.datetime.fromisoformat(det["eventTime"].replace("Z", "+00:00")).timestamp())
delivery_lag = max(0, int(time.time()) - ev_ts)
print(
    f"PASS: Received GENUINE AWS CloudTrail -> EventBridge -> SQS event (delivery lag ~{delivery_lag}s, attempt={attempt})! "
    f"(eventID={det['eventID']}, eventName={det['eventName']}, eventTime={det['eventTime']}, "
    f"readOnly={det['readOnly']}, managementEvent={det['managementEvent']}, zero readOnly leaks)"
)

# Feed the EXACT untouched real AWS CloudTrail SQS message + canary + poison pill into observe-lambda.
batch = {
    "Records": [
        {"messageId": m["MessageId"], "body": m["Body"]},
        {"messageId": "canary-hb-1", "body": json.dumps({"source": "substate.observe", "detail-type": "substate.observe.canary", "detail": {}})},
        {"messageId": poison_id, "body": "{corrupt-sqs-msg"},
    ]
}
open(outp, "w").write(json.dumps(batch))
PY

LAM_PG_RESP="$(
  SUBSTATE_DB_URL="${PG_URL}" \
  SUBSTATE_OBSERVER_ID="lambda-sqs-${REGION}" \
  SUBSTATE_HEARTBEAT_TTL_SEC="1800" \
  SUBSTATE_CACHE_TTL_SEC="60" \
  SUBSTATE_IGNORE_PRINCIPALS="${DEPLOYER_PREFIX}" \
  "${LAMBDA_LOCAL_BIN}" --once-stdin < "${LAMBDA_BATCH_FILE}"
)"
echo "observe-lambda Postgres response: ${LAM_PG_RESP}"
python3 - "${LAM_PG_RESP}" "${POISON_ID}" <<'PY'
import json, sys
resp = json.loads(sys.argv[1])
fails = [f["itemIdentifier"] for f in resp.get("batchItemFailures", [])]
assert fails == [sys.argv[2]], f"expected ONLY poison pill {sys.argv[2]} in batchItemFailures, got {fails}"
print("PASS: Real AWS CloudTrail SQS message processed cleanly with partial batch failure!")
PY

echo "=== 8. Verifying observer health, fast-path plan (1/11 refreshed), and decoupled Mode 1 reconcile on REAL AWS S3 ==="
"${SUBSTATE}" observe-health --db "${PG_URL}"

S3_STATUS="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='s3/workload';")"
if [[ "${S3_STATUS}" != "DRIFTED" ]]; then
  echo "ERROR: expected s3/workload=DRIFTED in Postgres from real CloudTrail event, got ${S3_STATUS}" >&2
  exit 1
fi

PLAN_OUT="$("${SUBSTATE}" plan "${PHASE_B_IR}" --db "${PG_URL}")"
echo "${PLAN_OUT}"
echo "${PLAN_OUT}" | grep -q "UPDATE.*s3/workload" || { echo "ERROR: expected UPDATE on s3/workload" >&2; exit 1; }
echo "${PLAN_OUT}" | grep -q "1 refreshed" || { echo "ERROR: expected fast-path plan to refresh ONLY 1/11 nodes" >&2; exit 1; }

# Decoupled Mode 1 reconciler restores real AWS S3 bucket tags!
RECON_OUT="$("${SUBSTATE}" observe "${PHASE_B_IR}" --db "${PG_URL}" --drifted-only --reconcile --once)"
echo "${RECON_OUT}"

LIVE_TAGS="$(aws s3api get-bucket-tagging --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${BUCKET_NAME}" --output json)"
echo "Real AWS S3 tags after decoupled Mode 1 reconcile: ${LIVE_TAGS}"
if echo "${LIVE_TAGS}" | grep -q "real-cloudtrail-edit"; then
  echo "ERROR: drift tag 'real-cloudtrail-edit' still present on real AWS S3 bucket!" >&2
  exit 1
fi
S3_STATUS_AFTER="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='s3/workload';")"
if [[ "${S3_STATUS_AFTER}" != "CLEAN" ]]; then
  echo "ERROR: expected s3/workload=CLEAN after reconcile, got ${S3_STATUS_AFTER}" >&2
  exit 1
fi

echo "=== 9. Enabling REAL Lambda ESM FilterCriteria & verifying live CloudTrail -> EventBridge -> SQS -> Graviton2 Lambda trigger ==="
T_ESM_START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
aws lambda update-event-source-mapping --profile "${AWS_PROFILE}" --region "${REGION}" --uuid "${ESM_UUID}" --enabled >/dev/null
for _ in $(seq 1 30); do
  ESM_STATE="$(aws lambda get-event-source-mapping --profile "${AWS_PROFILE}" --region "${REGION}" --uuid "${ESM_UUID}" --query State --output text)"
  if [[ "${ESM_STATE}" == "Enabled" ]]; then
    break
  fi
  sleep 2
done
echo "Live Lambda ESM state: ${ESM_STATE}"
if [[ "${ESM_STATE}" != "Enabled" ]]; then
  echo "ERROR: Lambda ESM did not reach Enabled state (state=${ESM_STATE})" >&2
  exit 1
fi

# Trigger another real S3 PutBucketTagging so AWS CloudTrail -> EventBridge -> SQS -> ESM FilterCriteria invokes our Graviton2 Lambda!
aws s3api put-bucket-tagging \
  --profile "${AWS_PROFILE}" \
  --region "${REGION}" \
  --bucket "${BUCKET_NAME}" \
  --tagging 'TagSet=[{Key=managed_by,Value=substate},{Key=env,Value=live-e2e},{Key=drift,Value=esm-live-trigger}]'

python3 - "${AWS_PROFILE}" "${REGION}" "/aws/lambda/${LAMBDA_NAME}" "${T_ESM_START_MS}" <<'PY'
import json, subprocess, sys, time

prof, reg, log_group, start_ms = sys.argv[1:]
deadline = time.time() + 120
matched_line = None
while time.time() < deadline and matched_line is None:
    p = subprocess.run([
        "aws", "logs", "filter-log-events",
        "--profile", prof, "--region", reg,
        "--log-group-name", log_group,
        "--start-time", start_ms,
        "--output", "json",
    ], capture_output=True, text=True)
    if p.returncode == 0 and p.stdout.strip():
        for ev in json.loads(p.stdout).get("events", []):
            msg = ev.get("message", "").strip()
            if "ingest_failed=lookup external ids:" in msg:
                matched_line = msg
                break
    if matched_line is None:
        time.sleep(4)

assert matched_line is not None, f"TIMEOUT (120s): real CloudTrail -> SQS -> Lambda ESM FilterCriteria did not trigger {log_group}"
print(f"PASS: Real AWS CloudTrail -> EventBridge -> SQS -> ESM FilterCriteria triggered Graviton2 Lambda!")
print(f"CloudWatch log proof: {matched_line}")
PY

aws lambda update-event-source-mapping --profile "${AWS_PROFILE}" --region "${REGION}" --uuid "${ESM_UUID}" --no-enabled >/dev/null || true

echo ""
echo "=================================================================="
echo "LIVE REAL-AWS CLOUDTRAIL + OBSERVE-LAMBDA + POSTGRES 16 E2E PASSED!"
echo "=================================================================="
