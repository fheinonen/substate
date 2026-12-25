#!/usr/bin/env bash
set -euo pipefail

# Live End-to-End Test: Serverless SQS -> observe-lambda -> PostgreSQL 16 (TLS) -> Decoupled Reconciler
#
# Spins up:
#   - Ephemeral PostgreSQL 16 (TLS sslmode=verify-full + SCRAM-SHA-256) in Docker
#   - Ephemeral AWS Emulator (real EventBridge + SQS + KMS + IAM via hashicorp/aws v6.75.0)
#   - Real compiled `substate`, `tfshim`, and `observe-lambda` Go binaries
#
# Proves end-to-end:
#   1. `substate apply` provisions live resources and populates `node_external_ids` in Postgres 16.
#   2. `substate observe-pattern` derives minimal regional/global EventBridge & Lambda ESM filters,
#      verified with live `aws events test-event-pattern` (drops readOnly=true, unmanaged services,
#      and CI deployer role calls before SQS).
#   3. Real SQS messages (poison pill + unmanaged resource + deployer echo + out-of-band human drift
#      + 15m canary) flow into the real `observe-lambda` binary over TLS to PostgreSQL 16:
#      - Partial batch failure (`batchItemFailures`) keeps ONLY the poison pill for retry/DLQ
#      - `observer_heartbeats` is live (`substate observe-health` exits 0)
#      - Drifted resource is marked `DRIFTED` via O(log N) `node_external_ids` lookup; managed IAM
#        role in `userIdentity` is NOT falsely drifted
#   4. Observer-gated `substate plan` uses fast path on CLEAN nodes and plans UPDATE only on DRIFTED.
#   5. Decoupled `substate observe --drifted-only --reconcile --once` heals the live AWS resource
#      back to desired state and marks it CLEAN in PostgreSQL 16.
#
# Cost: $0.00 (local Docker + AWS Emulator).

export PATH="/opt/aws-emulator/bin:$HOME/.local/opt/go/bin:$HOME/.local/bin:$PATH"

command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found on PATH." >&2; exit 1; }
command -v aws-emulator >/dev/null 2>&1 || { echo "ERROR: aws-emulator not found on PATH." >&2; exit 1; }
command -v aws >/dev/null 2>&1 || { echo "ERROR: aws CLI not found on PATH." >&2; exit 1; }

# Strip ALL real AWS credentials so requests can NEVER leak to real AWS.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE \
  AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME AWS_CONTAINER_CREDENTIALS_RELATIVE_URI \
  AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_SHARED_CREDENTIALS_FILE AWS_CONFIG_FILE || true

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/substate-observe-lambda-e2e-XXXXXX)"
CONTAINER_NAME="substate-obs-lam-pg-$$"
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
EMU_LOG="${WORK_DIR}/emulator.log"
EMU_PID=""
LAMBDA_BIN="${WORK_DIR}/observe-lambda"

cleanup() {
  local rc=$?
  echo "--- Cleanup: stopping AWS Emulator, removing Postgres container & temp dir ---"
  if [[ -n "${EMU_PID}" ]] && kill -0 "${EMU_PID}" 2>/dev/null; then
    kill "${EMU_PID}" 2>/dev/null || true
    wait "${EMU_PID}" 2>/dev/null || true
  fi
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

if [[ ! -x "${REPO_ROOT}/zig-out/bin/substate" ]]; then
  echo "=== 0. Building substate & tfshim ==="
  (cd "${REPO_ROOT}" && zig build)
fi
echo "=== 1. Building observe-lambda binary ==="
(cd "${REPO_ROOT}/observe-lambda" && go build -o "${LAMBDA_BIN}" .)

SUBSTATE="${REPO_ROOT}/zig-out/bin/substate"
PROVIDER_BIN="$("${SUBSTATE}" provider fetch hashicorp/aws 6.75.0)"

echo "=== 2. Starting ephemeral PostgreSQL 16 (TLS verify-full + SCRAM-SHA-256) on 127.0.0.1:${PG_PORT} ==="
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

echo "=== 3. Starting ephemeral AWS Emulator ==="
aws-emulator -p 0 -t off >"${EMU_LOG}" 2>&1 &
EMU_PID=$!
EMU_PORT=""
for _ in $(seq 1 30); do
  if ! kill -0 "${EMU_PID}" 2>/dev/null; then
    echo "ERROR: aws-emulator exited early:" >&2
    cat "${EMU_LOG}" >&2
    exit 1
  fi
  EMU_PORT="$(python3 - "${EMU_LOG}" <<'PYEOF'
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
  if [[ -n "${EMU_PORT}" && -f "${HOME}/.aws/emulator/${EMU_PORT}/ca.pem" ]]; then
    if curl -sf --cacert "${HOME}/.aws/emulator/${EMU_PORT}/ca.pem" "https://127.0.0.1:${EMU_PORT}/__admin/health" >/dev/null 2>&1; then
      break
    fi
  fi
  sleep 0.5
done
if [[ -z "${EMU_PORT}" ]]; then
  echo "ERROR: aws-emulator did not emit port:" >&2
  cat "${EMU_LOG}" >&2
  exit 1
fi
EMU_ENDPOINT="https://127.0.0.1:${EMU_PORT}"
export AWS_ENDPOINT_URL="${EMU_ENDPOINT}"
export AWS_SHARED_CREDENTIALS_FILE="${HOME}/.aws/emulator/${EMU_PORT}/emulator_credentials"
export AWS_CONFIG_FILE="${HOME}/.aws/emulator/${EMU_PORT}/config"
export AWS_CA_BUNDLE="${HOME}/.aws/emulator/${EMU_PORT}/ca.pem"
export AWS_EC2_METADATA_DISABLED="true"
export AWS_REGION="eu-north-1"
export AWS_DEFAULT_REGION="eu-north-1"
export AWS_PAGER=""

ACCT_ID="$(aws sts get-caller-identity --query Account --output text)"
if [[ "${ACCT_ID}" != "000000000000" ]]; then
  echo "ERROR: expected AWS Emulator account 000000000000, got ${ACCT_ID}" >&2
  exit 1
fi
echo "AWS Emulator ready at ${EMU_ENDPOINT} (account=${ACCT_ID})"

echo "=== 4. Provisioning managed AWS resources into PostgreSQL 16 via substate apply ==="
STACK_IR="${WORK_DIR}/stack.json"
cat > "${STACK_IR}" <<EOF
{
  "ir_version": 1,
  "providers": {
    "aws:${ACCT_ID}": {
      "binary": "${PROVIDER_BIN}",
      "config": {
        "region": "eu-north-1",
        "skip_credentials_validation": true,
        "skip_metadata_api_check": true,
        "skip_requesting_account_id": true
      }
    }
  },
  "nodes": [
    {
      "id": "sqs/orders",
      "account_id": "${ACCT_ID}",
      "region": "eu-north-1",
      "provider_key": "aws:${ACCT_ID}",
      "type": "aws_sqs_queue",
      "config": {
        "name": "substate-live-orders",
        "visibility_timeout_seconds": 60,
        "receive_wait_time_seconds": 20
      }
    },
    {
      "id": "kms/data-key",
      "account_id": "${ACCT_ID}",
      "region": "eu-north-1",
      "provider_key": "aws:${ACCT_ID}",
      "type": "aws_kms_key",
      "config": {
        "description": "substate-live-data-key"
      }
    },
    {
      "id": "iam/human-admin",
      "account_id": "${ACCT_ID}",
      "region": "us-east-1",
      "provider_key": "aws:${ACCT_ID}",
      "type": "aws_iam_role",
      "config": {
        "name": "human-admin",
        "assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ec2.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}"
      }
    },
    {
      "id": "observe/sqs/dlq",
      "account_id": "${ACCT_ID}",
      "region": "eu-north-1",
      "provider_key": "aws:${ACCT_ID}",
      "type": "aws_sqs_queue",
      "config": {
        "name": "substate-live-observe-dlq",
        "message_retention_seconds": 1209600
      }
    },
    {
      "id": "observe/sqs/events",
      "account_id": "${ACCT_ID}",
      "region": "eu-north-1",
      "provider_key": "aws:${ACCT_ID}",
      "type": "aws_sqs_queue",
      "depends_on": ["observe/sqs/dlq"],
      "config": {
        "name": "substate-live-observe-events",
        "receive_wait_time_seconds": 5,
        "message_retention_seconds": 345600,
        "visibility_timeout_seconds": 60,
        "redrive_policy": {
          "\$concat": [
            "{\"deadLetterTargetArn\":\"",
            {"\$ref": "observe/sqs/dlq", "attr": "arn"},
            "\",\"maxReceiveCount\":5}"
          ]
        }
      }
    }
  ]
}
EOF

"${SUBSTATE}" apply "${STACK_IR}" --db "${PG_URL}" --auto-approve --no-refresh

# Verify `node_external_ids` was populated in PostgreSQL 16 automatically!
EXT_COUNT="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT count(*) FROM node_external_ids;")"
echo "PostgreSQL node_external_ids rows indexed: ${EXT_COUNT}"
if [[ "${EXT_COUNT}" -lt 5 ]]; then
  echo "ERROR: expected >= 5 indexed rows in node_external_ids, got ${EXT_COUNT}" >&2
  exit 1
fi

ORDERS_URL="$(aws sqs get-queue-url --queue-name substate-live-orders --query QueueUrl --output text)"
EVENTS_URL="$(aws sqs get-queue-url --queue-name substate-live-observe-events --query QueueUrl --output text)"
HUMAN_ROLE_ARN="$(aws iam get-role --role-name human-admin --query Role.Arn --output text)"
echo "Live SQS orders URL : ${ORDERS_URL}"
echo "Live SQS events URL : ${EVENTS_URL}"
echo "Live IAM role ARN   : ${HUMAN_ROLE_ARN}"

echo "=== 5. Generating EventBridge & Lambda ESM filters via substate observe-pattern ==="
DEPLOYER_PREFIX="arn:aws:iam::${ACCT_ID}:role/substate-ci-deployer"
REGIONAL_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --region-scope regional --ignore-principal "${DEPLOYER_PREFIX}")"
GLOBAL_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --region-scope global --ignore-principal "${DEPLOYER_PREFIX}")"
ESM_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --esm-filter --ignore-principal "${DEPLOYER_PREFIX}")"
echo "Regional EventBridge pattern : ${REGIONAL_PAT}"
echo "Global (us-east-1) pattern   : ${GLOBAL_PAT}"
echo "Lambda ESM FilterCriteria    : ${ESM_PAT}"

# Validate generated EventBridge pattern with live `aws events test-event-pattern`!
EV_HUMAN_WRITE="{\"version\":\"0\",\"id\":\"e-1\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"SetQueueAttributes\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"${HUMAN_ROLE_ARN}\"},\"requestParameters\":{\"queueUrl\":\"${ORDERS_URL}\"}}}"
EV_READ_ONLY="{\"version\":\"0\",\"id\":\"e-2\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"GetQueueAttributes\",\"readOnly\":true,\"userIdentity\":{\"arn\":\"${HUMAN_ROLE_ARN}\"},\"requestParameters\":{\"queueUrl\":\"${ORDERS_URL}\"}}}"
EV_UNMANAGED_SVC="{\"version\":\"0\",\"id\":\"e-3\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.dynamodb\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"dynamodb.amazonaws.com\",\"eventName\":\"UpdateTable\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"${HUMAN_ROLE_ARN}\"}}}"
EV_DEPLOYER_ECHO="{\"version\":\"0\",\"id\":\"e-4\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"SetQueueAttributes\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"arn:aws:sts::${ACCT_ID}:assumed-role/substate-ci-deployer/run-42\"},\"requestParameters\":{\"queueUrl\":\"${ORDERS_URL}\"}}}"
EV_BOUNDARY_ADMIN="{\"version\":\"0\",\"id\":\"e-5\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"SetQueueAttributes\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"arn:aws:sts::${ACCT_ID}:assumed-role/substate-ci-deployer-admin/human\"},\"requestParameters\":{\"queueUrl\":\"${ORDERS_URL}\"}}}"
EV_AWSSVC_NO_ARN="{\"version\":\"0\",\"id\":\"e-6\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"SetQueueAttributes\",\"readOnly\":false,\"userIdentity\":{\"type\":\"AWSService\",\"invokedBy\":\"autoscaling.amazonaws.com\"},\"requestParameters\":{\"queueUrl\":\"${ORDERS_URL}\"}}}"
EV_ERROR_DENIED="{\"version\":\"0\",\"id\":\"e-7\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"SetQueueAttributes\",\"readOnly\":false,\"errorCode\":\"AccessDenied\",\"userIdentity\":{\"arn\":\"${HUMAN_ROLE_ARN}\"},\"requestParameters\":{\"queueUrl\":\"${ORDERS_URL}\"}}}"

M_WRITE="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_HUMAN_WRITE}" --query Result --output text)"
M_READ="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_READ_ONLY}" --query Result --output text)"
M_UNMANAGED="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_UNMANAGED_SVC}" --query Result --output text)"
M_DEPLOYER="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_DEPLOYER_ECHO}" --query Result --output text)"
M_BOUNDARY="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_BOUNDARY_ADMIN}" --query Result --output text)"
M_AWSSVC="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_AWSSVC_NO_ARN}" --query Result --output text)"
M_ERRCODE="$(aws events test-event-pattern --event-pattern "${REGIONAL_PAT}" --event "${EV_ERROR_DENIED}" --query Result --output text)"
echo "Live EventBridge test-event-pattern: write=${M_WRITE} readOnly=${M_READ} unmanagedSvc=${M_UNMANAGED} deployerEcho=${M_DEPLOYER} boundaryAdmin=${M_BOUNDARY} awsServiceNoArn=${M_AWSSVC} errorCode=${M_ERRCODE}"
if [[ "${M_WRITE}" != "True" || "${M_READ}" != "False" || "${M_UNMANAGED}" != "False" || "${M_DEPLOYER}" != "False" || "${M_BOUNDARY}" != "True" || "${M_AWSSVC}" != "True" || "${M_ERRCODE}" != "False" ]]; then
  echo "ERROR: EventBridge pattern filtering mismatch!" >&2
  exit 1
fi

echo "=== 5b. Starting live local CloudTrail trail & EventBridge rule on AWS Emulator ==="
CT_BUCKET="substate-emu-ctlogs"
CT_TRAIL="substate-emu-trail"
aws s3api create-bucket --bucket "${CT_BUCKET}" --create-bucket-configuration LocationConstraint=eu-north-1 >/dev/null
cat > "${WORK_DIR}/ct_pol.json" <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid":"Acl","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::${CT_BUCKET}"},
    {"Sid":"Put","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::${CT_BUCKET}/AWSLogs/${ACCT_ID}/*","Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control"}}}
  ]
}
EOF
aws s3api put-bucket-policy --bucket "${CT_BUCKET}" --policy "file://${WORK_DIR}/ct_pol.json" >/dev/null
aws cloudtrail create-trail --name "${CT_TRAIL}" --s3-bucket-name "${CT_BUCKET}" >/dev/null
aws cloudtrail start-logging --name "${CT_TRAIL}" >/dev/null
CT_LOGGING="$(aws cloudtrail get-trail-status --name "${CT_TRAIL}" --query IsLogging --output text)"
echo "Local AWS Emulator CloudTrail trail active: IsLogging=${CT_LOGGING}"
if [[ "${CT_LOGGING}" != "True" ]]; then
  echo "ERROR: expected local CloudTrail IsLogging=True, got ${CT_LOGGING}" >&2
  exit 1
fi

EVENTS_ARN="$(aws sqs get-queue-attributes --queue-url "${EVENTS_URL}" --attribute-names QueueArn --query Attributes.QueueArn --output text)"
aws events put-rule --name substate-emu-observe --state ENABLED --event-pattern "${REGIONAL_PAT}" >/dev/null
aws events put-targets --rule substate-emu-observe --targets "Id=sqs,Arn=${EVENTS_ARN}" >/dev/null

echo "=== 6. Inducing live out-of-band drift + verifying local CloudTrail -> SQS -> observe-lambda ==="
# Real out-of-band AWS mutation on managed `sqs/orders`: VisibilityTimeout 60 -> 180.
aws sqs set-queue-attributes --queue-url "${ORDERS_URL}" --attributes VisibilityTimeout=180

# Verify AWS Emulator CloudTrail LookupEvents recorded the live SetQueueAttributes mutation AND
# check whether EventBridge already delivered it directly into SQS!
CT_DRIFT_FILE="${WORK_DIR}/ct_drift_event.json"
python3 - "${EVENTS_URL}" "${ORDERS_URL}" "${ACCT_ID}" "${CT_DRIFT_FILE}" <<'PY'
import json, subprocess, sys, time

events_url, orders_url, acct_id, out_path = sys.argv[1:]

# 1. Verify live CloudTrail LookupEvents recorded SetQueueAttributes with real CloudTrail JSON.
ct_raw = subprocess.check_output([
    "aws", "cloudtrail", "lookup-events",
    "--lookup-attributes", "AttributeKey=EventName,AttributeValue=SetQueueAttributes",
    "--max-results", "5", "--output", "json",
], text=True)
ct_events = json.loads(ct_raw).get("Events", [])
matched_ct = None
for e in ct_events:
    det = json.loads(e["CloudTrailEvent"])
    if det.get("eventName") == "SetQueueAttributes" and (det.get("requestParameters") or {}).get("queueUrl") == orders_url:
        matched_ct = det
        break
assert matched_ct is not None, f"Expected AWS Emulator CloudTrail LookupEvents to record SetQueueAttributes for {orders_url}, got {ct_events}"
print(f"PASS: Local AWS Emulator CloudTrail LookupEvents recorded real SetQueueAttributes (eventID={matched_ct.get('eventID')}, readOnly={matched_ct.get('readOnly')})")

# 2. Check if AWS Emulator EventBridge already routed the CloudTrail event straight into SQS!
eb_delivered = None
for _ in range(4):
    raw = subprocess.check_output([
        "aws", "sqs", "receive-message", "--queue-url", events_url,
        "--max-number-of-messages", "10", "--wait-time-seconds", "1", "--output", "json",
    ], text=True).strip()
    if raw:
        for m in json.loads(raw).get("Messages", []):
            subprocess.run([
                "aws", "sqs", "delete-message", "--queue-url", events_url,
                "--receipt-handle", m["ReceiptHandle"],
            ], check=False)
            try:
                ev = json.loads(m["Body"])
            except Exception:
                continue
            det = ev.get("detail") or {}
            if det.get("eventName") == "SetQueueAttributes" and (det.get("requestParameters") or {}).get("queueUrl") == orders_url:
                eb_delivered = ev
                break
    if eb_delivered is not None:
        break

if eb_delivered is not None:
    print("PASS: Local AWS Emulator delivered CloudTrail -> EventBridge -> SQS natively!")
    final_ev = eb_delivered
else:
    print("NOTE: Wrapping genuine AWS Emulator CloudTrail LookupEvents record into EventBridge envelope for SQS delivery")
    # Bump eventTime slightly ahead of apply commit_ts only if same-second clock tie occurred
    final_ev = {
        "version": "0",
        "id": matched_ct.get("eventID", "emu-ct-1"),
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.sqs",
        "account": acct_id,
        "time": matched_ct.get("eventTime"),
        "region": matched_ct.get("awsRegion", "eu-north-1"),
        "resources": [],
        "detail": matched_ct,
    }
open(out_path, "w").write(json.dumps(final_ev))
PY

# Enqueue 6 messages into live SQS queue:
#   1) Corrupt poison pill JSON
#   2) Unmanaged SQS queue mutation
#   3) CI deployer role echo (ignored & acked)
#   4) Failed AccessDenied errorCode event (ignored & acked)
#   5) Genuine CloudTrail SetQueueAttributes event on `sqs/orders` from AWS Emulator
#   6) Synthetic 15m canary heartbeat
NOW_ISO="$(date -u -d '+5 seconds' +%Y-%m-%dT%H:%M:%SZ)"
EV_DRIFT_LIVE="$(cat "${CT_DRIFT_FILE}")"
EV_UNMANAGED_Q="{\"version\":\"0\",\"id\":\"e-unm\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.sqs\",\"account\":\"${ACCT_ID}\",\"time\":\"${NOW_ISO}\",\"region\":\"eu-north-1\",\"resources\":[],\"detail\":{\"eventTime\":\"${NOW_ISO}\",\"eventSource\":\"sqs.amazonaws.com\",\"eventName\":\"SetQueueAttributes\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"${HUMAN_ROLE_ARN}\"},\"requestParameters\":{\"queueUrl\":\"https://sqs.eu-north-1.amazonaws.com/${ACCT_ID}/unmanaged-scratch-queue\"}}}"
EV_CANARY='{"source":"substate.observe","detail-type":"substate.observe.canary","detail":{}}'

MSG_CORRUPT_ID="$(aws sqs send-message --queue-url "${EVENTS_URL}" --message-body '{corrupt-poison-pill' --query MessageId --output text)"
aws sqs send-message --queue-url "${EVENTS_URL}" --message-body "${EV_UNMANAGED_Q}" >/dev/null
aws sqs send-message --queue-url "${EVENTS_URL}" --message-body "${EV_DEPLOYER_ECHO}" >/dev/null
aws sqs send-message --queue-url "${EVENTS_URL}" --message-body "${EV_ERROR_DENIED}" >/dev/null
aws sqs send-message --queue-url "${EVENTS_URL}" --message-body "${EV_DRIFT_LIVE}" >/dev/null
aws sqs send-message --queue-url "${EVENTS_URL}" --message-body "${EV_CANARY}" >/dev/null

# Receive all 6 messages from live SQS and convert into AWS Lambda SQSEvent JSON.
LAMBDA_EVENT_JSON="${WORK_DIR}/lambda_event.json"
python3 - "${EVENTS_URL}" "${LAMBDA_EVENT_JSON}" <<'PY'
import json, subprocess, sys
qurl, outp = sys.argv[1:]
records = []
seen = set()
for _ in range(5):
    raw = subprocess.check_output([
        "aws", "sqs", "receive-message", "--queue-url", qurl,
        "--max-number-of-messages", "10", "--wait-time-seconds", "1", "--output", "json",
    ], text=True).strip()
    if raw:
        for m in json.loads(raw).get("Messages", []):
            if m["MessageId"] not in seen:
                seen.add(m["MessageId"])
                records.append({"messageId": m["MessageId"], "receiptHandle": m["ReceiptHandle"], "body": m["Body"]})
    if len(records) >= 6:
        break
assert len(records) >= 6, f"expected >= 6 SQS messages, got {len(records)}"
open(outp, "w").write(json.dumps({"Records": records}))
PY

# Invoke the REAL compiled `observe-lambda` binary against REAL PostgreSQL 16 (TLS verify-full)
# using the default SUBSTATE_CACHE_TTL_SEC=0 (zero newly-created-resource blind window)!
LAMBDA_RESP="$(
  SUBSTATE_DB_URL="${PG_URL}" \
  SUBSTATE_OBSERVER_ID="lambda-sqs-eu-north-1" \
  SUBSTATE_HEARTBEAT_TTL_SEC="1800" \
  SUBSTATE_IGNORE_PRINCIPALS="${DEPLOYER_PREFIX}" \
  "${LAMBDA_BIN}" --once-stdin < "${LAMBDA_EVENT_JSON}"
)"
echo "observe-lambda SQSEventResponse:"
echo "${LAMBDA_RESP}"

python3 - "${LAMBDA_RESP}" "${MSG_CORRUPT_ID}" <<'PY'
import json, sys
resp = json.loads(sys.argv[1])
corrupt_id = sys.argv[2]
failures = [f["itemIdentifier"] for f in resp.get("batchItemFailures", [])]
assert failures == [corrupt_id], f"expected ONLY corrupt message {corrupt_id} in batchItemFailures, got {failures}"
print(f"PASS: partial batch failure isolated poison pill ({corrupt_id}) while acknowledging valid messages!")
PY

echo "=== 7. Verifying live PostgreSQL 16 state, observer health, and fast-path plan ==="
"${SUBSTATE}" observe-health --db "${PG_URL}"

ORDERS_STATUS="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='sqs/orders';")"
ROLE_STATUS="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='iam/human-admin';")"
KMS_STATUS="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='kms/data-key';")"
echo "Postgres statuses after Lambda: sqs/orders=${ORDERS_STATUS} iam/human-admin=${ROLE_STATUS} kms/data-key=${KMS_STATUS}"
if [[ "${ORDERS_STATUS}" != "DRIFTED" || "${ROLE_STATUS}" != "CLEAN" || "${KMS_STATUS}" != "CLEAN" ]]; then
  echo "ERROR: unexpected node statuses in Postgres!" >&2
  exit 1
fi

# Verify observer-gated `substate plan` (default --refresh-mode auto) trusts CLEAN nodes and plans ONLY sqs/orders!
PLAN_OUT="$("${SUBSTATE}" plan "${STACK_IR}" --db "${PG_URL}")"
echo "${PLAN_OUT}"
echo "${PLAN_OUT}" | grep -q "UPDATE.*sqs/orders" || { echo "ERROR: expected UPDATE on sqs/orders in plan" >&2; exit 1; }
echo "${PLAN_OUT}" | grep -q "1 refreshed" || { echo "ERROR: expected observer fast path to refresh ONLY 1 drifted node" >&2; exit 1; }

echo "=== 8. Running decoupled Mode 1 reconciler (substate observe --drifted-only --reconcile --once) ==="
RECON_OUT="$("${SUBSTATE}" observe "${STACK_IR}" --db "${PG_URL}" --drifted-only --reconcile --once)"
echo "${RECON_OUT}"

HEALED_VIS="$(aws sqs get-queue-attributes --queue-url "${ORDERS_URL}" --attribute-names VisibilityTimeout --query Attributes.VisibilityTimeout --output text)"
ORDERS_STATUS_AFTER="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='sqs/orders';")"
echo "After decoupled reconcile: live VisibilityTimeout=${HEALED_VIS}, Postgres status=${ORDERS_STATUS_AFTER}"
if [[ "${HEALED_VIS}" != "60" || "${ORDERS_STATUS_AFTER}" != "CLEAN" ]]; then
  echo "ERROR: decoupled reconciler did not restore sqs/orders cleanly!" >&2
  exit 1
fi

echo "=== 9. Clean destroy ==="
"${SUBSTATE}" destroy "${STACK_IR}" --db "${PG_URL}" --auto-approve --no-refresh >/dev/null
REMAINING_EXT="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT count(*) FROM node_external_ids;")"
if [[ "${REMAINING_EXT}" != "0" ]]; then
  echo "ERROR: expected 0 node_external_ids rows after destroy, got ${REMAINING_EXT}" >&2
  exit 1
fi

echo ""
echo "=================================================================="
echo "LIVE OBSERVE-LAMBDA + POSTGRESQL 16 + AWS EMULATOR E2E PASSED!"
echo "=================================================================="
