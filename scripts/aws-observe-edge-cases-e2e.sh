#!/usr/bin/env bash
set -euo pipefail

# Live Real-AWS Multi-Service & Edge-Case E2E Test for Real CloudTrail -> EventBridge -> SQS -> observe-lambda
#
# Exercises 6 real production edge cases on real AWS ($0 Free Tier, 1 temporary single-region
# management-only trail if none exists, NEVER creates a 2nd trail, zero Data Events/Insights/Config):
#   1. Multi-service CloudTrail (S3, SSM Parameter, SQS, EC2 Security Group) + Global IAM scope split
#      + zero `node_external_ids` collisions across sibling S3 buckets.
#   2. Real `sts:AssumeRole` deployer echo suppression via EventBridge `$or`/`anything-but` + boundary check.
#   3. Real failed mutating API call (`InvalidTag` -> `detail.errorCode`) dropped before SQS.
#   4. Live AWS Lambda ESM `FilterCriteria` with 3 OR'd filters (excluded-arn + missing-arn + canary).
#   5. Out-of-band resource deletion (`aws ssm delete-parameter`) -> real CloudTrail `DeleteParameter`
#      -> `observe-lambda` -> Mode 1 reconciler recreates the deleted parameter on real AWS (`created=1`).
#   6. Active Postgres lease fencing: prevents `observe-lambda` from clobbering leased nodes to `DRIFTED`.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-observe-edge-cases-e2e.sh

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
DEFAULT_VPC_ID="$(aws ec2 describe-vpcs --profile "${AWS_PROFILE}" --region "${REGION}" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
if [[ -z "${DEFAULT_VPC_ID}" || "${DEFAULT_VPC_ID}" == "None" ]]; then
  echo "ERROR: no default VPC found in ${REGION} for free aws_security_group test." >&2
  exit 1
fi
echo "Authenticated to real AWS (region=${REGION}, default VPC resolved, caller verified)"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/substate-aws-edge-e2e-XXXXXX)"
RUN_TAG="substate-edge-$(date -u +%Y%m%d%H%M%S)"
BUCKET_A="${RUN_TAG}-bkt-a"
BUCKET_B="${RUN_TAG}-bkt-b"
CT_BUCKET="${RUN_TAG}-ctlogs"
CT_TRAIL="${RUN_TAG}-trail"
SSM_NAME="/${RUN_TAG}/app-config"
APP_QUEUE="${RUN_TAG}-appq"
SG_NAME="${RUN_TAG}-sg"
DEPLOYER_ROLE="${RUN_TAG}-deployer"
OBS_DLQ="${RUN_TAG}-dlq"
OBS_QUEUE="${RUN_TAG}-events"
OBS_RULE="${RUN_TAG}-rule"
OBS_ROLE="${RUN_TAG}-lambda-role"
OBS_LAMBDA="${RUN_TAG}-marker"
CONTAINER_NAME="substate-aws-edge-pg-$$"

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
SG_ID=""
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

  if [[ -n "${CREATED_TRAIL}" ]]; then
    aws cloudtrail stop-logging --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CREATED_TRAIL}" >/dev/null 2>&1 || true
    aws cloudtrail delete-trail --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CREATED_TRAIL}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${CREATED_CT_BUCKET}" ]]; then
    aws s3 rm "s3://${CREATED_CT_BUCKET}" --recursive --profile "${AWS_PROFILE}" --region "${REGION}" >/dev/null 2>&1 || true
    aws s3api delete-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CREATED_CT_BUCKET}" >/dev/null 2>&1 || true
  fi

  # Defensive AWS CLI fallbacks (AGENTS.md #4).
  [[ -n "${ESM_UUID}" ]] && aws lambda delete-event-source-mapping --profile "${AWS_PROFILE}" --region "${REGION}" --uuid "${ESM_UUID}" >/dev/null 2>&1 || true
  aws lambda delete-function --profile "${AWS_PROFILE}" --region "${REGION}" --function-name "${OBS_LAMBDA}" >/dev/null 2>&1 || true
  aws logs delete-log-group --profile "${AWS_PROFILE}" --region "${REGION}" --log-group-name "/aws/lambda/${OBS_LAMBDA}" >/dev/null 2>&1 || true
  aws events remove-targets --profile "${AWS_PROFILE}" --region "${REGION}" --rule "${OBS_RULE}" --ids "substate-sqs" >/dev/null 2>&1 || true
  aws events delete-rule --profile "${AWS_PROFILE}" --region "${REGION}" --name "${OBS_RULE}" >/dev/null 2>&1 || true
  local qurl
  for qn in "${OBS_QUEUE}" "${OBS_DLQ}" "${APP_QUEUE}"; do
    qurl="$(aws sqs get-queue-url --profile "${AWS_PROFILE}" --region "${REGION}" --queue-name "${qn}" --query QueueUrl --output text 2>/dev/null || true)"
    [[ -n "${qurl}" ]] && aws sqs delete-queue --profile "${AWS_PROFILE}" --region "${REGION}" --queue-url "${qurl}" >/dev/null 2>&1 || true
  done
  aws ssm delete-parameter --profile "${AWS_PROFILE}" --region "${REGION}" --name "${SSM_NAME}" >/dev/null 2>&1 || true
  [[ -n "${SG_ID}" ]] && aws ec2 delete-security-group --profile "${AWS_PROFILE}" --region "${REGION}" --group-id "${SG_ID}" >/dev/null 2>&1 || true
  aws iam delete-role-policy --profile "${AWS_PROFILE}" --role-name "${OBS_ROLE}" --policy-name "${OBS_ROLE}-sqs-logs" >/dev/null 2>&1 || true
  aws iam delete-role --profile "${AWS_PROFILE}" --role-name "${OBS_ROLE}" >/dev/null 2>&1 || true
  aws iam delete-role-policy --profile "${AWS_PROFILE}" --role-name "${DEPLOYER_ROLE}" --policy-name "${DEPLOYER_ROLE}-policy" >/dev/null 2>&1 || true
  aws iam delete-role --profile "${AWS_PROFILE}" --role-name "${DEPLOYER_ROLE}" >/dev/null 2>&1 || true
  for bn in "${BUCKET_A}" "${BUCKET_B}"; do
    aws s3 rm "s3://${bn}" --recursive --profile "${AWS_PROFILE}" --region "${REGION}" >/dev/null 2>&1 || true
    aws s3api delete-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${bn}" >/dev/null 2>&1 || true
  done

  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  echo "Cleanup complete (exit=${rc})."
  exit "${rc}"
}
trap cleanup EXIT

if [[ ! -x "${SUBSTATE}" ]]; then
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
import sys, zipfile
with zipfile.ZipFile(sys.argv[2], "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zi = zipfile.ZipInfo("bootstrap")
    zi.external_attr = 0o755 << 16
    zf.writestr(zi, open(sys.argv[1], "rb").read())
PY

echo "=== 2. Starting ephemeral PostgreSQL 16 (TLS verify-full) & single \$0 CloudTrail trail ==="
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
  docker exec "${CONTAINER_NAME}" pg_isready -h 127.0.0.1 -p 5432 -U substate -d substate >/dev/null 2>&1 && break
  sleep 0.5
done

# AGENTS.md Rule #2: NEVER create a second CloudTrail management trail.
EXISTING_TRAIL="$(aws cloudtrail describe-trails --profile "${AWS_PROFILE}" --region "${REGION}" --include-shadow-trails \
  --query "trailList[?IsMultiRegionTrail==\`true\` || HomeRegion==\`${REGION}\`].Name | [0]" --output text 2>/dev/null || true)"
if [[ -n "${EXISTING_TRAIL}" && "${EXISTING_TRAIL}" != "None" ]]; then
  echo "Reusing existing CloudTrail trail '${EXISTING_TRAIL}' (zero new trails created)"
else
  if [[ "${REGION}" == "us-east-1" ]]; then
    aws s3api create-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CT_BUCKET}" >/dev/null
  else
    aws s3api create-bucket --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CT_BUCKET}" \
      --create-bucket-configuration "LocationConstraint=${REGION}" >/dev/null
  fi
  CREATED_CT_BUCKET="${CT_BUCKET}"
  cat > "${WORK_DIR}/ct_pol.json" <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid":"Acl","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::${CT_BUCKET}","Condition":{"StringEquals":{"aws:SourceArn":"arn:aws:cloudtrail:${REGION}:${ACCOUNT_ID}:trail/${CT_TRAIL}"}}},
    {"Sid":"Put","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::${CT_BUCKET}/AWSLogs/${ACCOUNT_ID}/*","Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","aws:SourceArn":"arn:aws:cloudtrail:${REGION}:${ACCOUNT_ID}:trail/${CT_TRAIL}"}}}
  ]
}
EOF
  aws s3api put-bucket-policy --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${CT_BUCKET}" --policy "file://${WORK_DIR}/ct_pol.json" >/dev/null
  aws cloudtrail create-trail --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CT_TRAIL}" --s3-bucket-name "${CT_BUCKET}" --no-is-multi-region-trail --no-include-global-service-events >/dev/null
  CREATED_TRAIL="${CT_TRAIL}"
  aws cloudtrail start-logging --profile "${AWS_PROFILE}" --region "${REGION}" --name "${CT_TRAIL}" >/dev/null
  echo "Temporary single-region CloudTrail trail '${CT_TRAIL}' started (\$0 first copy, deleted on EXIT)"
fi

echo "=== 3. Phase A: Provisioning 4 regional services (2x S3, SSM, SQS, EC2 SG) + global IAM deployer role ==="
PHASE_A_IR="${WORK_DIR}/phase-a.json"
python3 - "${PHASE_A_IR}" "${PROVIDER_BIN}" "${ACCOUNT_ID}" "${REGION}" "${AWS_PROFILE}" "${CALLER_ARN}" \
  "${BUCKET_A}" "${BUCKET_B}" "${SSM_NAME}" "${APP_QUEUE}" "${SG_NAME}" "${DEFAULT_VPC_ID}" "${DEPLOYER_ROLE}" <<'PY'
import json, sys

(
    outp, prov, acct, reg, prof, caller_arn,
    bkt_a, bkt_b, ssm_name, app_q, sg_name, vpc_id, dep_role,
) = sys.argv[1:]

doc = {
    "ir_version": 1,
    "providers": {
        f"aws:{acct}": {"binary": prov, "config": {"region": reg, "profile": prof}},
    },
    "nodes": [
        {
            "id": "s3/bkt-a", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_s3_bucket",
            "config": {"bucket": bkt_a, "force_destroy": True, "tags": {"env": "edge", "role": "a"}},
        },
        {
            "id": "s3/bkt-b", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_s3_bucket",
            "config": {"bucket": bkt_b, "force_destroy": True, "tags": {"env": "edge", "role": "b"}},
        },
        {
            "id": "ssm/param", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_ssm_parameter",
            "config": {"name": ssm_name, "type": "String", "value": "intended-v1", "tags": {"env": "edge"}},
        },
        {
            "id": "sqs/app-queue", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_sqs_queue",
            "config": {"name": app_q, "visibility_timeout_seconds": 30, "tags": {"env": "edge"}},
        },
        {
            "id": "ec2/sg", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_security_group",
            "config": {"name": sg_name, "description": "substate edge-case SG", "vpc_id": vpc_id, "ingress": [], "tags": {"env": "edge"}},
        },
        {
            "id": "iam/deployer", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_iam_role",
            "config": {
                "name": dep_role,
                "assume_role_policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": {"AWS": caller_arn},
                        "Action": "sts:AssumeRole",
                    }],
                }),
                "tags": {"env": "edge"},
            },
        },
        {
            "id": "iam/deployer-policy", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
            "type": "aws_iam_role_policy",
            "config": {
                "name": f"{dep_role}-policy",
                "role": {"$ref": "iam/deployer", "attr": "id"},
                "policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["s3:PutBucketTagging", "s3:GetBucketTagging"],
                        "Resource": [f"arn:aws:s3:::{bkt_a}", f"arn:aws:s3:::{bkt_b}"],
                    }],
                }),
            },
        },
    ],
}
open(outp, "w").write(json.dumps(doc, indent=2))
PY

ACTIVE_IR="${PHASE_A_IR}"
"${SUBSTATE}" apply "${PHASE_A_IR}" --db "${PG_URL}" --auto-approve --no-refresh
SG_ID="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT live_state_json::jsonb->>'id' FROM nodes WHERE node_id='ec2/sg';")"
APP_QUEUE_URL="$(aws sqs get-queue-url --profile "${AWS_PROFILE}" --region "${REGION}" --queue-name "${APP_QUEUE}" --query QueueUrl --output text)"
DEPLOYER_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${DEPLOYER_ROLE}"

# Edge Case #1 Check: ZERO shared external_id collisions between sibling nodes!
SHARED_EXT="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc \
  "SELECT count(*) FROM (SELECT external_id FROM node_external_ids WHERE node_id IN ('s3/bkt-a','s3/bkt-b','ssm/param','sqs/app-queue','ec2/sg') GROUP BY external_id HAVING count(DISTINCT node_id) > 1) t;")"
echo "Shared node_external_ids across 5 workload nodes: ${SHARED_EXT}"
if [[ "${SHARED_EXT}" != "0" ]]; then
  echo "ERROR: found ${SHARED_EXT} colliding external_id(s) across sibling nodes:" >&2
  docker exec "${CONTAINER_NAME}" psql -U substate -d substate -c \
    "SELECT external_id, array_agg(node_id) FROM node_external_ids GROUP BY external_id HAVING count(DISTINCT node_id) > 1;" >&2
  exit 1
fi
echo "PASS [Edge #1]: ZERO shared external_id collisions across 2x S3, SSM, SQS, EC2 SG!"

echo "=== 4. Verifying regional vs global observe-pattern & 3-filter Lambda ESM ==="
REGIONAL_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --region-scope regional --ignore-principal "${DEPLOYER_ROLE_ARN}")"
GLOBAL_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --region-scope global --ignore-principal "${DEPLOYER_ROLE_ARN}")"
ESM_PAT="$("${SUBSTATE}" observe-pattern --db "${PG_URL}" --region-scope regional --esm-filter --ignore-principal "${DEPLOYER_ROLE_ARN}")"
echo "Regional EventBridge pattern: ${REGIONAL_PAT}"
echo "Global (us-east-1) pattern:   ${GLOBAL_PAT}"

python3 - "${REGIONAL_PAT}" "${GLOBAL_PAT}" "${ESM_PAT}" <<'PY'
import json, sys
reg = json.loads(sys.argv[1])
glob = json.loads(sys.argv[2])
esm = json.loads(sys.argv[3])
assert reg["detail"]["eventSource"] == ["ec2.amazonaws.com", "s3.amazonaws.com", "sqs.amazonaws.com", "ssm.amazonaws.com"], reg
assert glob["detail"]["eventSource"] == ["iam.amazonaws.com"], glob
assert reg["detail"]["errorCode"] == [{"exists": False}], reg
assert "$or" in reg["detail"], reg
assert len(esm["Filters"]) == 3, f"expected 3 ESM filters (exclude-arn + missing-arn + canary), got {len(esm['Filters'])}"
print("PASS [Edge #1b]: Regional/Global split, errorCode exists:false, $or missing-arn, and 3-filter ESM verified!")
PY

# Verify live AWS EventBridge matcher on boundary + AWSService + errorCode cases:
for case_spec in \
  "awssvc|True|{\"version\":\"0\",\"id\":\"1\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.ec2\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"ec2.amazonaws.com\",\"eventName\":\"AuthorizeSecurityGroupIngress\",\"readOnly\":false,\"userIdentity\":{\"type\":\"AWSService\",\"invokedBy\":\"ecs.amazonaws.com\"}}}" \
  "errcode|False|{\"version\":\"0\",\"id\":\"2\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"errorCode\":\"InvalidTag\",\"userIdentity\":{\"arn\":\"${CALLER_ARN}\"}}}" \
  "deployer|False|{\"version\":\"0\",\"id\":\"3\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"arn:aws:sts::${ACCOUNT_ID}:assumed-role/${DEPLOYER_ROLE}/ci-session\"}}}" \
  "boundary|True|{\"version\":\"0\",\"id\":\"4\",\"detail-type\":\"AWS API Call via CloudTrail\",\"source\":\"aws.s3\",\"account\":\"${ACCOUNT_ID}\",\"time\":\"2026-12-24T12:00:00Z\",\"region\":\"${REGION}\",\"resources\":[],\"detail\":{\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"userIdentity\":{\"arn\":\"arn:aws:sts::${ACCOUNT_ID}:assumed-role/${DEPLOYER_ROLE}-admin/human\"}}}"; do
  IFS='|' read -r cname expected evjson <<< "${case_spec}"
  got="$(aws events test-event-pattern --profile "${AWS_PROFILE}" --region "${REGION}" --event-pattern "${REGIONAL_PAT}" --event "${evjson}" --query Result --output text)"
  echo "Live EventBridge test-event-pattern [${cname}]: got=${got} expected=${expected}"
  if [[ "${got}" != "${expected}" ]]; then
    echo "ERROR: EventBridge pattern check [${cname}] failed!" >&2
    exit 1
  fi
done

echo "=== 5. Phase B: Deploying EventBridge rule + SQS/DLQ + ARM64 Lambda + 3-filter ESM ==="
PHASE_B_IR="${WORK_DIR}/phase-b.json"
python3 - "${PHASE_A_IR}" "${PHASE_B_IR}" "${ACCOUNT_ID}" "${REGION}" \
  "${OBS_DLQ}" "${OBS_QUEUE}" "${OBS_RULE}" "${OBS_ROLE}" "${OBS_LAMBDA}" "${LAMBDA_ARM64_ZIP}" \
  "${REGIONAL_PAT}" "${ESM_PAT}" "${DEPLOYER_ROLE_ARN}" <<'PY'
import json, sys

(
    in_a, out_b, acct, reg,
    dlq, queue, rule, role, lam, lam_zip, reg_pat, esm_pat_json, dep_arn,
) = sys.argv[1:]

doc = json.load(open(in_a))
esm_filters = [{"pattern": f["Pattern"]} for f in json.loads(esm_pat_json)["Filters"]]
q_arn = f"arn:aws:sqs:{reg}:{acct}:{queue}"
r_arn = f"arn:aws:events:{reg}:{acct}:rule/{rule}"

doc["nodes"].extend([
    {
        "id": "obs/dlq", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_sqs_queue", "config": {"name": dlq, "message_retention_seconds": 1209600},
    },
    {
        "id": "obs/queue", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_sqs_queue", "depends_on": ["obs/dlq"],
        "config": {
            "name": queue, "receive_wait_time_seconds": 20, "visibility_timeout_seconds": 60,
            "redrive_policy": {"$concat": ['{"deadLetterTargetArn":"', {"$ref": "obs/dlq", "attr": "arn"}, '","maxReceiveCount":5}']},
            "policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                    "Action": "sqs:SendMessage", "Resource": q_arn,
                    "Condition": {"ArnEquals": {"aws:SourceArn": r_arn}},
                }],
            }),
        },
    },
    {
        "id": "obs/rule", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_cloudwatch_event_rule",
        "config": {"name": rule, "state": "ENABLED", "event_pattern": reg_pat},
    },
    {
        "id": "obs/target", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_cloudwatch_event_target",
        "config": {"rule": {"$ref": "obs/rule", "attr": "name"}, "target_id": "substate-sqs", "arn": {"$ref": "obs/queue", "attr": "arn"}},
    },
    {
        "id": "obs/role", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_iam_role",
        "config": {
            "name": role,
            "assume_role_policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
            }),
        },
    },
    {
        "id": "obs/policy", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_iam_role_policy",
        "config": {
            "name": f"{role}-sqs-logs", "role": {"$ref": "obs/role", "attr": "id"},
            "policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], "Resource": q_arn},
                    {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], "Resource": f"arn:aws:logs:{reg}:{acct}:log-group:/aws/lambda/{lam}:*"},
                ],
            }),
        },
    },
    {
        "id": "obs/lambda", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_lambda_function", "depends_on": ["obs/policy"],
        "config": {
            "function_name": lam, "role": {"$ref": "obs/role", "attr": "arn"},
            "runtime": "provided.al2023", "handler": "bootstrap", "architectures": ["arm64"],
            "filename": lam_zip, "memory_size": 128, "timeout": 10,
            "environment": [{"variables": {
                "SUBSTATE_DB_URL": "postgres://substate:placeholder@127.0.0.1:1/substate?sslmode=disable",
                "SUBSTATE_OBSERVER_ID": f"lambda-edge-{reg}",
                "SUBSTATE_IGNORE_PRINCIPALS": dep_arn,
            }}],
        },
    },
    {
        "id": "obs/esm", "account_id": acct, "region": reg, "provider_key": f"aws:{acct}",
        "type": "aws_lambda_event_source_mapping",
        "config": {
            "event_source_arn": {"$ref": "obs/queue", "attr": "arn"},
            "function_name": {"$ref": "obs/lambda", "attr": "arn"},
            "batch_size": 10, "enabled": False,
            "function_response_types": ["ReportBatchItemFailures"],
            "filter_criteria": [{"filter": esm_filters}],
        },
    },
])
open(out_b, "w").write(json.dumps(doc, indent=2))
PY

ACTIVE_IR="${PHASE_B_IR}"
"${SUBSTATE}" apply "${PHASE_B_IR}" --db "${PG_URL}" --auto-approve --no-refresh --max-retries 6
ESM_UUID="$(aws lambda list-event-source-mappings --profile "${AWS_PROFILE}" --region "${REGION}" --function-name "${OBS_LAMBDA}" --query 'EventSourceMappings[0].UUID' --output text)"
OBS_QUEUE_URL="$(aws sqs get-queue-url --profile "${AWS_PROFILE}" --region "${REGION}" --queue-name "${OBS_QUEUE}" --query QueueUrl --output text)"
echo "PASS [Edge #4]: AWS Lambda accepted 3-filter ESM FilterCriteria (uuid=${ESM_UUID})!"

echo "=== 6. Inducing REAL multi-service drift + REAL sts:AssumeRole echo + REAL failed InvalidTag call ==="
# First wait until the brand-new EventBridge rule finishes propagating (~50-60s) using a probe tag on s3/bkt-a,
# then fire ALL 4 service mutations + assumed-role call on s3/bkt-b + failed InvalidTag call on s3/bkt-b!
MULTI_BATCH="${WORK_DIR}/multi_service_batch.json"
S3_EVENT_FILE="${WORK_DIR}/s3_drift_event.json"
python3 - "${AWS_PROFILE}" "${REGION}" "${OBS_QUEUE_URL}" "${BUCKET_A}" "${BUCKET_B}" \
  "${SSM_NAME}" "${APP_QUEUE_URL}" "${SG_ID}" "${DEPLOYER_ROLE_ARN}" "${MULTI_BATCH}" "${S3_EVENT_FILE}" <<'PY'
import json, os, subprocess, sys, time

(
    prof, reg, obs_qurl, bkt_a, bkt_b,
    ssm_name, app_qurl, sg_id, dep_role_arn, batch_out, s3_ev_out,
) = sys.argv[1:]

def drain_and_collect(wait_sec=10):
    raw = subprocess.check_output([
        "aws", "sqs", "receive-message", "--profile", prof, "--region", reg,
        "--queue-url", obs_qurl, "--max-number-of-messages", "10",
        "--wait-time-seconds", str(wait_sec), "--output", "json",
    ], text=True).strip()
    if not raw:
        return []
    out = []
    for m in json.loads(raw).get("Messages", []):
        subprocess.run([
            "aws", "sqs", "delete-message", "--profile", prof, "--region", reg,
            "--queue-url", obs_qurl, "--receipt-handle", m["ReceiptHandle"],
        ], check=False)
        out.append(m)
    return out

# 6a. Warm up brand-new EventBridge rule until first real S3 PutBucketTagging arrives (~50-60s).
print("Warming up newly created EventBridge rule via real S3 PutBucketTagging...")
warm_deadline = time.time() + 180
rule_active = False
last_probe = 0.0
probe_i = 0
while time.time() < warm_deadline and not rule_active:
    if time.time() - last_probe >= 25:
        probe_i += 1
        subprocess.run([
            "aws", "s3api", "put-bucket-tagging", "--profile", prof, "--region", reg,
            "--bucket", bkt_a, "--tagging", f"TagSet=[{{Key=env,Value=edge}},{{Key=role,Value=a}},{{Key=warmup,Value=p{probe_i}}}]",
        ], check=True)
        last_probe = time.time()
    for m in drain_and_collect(10):
        ev = json.loads(m["Body"])
        det = ev.get("detail") or {}
        if det.get("eventName") == "PutBucketTagging" and (det.get("requestParameters") or {}).get("bucketName") == bkt_a:
            rule_active = True
            print(f"EventBridge rule active after warmup probe #{probe_i}!")
            break
assert rule_active, "TIMEOUT: EventBridge rule never activated within 180s"

# 6b. Now the rule is HOT! Fire ALL edge cases simultaneously:
#   (i)   REAL sts:AssumeRole as deployer on s3/bkt-b (MUST be suppressed by EventBridge before SQS!)
print("Calling REAL sts:AssumeRole on deployer role & mutating s3/bkt-b (must be suppressed before SQS)...")
creds = None
for _ in range(12):
    p = subprocess.run([
        "aws", "sts", "assume-role", "--profile", prof, "--region", reg,
        "--role-arn", dep_role_arn, "--role-session-name", "substate-ci-live-test",
        "--output", "json",
    ], capture_output=True, text=True)
    if p.returncode == 0:
        creds = json.loads(p.stdout)["Credentials"]
        break
    time.sleep(2)
assert creds is not None, "Failed to assume real deployer IAM role"
dep_env = {k: v for k, v in os.environ.items() if k not in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")}
dep_env.update({
    "AWS_ACCESS_KEY_ID": creds["AccessKeyId"],
    "AWS_SECRET_ACCESS_KEY": creds["SecretAccessKey"],
    "AWS_SESSION_TOKEN": creds["SessionToken"],
    "AWS_REGION": reg,
})
subprocess.run([
    "aws", "s3api", "put-bucket-tagging", "--region", reg, "--bucket", bkt_b,
    "--tagging", "TagSet=[{Key=env,Value=edge},{Key=role,Value=b}]",
], env=dep_env, check=True)

#   (ii)  REAL failed mutating API call on s3/bkt-b (aws: prefix tag -> HTTP 400 InvalidTag -> CloudTrail errorCode!)
print("Issuing REAL failed mutating API call (aws:forbidden tag -> S3 InvalidTag errorCode; must be dropped before SQS)...")
fail_p = subprocess.run([
    "aws", "s3api", "put-bucket-tagging", "--profile", prof, "--region", reg,
    "--bucket", bkt_b, "--tagging", "TagSet=[{Key=aws:forbidden,Value=bad}]",
], capture_output=True, text=True)
assert fail_p.returncode != 0, "Expected aws:forbidden tag to be rejected by AWS S3"

#   (iii) 4 REAL out-of-band human drift mutations across 4 AWS services!
print("Applying 4 REAL out-of-band human drift mutations across S3, SSM, SQS, and EC2 Security Group...")
subprocess.run([
    "aws", "s3api", "put-bucket-tagging", "--profile", prof, "--region", reg,
    "--bucket", bkt_a, "--tagging", "TagSet=[{Key=env,Value=edge},{Key=role,Value=a},{Key=drift,Value=live-s3}]",
], check=True)
subprocess.run([
    "aws", "ssm", "put-parameter", "--profile", prof, "--region", reg,
    "--name", ssm_name, "--type", "String", "--value", "drifted-ssm-value", "--overwrite",
], stdout=subprocess.DEVNULL, check=True)
subprocess.run([
    "aws", "sqs", "set-queue-attributes", "--profile", prof, "--region", reg,
    "--queue-url", app_qurl, "--attributes", "VisibilityTimeout=99",
], check=True)
subprocess.run([
    "aws", "ec2", "authorize-security-group-ingress", "--profile", prof, "--region", reg,
    "--group-id", sg_id, "--protocol", "tcp", "--port", "8443", "--cidr", "127.0.0.1/32",
], stdout=subprocess.DEVNULL, check=True)

# 6c. Poll SQS until all 4 service events arrive, then wait an extra 15s to prove ZERO leaks for bkt_b/errorCode!
wanted = {"s3": None, "ssm": None, "sqs": None, "ec2": None}
leaks = []
poll_start = time.time()
retried_missing = False
deadline = poll_start + 150
extra_until = None

while time.time() < deadline:
    if not retried_missing and time.time() - poll_start >= 45 and not all(wanted.values()):
        retried_missing = True
        still_missing = [k for k, v in wanted.items() if v is None]
        print(f"Re-issuing mutation(s) for still-propagating service(s): {still_missing}", flush=True)
        if wanted["s3"] is None:
            subprocess.run([
                "aws", "s3api", "put-bucket-tagging", "--profile", prof, "--region", reg,
                "--bucket", bkt_a, "--tagging", "TagSet=[{Key=env,Value=edge},{Key=role,Value=a},{Key=drift,Value=live-s3-retry}]",
            ], check=True)
        if wanted["ssm"] is None:
            subprocess.run([
                "aws", "ssm", "put-parameter", "--profile", prof, "--region", reg,
                "--name", ssm_name, "--type", "String", "--value", "drifted-ssm-value-2", "--overwrite",
            ], stdout=subprocess.DEVNULL, check=True)
        if wanted["sqs"] is None:
            subprocess.run([
                "aws", "sqs", "set-queue-attributes", "--profile", prof, "--region", reg,
                "--queue-url", app_qurl, "--attributes", "VisibilityTimeout=98",
            ], check=True)
        if wanted["ec2"] is None:
            subprocess.run([
                "aws", "ec2", "authorize-security-group-ingress", "--profile", prof, "--region", reg,
                "--group-id", sg_id, "--protocol", "tcp", "--port", "8444", "--cidr", "127.0.0.1/32",
            ], stdout=subprocess.DEVNULL, check=False)

    msgs = drain_and_collect(5)
    for m in msgs:
        ev = json.loads(m["Body"])
        det = ev.get("detail") or {}
        src = det.get("eventSource", "")
        name = det.get("eventName", "")
        req = det.get("requestParameters") or {}
        if det.get("errorCode"):
            leaks.append(f"errorCode={det['errorCode']}:{name}")
        if src == "s3.amazonaws.com" and req.get("bucketName") == bkt_b:
            leaks.append(f"bkt_b_leaked:{name}:arn={(det.get('userIdentity') or {}).get('arn')}")
        if src == "s3.amazonaws.com" and name == "PutBucketTagging" and req.get("bucketName") == bkt_a:
            wanted["s3"] = m
        elif src == "ssm.amazonaws.com" and name == "PutParameter" and req.get("name") == ssm_name:
            wanted["ssm"] = m
        elif src == "sqs.amazonaws.com" and name == "SetQueueAttributes" and req.get("queueUrl") == app_qurl:
            wanted["sqs"] = m
        elif src == "ec2.amazonaws.com" and name == "AuthorizeSecurityGroupIngress" and req.get("groupId") == sg_id:
            wanted["ec2"] = m
    if all(wanted.values()):
        if extra_until is None:
            extra_until = time.time() + 15
            print("All 4 multi-service real CloudTrail events received! Waiting 15s to confirm zero deployer/errorCode leaks...")
        elif time.time() >= extra_until:
            break

missing = [k for k, v in wanted.items() if v is None]
assert not missing, f"TIMEOUT: missing real CloudTrail events for services: {missing}"
assert not leaks, f"FAIL: unexpected CloudTrail event(s) leaked past EventBridge filter: {leaks}"
print("PASS [Edge #2 & #3]: Received ALL 4 real CloudTrail events (S3, SSM, SQS, EC2 SG) with ZERO deployer-echo & ZERO errorCode leaks!")

batch = {
    "Records": [
        {"messageId": m["MessageId"], "body": m["Body"]} for m in wanted.values()
    ] + [
        {"messageId": "canary-hb", "body": json.dumps({"source": "substate.observe", "detail-type": "substate.observe.canary", "detail": {}})},
    ]
}
open(batch_out, "w").write(json.dumps(batch))
open(s3_ev_out, "w").write(json.dumps({"Records": [{"messageId": wanted["s3"]["MessageId"], "body": wanted["s3"]["Body"]}]}))
PY

echo "=== 7. Processing all 4 real CloudTrail events in observe-lambda -> Postgres 16 (CacheTTL=0) ==="
SUBSTATE_DB_URL="${PG_URL}" \
SUBSTATE_OBSERVER_ID="lambda-edge-${REGION}" \
SUBSTATE_IGNORE_PRINCIPALS="${DEPLOYER_ROLE_ARN}" \
  "${LAMBDA_LOCAL_BIN}" --once-stdin < "${MULTI_BATCH}"

docker exec "${CONTAINER_NAME}" psql -U substate -d substate -c \
  "SELECT node_id, status FROM nodes WHERE node_id IN ('s3/bkt-a','s3/bkt-b','ssm/param','sqs/app-queue','ec2/sg') ORDER BY node_id;"

for nid in "s3/bkt-a" "ssm/param" "sqs/app-queue" "ec2/sg"; do
  st="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='${nid}';")"
  if [[ "${st}" != "DRIFTED" ]]; then
    echo "ERROR: expected ${nid}=DRIFTED from real CloudTrail, got ${st}" >&2
    exit 1
  fi
done
BKT_B_ST="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='s3/bkt-b';")"
if [[ "${BKT_B_ST}" != "CLEAN" ]]; then
  echo "ERROR: sibling node s3/bkt-b should stay CLEAN, got ${BKT_B_ST}" >&2
  exit 1
fi
echo "PASS [Edge #1c]: Exactly 4/5 workload nodes marked DRIFTED; untouched sibling s3/bkt-b stayed CLEAN!"

echo "=== 8. Running decoupled Mode 1 reconciler across all 4 drifted AWS services ==="
"${SUBSTATE}" observe "${PHASE_B_IR}" --db "${PG_URL}" --drifted-only --reconcile --once

# Verify all 4 services were restored on REAL AWS!
SSM_VAL="$(aws ssm get-parameter --profile "${AWS_PROFILE}" --region "${REGION}" --name "${SSM_NAME}" --query Parameter.Value --output text)"
SQS_VT="$(aws sqs get-queue-attributes --profile "${AWS_PROFILE}" --region "${REGION}" --queue-url "${APP_QUEUE_URL}" --attribute-names VisibilityTimeout --query Attributes.VisibilityTimeout --output text)"
SG_INGRESS="$(aws ec2 describe-security-groups --profile "${AWS_PROFILE}" --region "${REGION}" --group-ids "${SG_ID}" --query 'length(SecurityGroups[0].IpPermissions)' --output text)"
S3A_TAGS="$(aws s3api get-bucket-tagging --profile "${AWS_PROFILE}" --region "${REGION}" --bucket "${BUCKET_A}" --output json)"
echo "Post-reconcile real AWS state: SSM=${SSM_VAL} SQS_VT=${SQS_VT} SG_IngressCount=${SG_INGRESS}"
if [[ "${SSM_VAL}" != "intended-v1" || "${SQS_VT}" != "30" || "${SG_INGRESS}" != "0" ]] || echo "${S3A_TAGS}" | grep -q "live-s3"; then
  echo "ERROR: one or more real AWS resources were not remediated!" >&2
  exit 1
fi
echo "PASS [Edge #4b]: Decoupled Mode 1 reconciler remediated ALL 4 AWS services (S3, SSM, SQS, EC2 SG)!"

echo "=== 9. Edge Case #5: Out-of-band DELETION (aws ssm delete-parameter) -> CloudTrail -> Mode 1 Recreation ==="
aws ssm delete-parameter --profile "${AWS_PROFILE}" --region "${REGION}" --name "${SSM_NAME}"
DEL_BATCH="${WORK_DIR}/ssm_delete_batch.json"
python3 - "${AWS_PROFILE}" "${REGION}" "${OBS_QUEUE_URL}" "${SSM_NAME}" "${DEL_BATCH}" <<'PY'
import json, subprocess, sys, time
prof, reg, qurl, ssm_name, outp = sys.argv[1:]
deadline = time.time() + 120
got = None
while time.time() < deadline and got is None:
    raw = subprocess.check_output([
        "aws", "sqs", "receive-message", "--profile", prof, "--region", reg,
        "--queue-url", qurl, "--max-number-of-messages", "10",
        "--wait-time-seconds", "10", "--output", "json",
    ], text=True).strip()
    if not raw:
        continue
    for m in json.loads(raw).get("Messages", []):
        subprocess.run([
            "aws", "sqs", "delete-message", "--profile", prof, "--region", reg,
            "--queue-url", qurl, "--receipt-handle", m["ReceiptHandle"],
        ], check=False)
        ev = json.loads(m["Body"])
        det = ev.get("detail") or {}
        if det.get("eventName") == "DeleteParameter" and (det.get("requestParameters") or {}).get("name") == ssm_name:
            got = m
            break
assert got is not None, "TIMEOUT: real CloudTrail DeleteParameter event never arrived in SQS"
print(f"Received REAL CloudTrail DeleteParameter event (eventID={json.loads(got['Body'])['detail']['eventID']})!")
open(outp, "w").write(json.dumps({"Records": [{"messageId": got["MessageId"], "body": got["Body"]}]}))
PY

SUBSTATE_DB_URL="${PG_URL}" \
SUBSTATE_OBSERVER_ID="lambda-edge-${REGION}" \
SUBSTATE_IGNORE_PRINCIPALS="${DEPLOYER_ROLE_ARN}" \
  "${LAMBDA_LOCAL_BIN}" --once-stdin < "${DEL_BATCH}"

SSM_ST="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='ssm/param';")"
if [[ "${SSM_ST}" != "DRIFTED" ]]; then
  echo "ERROR: expected ssm/param=DRIFTED after DeleteParameter, got ${SSM_ST}" >&2
  exit 1
fi
PLAN_DEL="$("${SUBSTATE}" plan "${PHASE_B_IR}" --db "${PG_URL}")"
echo "${PLAN_DEL}"
echo "${PLAN_DEL}" | grep -q "CREATE.*ssm/param" || { echo "ERROR: expected fast-path plan CREATE ssm/param" >&2; exit 1; }
echo "${PLAN_DEL}" | grep -q "1 refreshed" || { echo "ERROR: expected fast-path plan to refresh ONLY 1 node" >&2; exit 1; }

# 9a. Default safe Mode 1 MUST block auto-recreation (`blocked=1`) unless --reconcile-allow-create is passed.
RECON_BLOCKED="$("${SUBSTATE}" observe "${PHASE_B_IR}" --db "${PG_URL}" --drifted-only --reconcile --once)"
echo "${RECON_BLOCKED}"
echo "${RECON_BLOCKED}" | grep -q "blocked=1" || { echo "ERROR: expected default Mode 1 to report blocked=1 on out-of-band DELETE" >&2; exit 1; }

# 9b. Explicit --reconcile-allow-create recreates the deleted SSM parameter on real AWS (`created=1`)!
RECON_CREATE="$("${SUBSTATE}" observe "${PHASE_B_IR}" --db "${PG_URL}" --drifted-only --reconcile --reconcile-allow-create --once)"
echo "${RECON_CREATE}"
echo "${RECON_CREATE}" | grep -q "created=1" || { echo "ERROR: expected --reconcile-allow-create to report created=1" >&2; exit 1; }
SSM_RECREATED="$(aws ssm get-parameter --profile "${AWS_PROFILE}" --region "${REGION}" --name "${SSM_NAME}" --query Parameter.Value --output text)"
if [[ "${SSM_RECREATED}" != "intended-v1" ]]; then
  echo "ERROR: expected recreated SSM parameter value 'intended-v1', got '${SSM_RECREATED}'" >&2
  exit 1
fi
echo "PASS [Edge #5]: Out-of-band DeleteParameter safely blocked by default & auto-recreated with --reconcile-allow-create!"

echo "=== 10. Edge Case #6: Active Postgres Lease Fencing vs Live CloudTrail Event ==="
NOW_SEC="$(date -u +%s)"
FUTURE_EXP="$((NOW_SEC + 600))"
docker exec "${CONTAINER_NAME}" psql -U substate -d substate -c \
  "INSERT INTO leases (node_id, run_id, fencing_token, expires_at) VALUES ('s3/bkt-a', 'active-apply-runner', 999, ${FUTURE_EXP}) ON CONFLICT (node_id) DO UPDATE SET expires_at = ${FUTURE_EXP};" >/dev/null
# Make sure eventTime is >= last_observed_at so ONLY the active lease can block marking DRIFTED!
docker exec "${CONTAINER_NAME}" psql -U substate -d substate -c \
  "UPDATE nodes SET status='CLEAN', last_observed_at=1 WHERE node_id='s3/bkt-a';" >/dev/null

SUBSTATE_DB_URL="${PG_URL}" \
SUBSTATE_OBSERVER_ID="lambda-edge-${REGION}" \
SUBSTATE_IGNORE_PRINCIPALS="${DEPLOYER_ROLE_ARN}" \
  "${LAMBDA_LOCAL_BIN}" --once-stdin < "${S3_EVENT_FILE}"

LEASED_ST="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='s3/bkt-a';")"
if [[ "${LEASED_ST}" != "CLEAN" ]]; then
  echo "ERROR: active lease failed to protect s3/bkt-a from being clobbered to ${LEASED_ST}!" >&2
  exit 1
fi
# Release lease and confirm the exact same event now marks s3/bkt-a DRIFTED.
docker exec "${CONTAINER_NAME}" psql -U substate -d substate -c "DELETE FROM leases WHERE node_id='s3/bkt-a';" >/dev/null
SUBSTATE_DB_URL="${PG_URL}" \
SUBSTATE_OBSERVER_ID="lambda-edge-${REGION}" \
SUBSTATE_IGNORE_PRINCIPALS="${DEPLOYER_ROLE_ARN}" \
  "${LAMBDA_LOCAL_BIN}" --once-stdin < "${S3_EVENT_FILE}"
UNLEASED_ST="$(docker exec "${CONTAINER_NAME}" psql -U substate -d substate -tAc "SELECT status FROM nodes WHERE node_id='s3/bkt-a';")"
if [[ "${UNLEASED_ST}" != "DRIFTED" ]]; then
  echo "ERROR: expected s3/bkt-a=DRIFTED after lease release, got ${UNLEASED_ST}" >&2
  exit 1
fi
echo "PASS [Edge #6]: Active Postgres lease fenced observe-lambda; releasing lease immediately allowed drift marking!"

echo ""
echo "========================================================================"
echo "ALL 6 LIVE REAL-AWS CLOUDTRAIL EDGE-CASE TESTS PASSED!"
echo "========================================================================"
