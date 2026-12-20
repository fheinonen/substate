#!/usr/bin/env bash
set -euo pipefail

# Live AWS Sandbox End-to-End Vertical Slice (hashicorp/aws v6.75.0 via OpenTofu Registry).
# Requires short-lived STS credentials in environment:
#   AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN (optional if IAM user)
# Optional overrides:
#   AWS_REGION                 (default: eu-north-1)
#   SUBSTATE_AWS_BUCKET_REGION (default: AWS_REGION; tests v6 per-resource region attribute)
#   SUBSTATE_AWS_ROLE_ARN      (optional STS assume_role ARN for cross-account sandbox)
#   SUBSTATE_AWS_BUCKET_NAME   (default: substate-e2e-<epoch>-<rand>)
#   SUBSTATE_TEST_ORG_OU       (set to 1 to also create/destroy an aws_organizations_organizational_unit)

if [[ -n "${AWS_PROFILE:-}" ]]; then
  export PATH="$HOME/.local/bin:$PATH"
  eval "$(aws configure export-credentials --profile "$AWS_PROFILE" --format env)"
  if [[ -z "${AWS_REGION:-}" ]]; then
    AWS_REGION="$(aws configure get region --profile "$AWS_PROFILE" || echo "eu-north-1")"
    export AWS_REGION
  fi
fi

if [[ -z "${AWS_ACCESS_KEY_ID:-}" || -z "${AWS_SECRET_ACCESS_KEY:-}" ]]; then
  echo "Missing AWS_PROFILE or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY in environment." >&2
  exit 1
fi

ACCOUNT_ID="${SUBSTATE_AWS_ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo "sandbox")}"

PROVIDER_BIN="$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)"
DEFAULT_REGION="${AWS_REGION:-eu-north-1}"
BUCKET_REGION="${SUBSTATE_AWS_BUCKET_REGION:-$DEFAULT_REGION}"
SUFFIX="$(date +%s)-$(( RANDOM % 9000 + 1000 ))"
BUCKET_NAME="${SUBSTATE_AWS_BUCKET_NAME:-substate-e2e-${SUFFIX}}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-e2e-XXXXXX)"
DB_PATH="${WORK_DIR}/sandbox.db"
IR_V1="${WORK_DIR}/v1.json"
IR_V2="${WORK_DIR}/v2.json"

cleanup() {
  if [[ -f "$DB_PATH" && -f "$IR_V2" ]]; then
    echo "--- Cleanup: ensuring sandbox resources are destroyed ---"
    ./zig-out/bin/substate destroy "$IR_V2" --db "$DB_PATH" || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

ASSUME_ROLE_JSON=""
if [[ -n "${SUBSTATE_AWS_ROLE_ARN:-}" ]]; then
  ASSUME_ROLE_JSON=",\"assume_role\":[{\"role_arn\":\"${SUBSTATE_AWS_ROLE_ARN}\",\"session_name\":\"substate-sandbox-e2e\"}]"
fi

OU_NODES_JSON=""
if [[ "${SUBSTATE_TEST_ORG_OU:-0}" == "1" ]]; then
  OU_NODES_JSON=",
    {
      \"id\": \"org/root/main\",
      \"kind\": \"data\",
      \"account_id\": \"${ACCOUNT_ID}\",
      \"region\": \"${DEFAULT_REGION}\",
      \"provider_key\": \"aws:sandbox\",
      \"type\": \"aws_organizations_organization\",
      \"config\": {}
    },
    {
      \"id\": \"org/ou/e2e\",
      \"account_id\": \"${ACCOUNT_ID}\",
      \"region\": \"${DEFAULT_REGION}\",
      \"provider_key\": \"aws:sandbox\",
      \"type\": \"aws_organizations_organizational_unit\",
      \"config\": {
        \"name\": \"substate-e2e-${SUFFIX}\",
        \"parent_id\": { \"\$ref\": \"org/root/main\", \"attr\": \"roots[0].id\" },
        \"tags\": { \"managed_by\": \"substate\" }
      }
    }"
fi

cat <<EOF > "$IR_V1"
{
  "ir_version": 1,
  "providers": {
    "aws:sandbox": {
      "binary": "${PROVIDER_BIN}",
      "config": {
        "region": "${DEFAULT_REGION}"${ASSUME_ROLE_JSON}
      }
    }
  },
  "nodes": [
    {
      "id": "sandbox/caller",
      "kind": "data",
      "account_id": "${ACCOUNT_ID}",
      "region": "${DEFAULT_REGION}",
      "provider_key": "aws:sandbox",
      "type": "aws_caller_identity",
      "config": {}
    },
    {
      "id": "sandbox/s3/e2e",
      "account_id": "${ACCOUNT_ID}",
      "region": "${BUCKET_REGION}",
      "provider_key": "aws:sandbox",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "region": "${BUCKET_REGION}",
        "force_destroy": true,
        "tags": {
          "managed_by": "substate",
          "stage": "create"
        }
      }
    }${OU_NODES_JSON}
  ]
}
EOF

sed 's/"stage": "create"/"stage": "updated"/' "$IR_V1" > "$IR_V2"

EXPECTED_COUNT=1
if [[ "${SUBSTATE_TEST_ORG_OU:-0}" == "1" ]]; then
  EXPECTED_COUNT=2
fi

echo "=== 1. Plan (CREATE) bucket=${BUCKET_NAME} region=${BUCKET_REGION} ==="
./zig-out/bin/substate plan "$IR_V1" --db "$DB_PATH"

echo "=== 2. Apply (CREATE) ==="
CREATE_OUT="$(./zig-out/bin/substate apply "$IR_V1" --db "$DB_PATH")"
echo "$CREATE_OUT"
grep -q "created=${EXPECTED_COUNT}" <<< "$CREATE_OUT"

echo "=== 3. Refresh & Zero-Diff Parity Check ==="
REFRESH_OUT="$(./zig-out/bin/substate plan "$IR_V1" --db "$DB_PATH" --refresh)"
echo "$REFRESH_OUT"
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_OUT"

echo "=== 4. Update (tag change: plan then apply) ==="
./zig-out/bin/substate plan "$IR_V2" --db "$DB_PATH"
UPDATE_OUT="$(./zig-out/bin/substate apply "$IR_V2" --db "$DB_PATH")"
echo "$UPDATE_OUT"
grep -q "updated=1" <<< "$UPDATE_OUT"

echo "=== 5. Status ==="
./zig-out/bin/substate status --db "$DB_PATH"

echo "=== 6. Destroy ==="
DESTROY_OUT="$(./zig-out/bin/substate destroy "$IR_V2" --db "$DB_PATH")"
echo "$DESTROY_OUT"
grep -q "deleted=${EXPECTED_COUNT}" <<< "$DESTROY_OUT"
echo "=== Live AWS Sandbox E2E PASSED ==="
