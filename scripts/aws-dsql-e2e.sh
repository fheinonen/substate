#!/usr/bin/env bash
set -euo pipefail

# Live AWS Amazon Aurora DSQL E2E Test ($0.00 permanent Free Tier: 100k DPUs + 1 GB/mo, true scale-to-zero).
#
# Also exercises a modern Terraform Plugin Framework resource (`aws_dsql_cluster`) inside
# `hashicorp/aws v6.75.0` through `substate` + `tfshim` with zero Terraform CLI involvement:
#   1. Provisions an Aurora DSQL cluster (`AWS_OWNED_KMS_KEY`, `deletion_protection_enabled = false`).
#   2. Verifies the cluster is `ACTIVE` via `aws dsql get-cluster` and generates an IAM DB auth token.
#   3. Verifies zero-diff `--refresh` (`0 mutations, 0 drifted`).
#   4. Injects real out-of-band tag drift via `aws dsql tag-resource`, catches it with
#      `substate observe --once` (`drifted=1`), plans surgical in-place `UPDATE` (`replaced=0`),
#      remediates via `substate apply` (`updated=1, replaced=0`), and confirms zero-diff `--refresh`.
#   5. Destroys the cluster cleanly via `trap cleanup EXIT` (with defensive AWS CLI fallback).
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-dsql-e2e.sh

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
RUN_TAG="substate-dsql-${SUFFIX}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-dsql-XXXXXX)"
DB_PATH="${WORK_DIR}/dsql.db"
IR_PATH="${WORK_DIR}/dsql.json"
CLUSTER_ID=""

cleanup() {
  echo "--- Cleanup: destroying disposable Aurora DSQL cluster ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  if [[ -n "$CLUSTER_ID" ]]; then
    aws dsql delete-cluster --region "$REGION" --identifier "$CLUSTER_ID" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:dsql": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "db/dsql/sandbox",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:dsql",
      "type": "aws_dsql_cluster",
      "config": {
        "region": "${REGION}",
        "deletion_protection_enabled": false,
        "force_destroy": true,
        "kms_encryption_key": "AWS_OWNED_KMS_KEY",
        "tags": {
          "Name": "${RUN_TAG}",
          "managed_by": "substate",
          "substate_run": "${RUN_TAG}"
        }
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning Amazon Aurora DSQL cluster (Plugin Framework resource, true \$0 Free Tier) ==="
APPLY_1="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_1"
grep -q "created=1" <<< "$APPLY_1"

# Extract live cluster identifier and ARN from AWS CLI.
CLUSTER_ID="$(aws dsql list-clusters --region "$REGION" --query 'clusters[0].identifier' --output text)"
CLUSTER_ARN="$(aws dsql list-clusters --region "$REGION" --query 'clusters[0].arn' --output text)"

echo "=== 2. Verifying Aurora DSQL cluster is ACTIVE & generating IAM PostgreSQL auth token ==="
CLUSTER_INFO="$(aws dsql get-cluster --region "$REGION" --identifier "$CLUSTER_ID" \
  --query '{identifier:identifier,status:status,encryptionType:encryptionDetails.encryptionType,deletionProtection:deletionProtectionEnabled}' \
  --output json)"
echo "$CLUSTER_INFO"
[[ "$(jq -r '.status' <<< "$CLUSTER_INFO")" == "ACTIVE" ]]

ENDPOINT="${CLUSTER_ID}.dsql.${REGION}.on.aws"
AUTH_TOKEN="$(aws dsql generate-db-connect-admin-auth-token --region "$REGION" --hostname "$ENDPOINT")"
[[ -n "$AUTH_TOKEN" ]]
echo "Generated valid Aurora DSQL IAM auth token for endpoint ${ENDPOINT} (len=${#AUTH_TOKEN})."

echo "=== 3. Verifying zero-diff --refresh on live Aurora DSQL cluster ==="
REFRESH_1="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_1" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_1"

echo "=== 4. Injecting real out-of-band tag drift via aws dsql tag-resource, catching via observe, & remediating ==="
aws dsql tag-resource --region "$REGION" --resource-arn "$CLUSTER_ARN" --tags drift=console-edit

OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" --db "$DB_PATH" --once)"
echo "$OBS_OUT"
grep -q "drifted=1" <<< "$OBS_OUT"

PLAN_DRIFT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_DRIFT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "1 mutations, 1 drifted" <<< "$PLAN_DRIFT"
grep -q "UPDATE.*db/dsql/sandbox.*\[DRIFTED\]" <<< "$PLAN_DRIFT"
! grep -q "REPLACE.*db/dsql/sandbox" <<< "$PLAN_DRIFT"

APPLY_2="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_2"
grep -q "updated=1" <<< "$APPLY_2"
grep -q "replaced=0" <<< "$APPLY_2"

POST_TAGS="$(aws dsql list-tags-for-resource --region "$REGION" --resource-arn "$CLUSTER_ARN" --query 'tags' --output json)"
echo "Post-remediation DSQL tags: ${POST_TAGS}"
[[ "$(jq -r 'has("drift")' <<< "$POST_TAGS")" == "false" ]]

REFRESH_2="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_2" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_2"

echo "=== PASS: Live AWS Aurora DSQL (Plugin Framework, \$0 Free Tier) lifecycle & drift test succeeded! ==="
