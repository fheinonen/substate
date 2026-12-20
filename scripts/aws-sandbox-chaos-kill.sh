#!/usr/bin/env bash
set -euo pipefail

# Live AWS SIGKILL Crash-Recovery Test against real AWS S3 (hashicorp/aws v6.75.0).
# 1. Writes WAL IN_FLIGHT intent, creates a REAL S3 bucket in AWS, then SIGKILLs substate
#    BEFORE the SQLite commit can happen (exit 137).
# 2. Verifies SQLite shows status=IN_FLIGHT (live=false) while the real bucket exists in AWS.
# 3. Waits for the 2s lease TTL to expire, re-runs `substate apply`, and asserts automatic
#    reconciliation adopts the live S3 bucket (reconciled=1, created=0) with zero duplicates.
# 4. Verifies zero-diff refresh and cleanly destroys the bucket in AWS.

export PATH="$HOME/.local/bin:$PATH"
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
BUCKET_NAME="substate-chaos-$(date +%s)-$(( RANDOM % 9000 + 1000 ))"

WORK_DIR="$(mktemp -d /tmp/substate-aws-chaos-XXXXXX)"
DB_PATH="${WORK_DIR}/chaos.db"
IR_PATH="${WORK_DIR}/ir.json"

cleanup() {
  echo "--- Cleanup: ensuring ${BUCKET_NAME} is destroyed ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  aws s3api delete-bucket --bucket "$BUCKET_NAME" --region "$REGION" 2>/dev/null || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:sandbox": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "sandbox/s3/chaos",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:sandbox",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "test": "chaos-sigkill" }
      }
    }
  ]
}
EOF

echo "=== 1. Running substate apply with SUBSTATE_CHAOS_KILL_AFTER_APPLY=1 (bucket=${BUCKET_NAME}) ==="
set +e
SUBSTATE_CHAOS_KILL_AFTER_APPLY=1 ./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH" --lease-ttl 2 --run-id chaos-live-1
KILL_RC=$?
set -e
echo "Killed substate exited with code: ${KILL_RC} (137 = SIGKILL)"
if [[ "$KILL_RC" -ne 137 ]]; then
  echo "Expected SIGKILL exit code 137, got ${KILL_RC}" >&2
  exit 1
fi

echo "=== 2. Confirming SQLite is IN_FLIGHT (live=false) while bucket EXISTS in live AWS ==="
STATUS_OUT="$(./zig-out/bin/substate status --db "$DB_PATH")"
echo "$STATUS_OUT"
grep -q "\[IN_FLIGHT\]" <<< "$STATUS_OUT"
grep -q "live=false" <<< "$STATUS_OUT"
aws s3api head-bucket --bucket "$BUCKET_NAME" --region "$REGION"
echo "Confirmed via aws s3api head-bucket: ${BUCKET_NAME} exists in live AWS!"

echo "=== 3. Waiting 3s for 2s lease TTL to expire, then re-running substate apply ==="
sleep 3
RECOVER_OUT="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH" --run-id chaos-live-recover)"
echo "$RECOVER_OUT"
grep -q "reconciled=1" <<< "$RECOVER_OUT"
grep -q "created=0" <<< "$RECOVER_OUT"

echo "=== 4. Verifying zero-diff refresh after crash recovery ==="
REFRESH_OUT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_OUT"
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_OUT"

echo "=== 5. Destroying recovered bucket cleanly ==="
DESTROY_OUT="$(./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH")"
echo "$DESTROY_OUT"
grep -q "deleted=1" <<< "$DESTROY_OUT"
if aws s3api head-bucket --bucket "$BUCKET_NAME" --region "$REGION" 2>/dev/null; then
  echo "ERROR: bucket ${BUCKET_NAME} still exists after destroy!" >&2
  exit 1
fi
echo "=== Live AWS SIGKILL Crash-Recovery Test PASSED ==="
