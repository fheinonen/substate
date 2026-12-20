#!/usr/bin/env bash
set -euo pipefail

# Live AWS Always-Free CloudFront + OAC + Private S3 E2E Test ($0.00 permanent Free Tier: 1 TB + 10M reqs/mo).
#
# NOTE: CloudFront distributions take ~3-6 minutes to deploy and ~3-6 minutes to disable+delete.
# Run this heavy-schema test ONLY on major engine / tfshim codec changes (not on routine edits).
#
# What it proves live against real AWS (`hashicorp/aws v6.75.0`):
#   1. Heavy nested-block schema stress test: `aws_cloudfront_distribution` (~15 nested block types
#      including origin, default_cache_behavior, restrictions, viewer_certificate) + OAC + private S3.
#   2. Live HTTPS edge delivery: uploads `index.html` to private S3 and fetches it over HTTPS
#      through `https://<dist>.cloudfront.net/index.html` via CloudFront OAC.
#   3. Zero-diff `--refresh` across the full `aws_cloudfront_distribution` state.
#   4. Out-of-band `aws cloudfront tag-resource` drift -> caught by `substate observe --once`
#      -> surgical in-place `UPDATE` (`replaced=0`) -> remediated via `substate apply` -> zero-diff `--refresh`.
#   5. Cleanly disables & destroys the CloudFront distribution, OAC, and S3 bucket via `trap cleanup EXIT`.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-cloudfront-e2e.sh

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

BUCKET_NAME="substate-cf-origin-${SUFFIX}"
OAC_NAME="substate-cf-oac-${SUFFIX}"
CF_COMMENT="substate-cf-e2e-${SUFFIX}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-cf-XXXXXX)"
DB_PATH="${WORK_DIR}/cloudfront.db"
IR_PATH="${WORK_DIR}/cloudfront.json"

cleanup() {
  echo "--- Cleanup: disabling & destroying disposable CloudFront distribution, OAC, and S3 bucket ---"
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
    "aws:cf": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "cf/s3/origin",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:cf",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "region": "${REGION}",
        "force_destroy": true,
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    },
    {
      "id": "cf/s3/policy",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:cf",
      "type": "aws_s3_bucket_policy",
      "config": {
        "bucket": { "\$ref": "cf/s3/origin", "attr": "id" },
        "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"AllowCloudFrontOACRead\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudfront.amazonaws.com\"},\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::${BUCKET_NAME}/*\",\"Condition\":{\"StringEquals\":{\"AWS:SourceAccount\":\"${ACCOUNT_ID}\"}}} ]}"
      }
    },
    {
      "id": "cf/oac/s3",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:cf",
      "type": "aws_cloudfront_origin_access_control",
      "config": {
        "name": "${OAC_NAME}",
        "description": "Substate CloudFront OAC for private S3 origin",
        "origin_access_control_origin_type": "s3",
        "signing_behavior": "always",
        "signing_protocol": "sigv4"
      }
    },
    {
      "id": "cf/dist/web",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:cf",
      "type": "aws_cloudfront_distribution",
      "depends_on": ["cf/s3/policy"],
      "config": {
        "enabled": true,
        "is_ipv6_enabled": true,
        "comment": "${CF_COMMENT}",
        "default_root_object": "index.html",
        "price_class": "PriceClass_100",
        "wait_for_deployment": true,
        "origin": [
          {
            "domain_name": { "\$ref": "cf/s3/origin", "attr": "bucket_regional_domain_name" },
            "origin_id": "s3-origin",
            "origin_access_control_id": { "\$ref": "cf/oac/s3", "attr": "id" }
          }
        ],
        "default_cache_behavior": [
          {
            "target_origin_id": "s3-origin",
            "viewer_protocol_policy": "redirect-to-https",
            "allowed_methods": ["GET", "HEAD"],
            "cached_methods": ["GET", "HEAD"],
            "compress": true,
            "cache_policy_id": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
          }
        ],
        "restrictions": [
          {
            "geo_restriction": [
              {
                "restriction_type": "none"
              }
            ]
          }
        ],
        "viewer_certificate": [
          {
            "cloudfront_default_certificate": true
          }
        ],
        "tags": { "managed_by": "substate", "tier": "always-free" }
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning Private S3 + OAC + CloudFront Distribution (~3-5 min for global edge deploy) ==="
APPLY_1="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_1"
grep -q "created=4" <<< "$APPLY_1"

echo "=== 2. Uploading index.html to private S3 & verifying live HTTPS delivery via CloudFront edge ==="
printf 'hello-from-substate-cloudfront-%s\n' "$SUFFIX" > "${WORK_DIR}/index.html"
aws s3 cp "${WORK_DIR}/index.html" "s3://${BUCKET_NAME}/index.html" --region "$REGION" --content-type text/plain >/dev/null

DIST_JSON="$(aws cloudfront list-distributions \
  --query "DistributionList.Items[?Comment=='${CF_COMMENT}'] | [0].{Id:Id,ARN:ARN,DomainName:DomainName,Status:Status}" \
  --output json)"
echo "$DIST_JSON" | sed -E 's/[0-9]{12}/<acct>/g'
DIST_ARN="$(jq -r '.ARN' <<< "$DIST_JSON")"
DIST_DOMAIN="$(jq -r '.DomainName' <<< "$DIST_JSON")"
[[ "$(jq -r '.Status' <<< "$DIST_JSON")" == "Deployed" ]]

EDGE_BODY=""
for attempt in 1 2 3 4 5; do
  EDGE_BODY="$(curl -fsSL "https://${DIST_DOMAIN}/index.html" 2>/dev/null || true)"
  if [[ "$EDGE_BODY" == "hello-from-substate-cloudfront-${SUFFIX}" ]]; then
    break
  fi
  sleep 5
done
echo "CloudFront HTTPS edge response: ${EDGE_BODY}"
[[ "$EDGE_BODY" == "hello-from-substate-cloudfront-${SUFFIX}" ]]

echo "=== 3. Verifying zero-diff --refresh across heavy CloudFront nested-block schema ==="
REFRESH_1="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_1" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_1"

echo "=== 4. Injecting out-of-band CloudFront tag drift, catching via observe, & remediating in-place ==="
aws cloudfront tag-resource --resource "$DIST_ARN" --tags 'Items=[{Key=drift,Value=console-edit}]'

OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" --db "$DB_PATH" --once)"
echo "$OBS_OUT"
! grep -q "drifted=0" <<< "$OBS_OUT"

PLAN_DRIFT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_DRIFT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "1 mutations, 1 drifted" <<< "$PLAN_DRIFT"
grep -q "UPDATE.*cf/dist/web.*\[DRIFTED\]" <<< "$PLAN_DRIFT"
! grep -q "REPLACE.*cf/dist/web" <<< "$PLAN_DRIFT"

APPLY_2="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_2"
grep -q "updated=1" <<< "$APPLY_2"
grep -q "replaced=0" <<< "$APPLY_2"
grep -q "noop=3" <<< "$APPLY_2"

REFRESH_2="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_2" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_2"

echo "=== PASS: Live Always-Free CloudFront + OAC + Private S3 E2E succeeded! ==="
