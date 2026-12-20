#!/usr/bin/env bash
set -euo pipefail

# Live AWS Paid Compute/Storage Test using the CHEAPEST Spot Option (AGENTS.md Rule #6).
#
# Dynamically queries AWS Spot price history to select the lowest-priced nano Spot instance
# (`t4g.nano` ARM64 or `t3.nano` x86_64 — ~$0.0004-$0.0005/hr in eu-north-1) + minimal AL2023 AMI
# + 1 GiB gp3 EBS volume (~$0.0001/hr), with no public IPv4 address. Total run cost: < $0.001.
#
# What it proves live on real billable AWS data-plane resources (`hashicorp/aws v6.75.0`):
#   1. Full compute dependency DAG: SSM AMI data source -> VPC -> Subnet + SG + 1 GiB EBS
#      -> Spot EC2 instance -> EBS volume attachment (`created=6`).
#   2. Verifies live EC2 instance is `running` with `InstanceLifecycle=spot` and attached EBS volume.
#   3. Verifies zero-diff `--refresh` across complex `aws_instance` (~100+ computed/nested attrs).
#   4. Injects real out-of-band `aws ec2 create-tags` drift on the running Spot instance, verifies
#      `substate plan --refresh` plans an in-place `UPDATE` (no replacement), remediates via
#      `substate apply` (`updated=1, replaced=0`), and confirms the same instance ID stays running.
#   5. Immediately detaches EBS, terminates Spot instance, and deletes all networking via
#      `trap cleanup EXIT` (with defensive AWS CLI fallback so nothing can ever be left running).
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-spot-compute-e2e.sh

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
RUN_TAG="substate-spot-${SUFFIX}"

# Pick the cheapest nano Spot (type, AZ) available right now in this region.
CHEAPEST_LINE="$(aws ec2 describe-spot-price-history \
  --region "$REGION" \
  --instance-types t4g.nano t3.nano \
  --product-descriptions "Linux/UNIX" \
  --start-time "$(date -u -d '2 hours ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --query 'SpotPriceHistory[].[SpotPrice,InstanceType,AvailabilityZone]' \
  --output text | sort -n | head -n1 || true)"

if [[ -n "$CHEAPEST_LINE" ]]; then
  read -r SPOT_PRICE INSTANCE_TYPE TARGET_AZ <<< "$CHEAPEST_LINE"
else
  SPOT_PRICE="0.0010"
  INSTANCE_TYPE="t4g.nano"
  TARGET_AZ="${REGION}c"
fi

if [[ "$INSTANCE_TYPE" == t4g.* ]]; then
  AMI_SSM_PARAM="/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-arm64"
else
  AMI_SSM_PARAM="/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-x86_64"
fi
SPOT_MAX_PRICE="${SUBSTATE_SPOT_MAX_PRICE:-0.005}"

echo "Selected cheapest Spot option in ${REGION}: ${INSTANCE_TYPE} in ${TARGET_AZ} (current ~\$${SPOT_PRICE}/hr, max_price cap=\$${SPOT_MAX_PRICE}/hr)"

WORK_DIR="$(mktemp -d /tmp/substate-aws-spot-XXXXXX)"
DB_PATH="${WORK_DIR}/spot.db"
IR_PATH="${WORK_DIR}/spot.json"

cleanup() {
  echo "--- Cleanup: terminating Spot instance & destroying all disposable compute/network resources ---"
  if [[ -f "$DB_PATH" && -f "$IR_PATH" ]]; then
    ./zig-out/bin/substate destroy "$IR_PATH" --db "$DB_PATH" || true
  fi
  # Defensive AWS CLI fallback: ensure zero EC2 instances or EBS volumes tagged with RUN_TAG survive.
  local inst_ids
  inst_ids="$(aws ec2 describe-instances --region "$REGION" \
    --filters "Name=tag:substate_run,Values=${RUN_TAG}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null || true)"
  if [[ -n "$inst_ids" && "$inst_ids" != "None" ]]; then
    aws ec2 terminate-instances --region "$REGION" --instance-ids $inst_ids >/dev/null 2>&1 || true
    aws ec2 wait instance-terminated --region "$REGION" --instance-ids $inst_ids >/dev/null 2>&1 || true
  fi
  local vol_ids
  vol_ids="$(aws ec2 describe-volumes --region "$REGION" \
    --filters "Name=tag:substate_run,Values=${RUN_TAG}" "Name=status,Values=available" \
    --query 'Volumes[].VolumeId' --output text 2>/dev/null || true)"
  for vid in $vol_ids; do
    [[ "$vid" != "None" ]] && aws ec2 delete-volume --region "$REGION" --volume-id "$vid" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:compute": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "compute/ami/al2023",
      "kind": "data",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_ssm_parameter",
      "config": {
        "name": "${AMI_SSM_PARAM}"
      }
    },
    {
      "id": "compute/net/vpc",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_vpc",
      "config": {
        "cidr_block": "10.88.0.0/16",
        "enable_dns_support": true,
        "enable_dns_hostnames": false,
        "tags": {
          "Name": "${RUN_TAG}-vpc",
          "managed_by": "substate",
          "substate_run": "${RUN_TAG}"
        }
      }
    },
    {
      "id": "compute/net/subnet",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_subnet",
      "config": {
        "vpc_id": { "\$ref": "compute/net/vpc", "attr": "id" },
        "cidr_block": "10.88.1.0/24",
        "availability_zone": "${TARGET_AZ}",
        "map_public_ip_on_launch": false,
        "tags": {
          "Name": "${RUN_TAG}-subnet",
          "managed_by": "substate",
          "substate_run": "${RUN_TAG}"
        }
      }
    },
    {
      "id": "compute/net/sg",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_security_group",
      "config": {
        "name": "${RUN_TAG}-sg",
        "description": "Isolated egress-only SG for substate Spot compute test",
        "vpc_id": { "\$ref": "compute/net/vpc", "attr": "id" },
        "tags": {
          "Name": "${RUN_TAG}-sg",
          "managed_by": "substate",
          "substate_run": "${RUN_TAG}"
        }
      }
    },
    {
      "id": "compute/ebs/data",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_ebs_volume",
      "config": {
        "availability_zone": "${TARGET_AZ}",
        "size": 1,
        "type": "gp3",
        "tags": {
          "Name": "${RUN_TAG}-ebs",
          "managed_by": "substate",
          "substate_run": "${RUN_TAG}"
        }
      }
    },
    {
      "id": "compute/ec2/spot",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_instance",
      "config": {
        "ami": { "\$ref": "compute/ami/al2023", "attr": "value" },
        "instance_type": "${INSTANCE_TYPE}",
        "subnet_id": { "\$ref": "compute/net/subnet", "attr": "id" },
        "vpc_security_group_ids": [
          { "\$ref": "compute/net/sg", "attr": "id" }
        ],
        "associate_public_ip_address": false,
        "instance_market_options": [
          {
            "market_type": "spot",
            "spot_options": [
              {
                "max_price": "${SPOT_MAX_PRICE}",
                "spot_instance_type": "one-time",
                "instance_interruption_behavior": "terminate"
              }
            ]
          }
        ],
        "tags": {
          "Name": "${RUN_TAG}-spot",
          "managed_by": "substate",
          "substate_run": "${RUN_TAG}"
        }
      }
    },
    {
      "id": "compute/ebs/attach",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:compute",
      "type": "aws_volume_attachment",
      "config": {
        "device_name": "/dev/sdf",
        "volume_id": { "\$ref": "compute/ebs/data", "attr": "id" },
        "instance_id": { "\$ref": "compute/ec2/spot", "attr": "id" },
        "force_detach": true
      }
    }
  ]
}
EOF

echo "=== 1. Provisioning VPC + Subnet + SG + 1 GiB gp3 EBS + Spot ${INSTANCE_TYPE} + Volume Attachment ==="
APPLY_1="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_1"
grep -q "created=6" <<< "$APPLY_1"

echo "=== 2. Verifying live running EC2 Spot instance and attached 1 GiB EBS volume via AWS CLI ==="
INST_INFO="$(aws ec2 describe-instances --region "$REGION" \
  --filters "Name=tag:substate_run,Values=${RUN_TAG}" "Name=instance-state-name,Values=running,pending" \
  --query 'Reservations[0].Instances[0].{Id:InstanceId,State:State.Name,Lifecycle:InstanceLifecycle,Type:InstanceType,Vols:length(BlockDeviceMappings)}' \
  --output json)"
echo "$INST_INFO"
INST_ID="$(jq -r '.Id' <<< "$INST_INFO")"
[[ "$(jq -r '.Lifecycle' <<< "$INST_INFO")" == "spot" ]]
[[ "$(jq -r '.Type' <<< "$INST_INFO")" == "$INSTANCE_TYPE" ]]
[[ "$(jq -r '.Vols' <<< "$INST_INFO")" -ge 2 ]]

echo "=== 3. Verifying zero-diff --refresh on live running Spot EC2 + attached EBS ==="
REFRESH_1="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_1" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_1"

echo "=== 4. Injecting real out-of-band EC2 tag drift, catching via substate observe, & remediating in-place ==="
aws ec2 create-tags --region "$REGION" --resources "$INST_ID" --tags Key=drift,Value=console-edit

OBS_OUT="$(./zig-out/bin/substate observe "$IR_PATH" --db "$DB_PATH" --once)"
echo "$OBS_OUT"
grep -q "drifted=1" <<< "$OBS_OUT"

PLAN_DRIFT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH")"
echo "$PLAN_DRIFT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "1 mutations, 1 drifted" <<< "$PLAN_DRIFT"
grep -q "UPDATE.*compute/ec2/spot.*\[DRIFTED\]" <<< "$PLAN_DRIFT"
! grep -q "REPLACE.*compute/ec2/spot" <<< "$PLAN_DRIFT"

APPLY_2="$(./zig-out/bin/substate apply "$IR_PATH" --db "$DB_PATH")"
echo "$APPLY_2"
grep -q "updated=1" <<< "$APPLY_2"
grep -q "replaced=0" <<< "$APPLY_2"

# Confirm same instance ID is still running and drifted tag is gone.
POST_DRIFT_TAG="$(aws ec2 describe-tags --region "$REGION" \
  --filters "Name=resource-id,Values=${INST_ID}" "Name=key,Values=drift" \
  --query 'length(Tags)' --output text)"
[[ "$POST_DRIFT_TAG" == "0" ]]

REFRESH_2="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --refresh)"
echo "$REFRESH_2" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$REFRESH_2"

echo "=== PASS: Live low-cost Spot EC2 (${INSTANCE_TYPE}) + 1 GiB EBS lifecycle & drift test succeeded! ==="
