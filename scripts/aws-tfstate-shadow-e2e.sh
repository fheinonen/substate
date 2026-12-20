#!/usr/bin/env bash
set -euo pipefail

# Live AWS Proof #3: Real OpenTofu/Terraform `.tfstate` v4 Import & Shadow-Mode Parity ($0 cost).
#
# What it proves live against real AWS (`hashicorp/aws v6.75.0`):
#   1. Provisions TWO separate OpenTofu roots (simulating fragmented landing-zone states) using
#      the exact cached `terraform-provider-aws v6.75.0` binary (zero re-download via dev_overrides):
#      - Root A (`net/terraform.tfstate`): aws_vpc, aws_subnet, aws_route_table,
#        aws_route_table_association, aws_security_group (with nested ingress/egress blocks).
#      - Root B (`app/terraform.tfstate`): aws_iam_role, aws_iam_role_policy, aws_s3_bucket,
#        aws_sqs_queue, aws_organizations_organizational_unit.
#   2. Imports BOTH genuine OpenTofu-written `.tfstate` v4 files (with real `private` bytes,
#      `schema_version`, nested blocks, tags/tags_all) into one unified `substate` SQLite graph.
#   3. Runs `substate plan --shadow` against live AWS and asserts ZERO unintended diffs
#      (`0 mutations, 0 drifted`) across all 10 imported AWS resources!
#   4. Injects real out-of-band AWS CLI tag drift on BOTH `aws_vpc.main` (`ec2 create-tags`) and
#      `aws_s3_bucket.app` (`s3api put-bucket-tagging`), re-runs `substate plan --shadow`, and
#      asserts `--shadow` catches BOTH exact drifted resources without mutating SQLite or AWS.
#   5. Cleanly destroys both OpenTofu roots via `trap cleanup EXIT`.
#
# Usage:
#   AWS_PROFILE=<your-profile> ./scripts/aws-tfstate-shadow-e2e.sh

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

command -v tofu >/dev/null 2>&1 || { echo "OpenTofu (tofu) CLI is required." >&2; exit 1; }

REGION="${AWS_REGION:-eu-north-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
PROVIDER_BIN="$(realpath "$(./zig-out/bin/substate provider fetch hashicorp/aws 6.75.0)")"
PROVIDER_DIR="$(dirname "$PROVIDER_BIN")"
SUFFIX="$(date +%s)-$(( RANDOM % 9000 + 1000 ))"

ROLE_NAME="substate-shadow-role-${SUFFIX}"
BUCKET_NAME="substate-shadow-bkt-${SUFFIX}"
QUEUE_NAME="substate-shadow-q-${SUFFIX}"
OU_NAME="substate-shadow-ou-${SUFFIX}"

WORK_DIR="$(mktemp -d /tmp/substate-aws-tfstate-shadow-XXXXXX)"
NET_DIR="${WORK_DIR}/net"
APP_DIR="${WORK_DIR}/app"
DB_PATH="${WORK_DIR}/unified.db"
IR_PATH="${WORK_DIR}/unified-ir.json"
CLI_CFG="${WORK_DIR}/tofu.tfrc"
mkdir -p "$NET_DIR" "$APP_DIR"

cat <<EOF > "$CLI_CFG"
provider_installation {
  dev_overrides {
    "hashicorp/aws" = "${PROVIDER_DIR}"
    "registry.opentofu.org/hashicorp/aws" = "${PROVIDER_DIR}"
  }
  direct {}
}
EOF
export TF_CLI_CONFIG_FILE="$CLI_CFG"

cleanup() {
  echo "--- Cleanup: destroying disposable OpenTofu roots (app + net) ---"
  (cd "$APP_DIR" && tofu destroy -auto-approve -no-color >/dev/null 2>&1) || true
  (cd "$NET_DIR" && tofu destroy -auto-approve -no-color >/dev/null 2>&1) || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# ---------- Root A: Network state (VPC + Subnet + Route Table + Assoc + SG) ----------
cat <<EOF > "${NET_DIR}/main.tf"
provider "aws" {
  region = "${REGION}"
}

resource "aws_vpc" "main" {
  cidr_block           = "10.77.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags = {
    Name       = "substate-shadow-vpc-${SUFFIX}"
    managed_by = "substate"
  }
}

resource "aws_subnet" "primary" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.77.1.0/24"
  tags = {
    Name       = "substate-shadow-subnet-${SUFFIX}"
    managed_by = "substate"
  }
}

resource "aws_route_table" "main" {
  vpc_id = aws_vpc.main.id
  tags = {
    Name       = "substate-shadow-rt-${SUFFIX}"
    managed_by = "substate"
  }
}

resource "aws_route_table_association" "primary" {
  subnet_id      = aws_subnet.primary.id
  route_table_id = aws_route_table.main.id
}

resource "aws_security_group" "app" {
  name        = "substate-shadow-sg-${SUFFIX}"
  description = "Shadow parity security group"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS internal"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.77.0.0/16"]
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name       = "substate-shadow-sg-${SUFFIX}"
    managed_by = "substate"
  }
}
EOF

# ---------- Root B: App + Org state (IAM Role + Policy + S3 + SQS + Org OU) ----------
cat <<EOF > "${APP_DIR}/main.tf"
provider "aws" {
  region = "${REGION}"
}

data "aws_organizations_organization" "current" {}

resource "aws_organizations_organizational_unit" "sandbox" {
  name      = "${OU_NAME}"
  parent_id = data.aws_organizations_organization.current.roots[0].id
  tags = {
    managed_by = "substate"
    test       = "shadow-parity"
  }
}

resource "aws_iam_role" "worker" {
  name = "${ROLE_NAME}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = {
    managed_by = "substate"
    test       = "shadow-parity"
  }
}

resource "aws_iam_role_policy" "worker_inline" {
  name = "readonly-sts"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sts:GetCallerIdentity"]
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket" "app" {
  bucket        = "${BUCKET_NAME}"
  force_destroy = true
  tags = {
    managed_by = "substate"
    test       = "shadow-parity"
  }
}

resource "aws_sqs_queue" "events" {
  name                      = "${QUEUE_NAME}"
  receive_wait_time_seconds = 20
  message_retention_seconds = 86400
  tags = {
    managed_by = "substate"
    test       = "shadow-parity"
  }
}
EOF

echo "=== 1. Provisioning TWO separate OpenTofu roots (10 real AWS resources across net + app) ==="
(cd "$NET_DIR" && tofu apply -auto-approve -no-color | tail -n 10)
(cd "$APP_DIR" && tofu apply -auto-approve -no-color | tail -n 10)

echo "=== 2. Importing BOTH genuine OpenTofu .tfstate v4 files into one unified substate SQLite graph ==="
IMPORT_OUT="$(./zig-out/bin/substate import-tfstate \
  "${NET_DIR}/terraform.tfstate" \
  "${APP_DIR}/terraform.tfstate" \
  --account "$ACCOUNT_ID" \
  --region "$REGION" \
  --db "$DB_PATH")"
echo "$IMPORT_OUT"

# Extract exact VPC ID from net/terraform.tfstate for out-of-band drift injection later.
VPC_ID="$(jq -r '.resources[] | select(.type=="aws_vpc" and .name=="main") | .instances[0].attributes.id' "${NET_DIR}/terraform.tfstate")"

# Build matching Graph IR v1 manifest for all 10 managed resources + 1 data source.
cat <<EOF > "$IR_PATH"
{
  "ir_version": 1,
  "providers": {
    "aws:${ACCOUNT_ID}": {
      "binary": "${PROVIDER_BIN}",
      "config": { "region": "${REGION}" }
    }
  },
  "nodes": [
    {
      "id": "aws_vpc.main",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_vpc",
      "config": {
        "cidr_block": "10.77.0.0/16",
        "enable_dns_support": true,
        "enable_dns_hostnames": true,
        "tags": {
          "Name": "substate-shadow-vpc-${SUFFIX}",
          "managed_by": "substate"
        }
      }
    },
    {
      "id": "aws_subnet.primary",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_subnet",
      "config": {
        "vpc_id": { "\$ref": "aws_vpc.main", "attr": "id" },
        "cidr_block": "10.77.1.0/24",
        "tags": {
          "Name": "substate-shadow-subnet-${SUFFIX}",
          "managed_by": "substate"
        }
      }
    },
    {
      "id": "aws_route_table.main",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_route_table",
      "config": {
        "vpc_id": { "\$ref": "aws_vpc.main", "attr": "id" },
        "tags": {
          "Name": "substate-shadow-rt-${SUFFIX}",
          "managed_by": "substate"
        }
      }
    },
    {
      "id": "aws_route_table_association.primary",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_route_table_association",
      "config": {
        "subnet_id": { "\$ref": "aws_subnet.primary", "attr": "id" },
        "route_table_id": { "\$ref": "aws_route_table.main", "attr": "id" }
      }
    },
    {
      "id": "aws_security_group.app",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_security_group",
      "config": {
        "name": "substate-shadow-sg-${SUFFIX}",
        "description": "Shadow parity security group",
        "vpc_id": { "\$ref": "aws_vpc.main", "attr": "id" },
        "ingress": [
          {
            "description": "HTTPS internal",
            "from_port": 443,
            "to_port": 443,
            "protocol": "tcp",
            "cidr_blocks": ["10.77.0.0/16"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": false
          }
        ],
        "egress": [
          {
            "description": "Allow all outbound",
            "from_port": 0,
            "to_port": 0,
            "protocol": "-1",
            "cidr_blocks": ["0.0.0.0/0"],
            "ipv6_cidr_blocks": [],
            "prefix_list_ids": [],
            "security_groups": [],
            "self": false
          }
        ],
        "tags": {
          "Name": "substate-shadow-sg-${SUFFIX}",
          "managed_by": "substate"
        }
      }
    },
    {
      "id": "data.aws_organizations_organization.current",
      "kind": "data",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_organizations_organization",
      "config": {}
    },
    {
      "id": "aws_organizations_organizational_unit.sandbox",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_organizations_organizational_unit",
      "config": {
        "name": "${OU_NAME}",
        "parent_id": { "\$ref": "data.aws_organizations_organization.current", "attr": "roots[0].id" },
        "tags": {
          "managed_by": "substate",
          "test": "shadow-parity"
        }
      }
    },
    {
      "id": "aws_iam_role.worker",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_iam_role",
      "config": {
        "name": "${ROLE_NAME}",
        "assume_role_policy": "{\"Statement\":[{\"Action\":\"sts:AssumeRole\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ec2.amazonaws.com\"}}],\"Version\":\"2012-10-17\"}",
        "tags": {
          "managed_by": "substate",
          "test": "shadow-parity"
        }
      }
    },
    {
      "id": "aws_iam_role_policy.worker_inline",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_iam_role_policy",
      "config": {
        "name": "readonly-sts",
        "role": { "\$ref": "aws_iam_role.worker", "attr": "id" },
        "policy": "{\"Statement\":[{\"Action\":[\"sts:GetCallerIdentity\"],\"Effect\":\"Allow\",\"Resource\":\"*\"}],\"Version\":\"2012-10-17\"}"
      }
    },
    {
      "id": "aws_s3_bucket.app",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_s3_bucket",
      "config": {
        "bucket": "${BUCKET_NAME}",
        "force_destroy": true,
        "tags": {
          "managed_by": "substate",
          "test": "shadow-parity"
        }
      }
    },
    {
      "id": "aws_sqs_queue.events",
      "account_id": "${ACCOUNT_ID}",
      "region": "${REGION}",
      "provider_key": "aws:${ACCOUNT_ID}",
      "type": "aws_sqs_queue",
      "config": {
        "name": "${QUEUE_NAME}",
        "receive_wait_time_seconds": 20,
        "message_retention_seconds": 86400,
        "tags": {
          "managed_by": "substate",
          "test": "shadow-parity"
        }
      }
    }
  ]
}
EOF

echo "=== 3. Running strict read-only --shadow plan against live AWS (expecting ZERO unintended diffs!) ==="
SHADOW_CLEAN="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --shadow)"
echo "$SHADOW_CLEAN" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "0 mutations, 0 drifted" <<< "$SHADOW_CLEAN"

echo "=== 4. Injecting REAL out-of-band AWS CLI tag drift on VPC + S3 bucket ==="
aws ec2 create-tags --region "$REGION" --resources "$VPC_ID" --tags Key=drift,Value=console-edit
aws s3api put-bucket-tagging --region "$REGION" --bucket "$BUCKET_NAME" \
  --tagging 'TagSet=[{Key=managed_by,Value=substate},{Key=test,Value=shadow-parity},{Key=drift,Value=console-edit}]'

echo "=== 5. Re-running --shadow plan (expecting EXACTLY 2 drifted mutations: aws_vpc.main & aws_s3_bucket.app) ==="
SHADOW_DRIFT="$(./zig-out/bin/substate plan "$IR_PATH" --db "$DB_PATH" --shadow)"
echo "$SHADOW_DRIFT" | sed -E 's/[0-9]{12}/<acct>/g'
grep -q "2 mutations, 2 drifted" <<< "$SHADOW_DRIFT"
grep -q "UPDATE.*aws_vpc\.main.*\[DRIFTED\]" <<< "$SHADOW_DRIFT"
grep -q "UPDATE.*aws_s3_bucket\.app.*\[DRIFTED\]" <<< "$SHADOW_DRIFT"

echo "=== PASS: Proof #3 (Real OpenTofu .tfstate v4 Import & Live AWS Shadow-Mode Parity) succeeded! ==="
