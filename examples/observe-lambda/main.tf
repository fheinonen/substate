# Serverless Option B Drift Marker: EventBridge -> SQS (+ DLQ) -> ARM64 Lambda -> PostgreSQL
#
# - Zero idle compute cost (ARM64 128MB Lambda, 1M free requests/month).
# - Zero AWS write permissions on managed resources (reconcile & backup sweep run separately).
# - Pre-Lambda filtering at BOTH EventBridge and SQS Event Source Mapping using
#   `substate observe-pattern` (exact managed eventSources + readOnly=false + anything-but deployer role).
# - 15-minute synthetic canary through the same EventBridge -> SQS -> Lambda path keeps
#   `observer_heartbeats` fresh and proves end-to-end pipeline liveness.
#
# NOTE: Global control-plane services (IAM, CloudFront, Route 53, Organizations) emit
# CloudTrail events in `us-east-1`. Deploy a companion EventBridge rule in `us-east-1`
# generated with `substate observe-pattern --region-scope global` targeting your SQS queue.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "name_prefix" {
  type    = string
  default = "substate-observe"
}

variable "substate_db_url" {
  type        = string
  sensitive   = true
  description = "PostgreSQL connection URL (sslmode=verify-full) for the unified GraphStore"
}

variable "lambda_zip_path" {
  type        = string
  default     = "../../observe-lambda/observe-lambda-arm64.zip"
  description = "Path to zipped ARM64 `bootstrap` binary built from observe-lambda/"
}

variable "managed_event_sources" {
  type        = list(string)
  default     = ["s3.amazonaws.com", "ec2.amazonaws.com", "sqs.amazonaws.com", "kms.amazonaws.com"]
  description = "CloudTrail eventSource allowlist (generate from your DB with `substate observe-pattern --region-scope regional`)"
}

variable "deployer_role_arn_prefix" {
  type        = string
  default     = "arn:aws:sts::111122223333:assumed-role/substate-ci-deployer"
  description = "Assumed-role ARN prefix of your CI deployer excluded before SQS/Lambda"
}

variable "ignore_principals_csv" {
  type        = string
  default     = "arn:aws:iam::111122223333:role/substate-ci-deployer"
  description = "Comma-separated IAM ARN prefixes ignored inside Lambda (defense in depth)"
}

provider "aws" {
  region = var.region
}

locals {
  cloudtrail_pattern = {
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      readOnly    = [false]
      eventSource = var.managed_event_sources
      userIdentity = {
        arn = [{
          "anything-but" = {
            prefix = [var.deployer_role_arn_prefix]
          }
        }]
      }
    }
  }
}

# -----------------------------------------------------------------------------
# 1. SQS Primary Queue (4-day retention) + Dead-Letter Queue (14-day retention)
# -----------------------------------------------------------------------------

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name_prefix}-events-dlq"
  message_retention_seconds = 1209600 # 14 days

  tags = {
    managed_by = "substate"
    component  = "observe-lambda"
  }
}

resource "aws_sqs_queue" "events" {
  name                       = "${var.name_prefix}-events"
  receive_wait_time_seconds  = 20
  message_retention_seconds  = 345600 # 4 days
  visibility_timeout_seconds = 60     # >= 6x Lambda timeout (10s)

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 5
  })

  tags = {
    managed_by = "substate"
    component  = "observe-lambda"
  }
}

# -----------------------------------------------------------------------------
# 2. EventBridge Rules: Filtered CloudTrail Writes + 15m Liveness Canary ($0 bus)
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "cloudtrail_writes" {
  name          = "${var.name_prefix}-mutating-api"
  state         = "ENABLED"
  description   = "Route only mutating CloudTrail calls for managed services (excluding CI deployer) to substate SQS"
  event_pattern = jsonencode(local.cloudtrail_pattern)

  tags = {
    managed_by = "substate"
    component  = "observe-lambda"
  }
}

resource "aws_cloudwatch_event_rule" "canary" {
  name                = "${var.name_prefix}-canary"
  state               = "ENABLED"
  description         = "15-minute synthetic canary through EventBridge -> SQS -> Lambda to refresh observer_heartbeats"
  schedule_expression = "rate(15 minutes)"

  tags = {
    managed_by = "substate"
    component  = "observe-lambda"
  }
}

resource "aws_sqs_queue_policy" "allow_eventbridge" {
  queue_url = aws_sqs_queue.events.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowObserveEventBridgeRules"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.events.arn
        Condition = {
          ArnEquals = {
            "aws:SourceArn" = [
              aws_cloudwatch_event_rule.cloudtrail_writes.arn,
              aws_cloudwatch_event_rule.canary.arn,
            ]
          }
        }
      }
    ]
  })
}

resource "aws_cloudwatch_event_target" "cloudtrail_to_sqs" {
  rule      = aws_cloudwatch_event_rule.cloudtrail_writes.name
  target_id = "substate-sqs"
  arn       = aws_sqs_queue.events.arn
}

resource "aws_cloudwatch_event_target" "canary_to_sqs" {
  rule      = aws_cloudwatch_event_rule.canary.name
  target_id = "substate-canary-sqs"
  arn       = aws_sqs_queue.events.arn
  input = jsonencode({
    source        = "substate.observe"
    "detail-type" = "substate.observe.canary"
    detail        = {}
  })
}

# -----------------------------------------------------------------------------
# 3. Tiny Least-Privilege ARM64 Lambda (SQS -> Indexed Postgres DRIFTED Marker)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "lambda" {
  name = "${var.name_prefix}-lambda-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    managed_by = "substate"
    component  = "observe-lambda"
  }
}

resource "aws_iam_role_policy" "lambda_sqs_logs" {
  name = "${var.name_prefix}-sqs-logs"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes",
        ]
        Resource = aws_sqs_queue.events.arn
      },
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "arn:aws:logs:${var.region}:${var.account_id}:log-group:/aws/lambda/${var.name_prefix}-drift-marker:*"
      }
    ]
  })
}

resource "aws_lambda_function" "drift_marker" {
  function_name                  = "${var.name_prefix}-drift-marker"
  role                           = aws_iam_role.lambda.arn
  runtime                        = "provided.al2023"
  handler                        = "bootstrap"
  architectures                  = ["arm64"]
  filename                       = var.lambda_zip_path
  memory_size                    = 128
  timeout                        = 10
  reserved_concurrent_executions = 5 # Caps Postgres connections without RDS Proxy

  environment {
    variables = {
      SUBSTATE_DB_URL            = var.substate_db_url
      SUBSTATE_OBSERVER_ID       = "lambda-sqs-${var.region}"
      SUBSTATE_HEARTBEAT_TTL_SEC = "1800" # 30m TTL (> 2x 15m canary)
      SUBSTATE_CACHE_TTL_SEC     = "60"   # Warm-Lambda RAM fast-reject cache
      SUBSTATE_IGNORE_PRINCIPALS = var.ignore_principals_csv
      SUBSTATE_PG_MAX_CONNS      = "2"
    }
  }

  tags = {
    managed_by = "substate"
    component  = "observe-lambda"
  }
}

# Pre-Lambda ESM filter: AWS drops non-matching SQS messages at $0 without invoking Lambda,
# while letting both managed CloudTrail mutations and the 15-minute canary pass through.
resource "aws_lambda_event_source_mapping" "sqs_trigger" {
  event_source_arn                   = aws_sqs_queue.events.arn
  function_name                      = aws_lambda_function.drift_marker.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 5
  function_response_types            = ["ReportBatchItemFailures"]

  filter_criteria {
    filter {
      pattern = jsonencode({ body = local.cloudtrail_pattern })
    }
    filter {
      pattern = jsonencode({
        body = {
          source        = ["substate.observe"]
          "detail-type" = ["substate.observe.canary"]
        }
      })
    }
  }
}

output "sqs_queue_url" {
  value = aws_sqs_queue.events.url
}

output "dlq_url" {
  value = aws_sqs_queue.dlq.url
}

output "lambda_function_name" {
  value = aws_lambda_function.drift_marker.function_name
}
