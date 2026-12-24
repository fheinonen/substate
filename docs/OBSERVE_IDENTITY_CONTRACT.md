# Observe Resource Identity & Filtering Contract

This document defines **what cloud resource identifiers `substate` indexes into `node_external_ids`** and **what events the EventBridge / Lambda ESM / `observe-lambda` pipeline accepts or drops**.

The machine-readable single source of truth lives in [`spec/observe_identity_contract.json`](../spec/observe_identity_contract.json) and is verified for 100% parity by both Zig (`src/store/graph_store.zig`) and Go (`observe-lambda/handler_test.go`) unit tests.

---

## 1. Write-Side Indexing (`node_external_ids`): Allowlist-First, Fail-Closed

Early heuristic blocklists (recursively matching any key containing `"id"`, `"bucket"`, or `"name"`) break whenever a provider introduces computed metadata attributes (for example, `hashicorp/aws` v6 added `bucket_region = "eu-north-1"` and `bucket_namespace = "global"` on `aws_s3_bucket`, which collided across every S3 bucket in the region).

`substate` therefore uses a **strict 3-tier allowlist** in `extractNodeExternalIds(live_state_json, identity_json)`:

### Tier 1 — Authoritative Provider `ResourceIdentity` (`identity_json`)
Terraform / OpenTofu Protocol v5.11 / v6.11 providers (including `hashicorp/aws` v6+) return a provider-declared `ResourceIdentity` (`identity_json`) on `ApplyResourceChange` and `ReadResource`.

- Every top-level string field in `identity_json` is indexed **except** scope/locator fields listed in `identity_excluded_keys` (`account_id`, `region`, `aws_region`, `partition`, `subscription_id`, `tenant_id`, `project`, `project_id`, `location`).
- Example: for `aws_s3_bucket`, `identity_json = {"account_id":"111122223333","bucket":"my-logs","region":"eu-north-1"}` indexes `"my-logs"` directly from the provider's own identity schema.

### Tier 2 — Strict Top-Level Primary-Key Allowlist (`state_primary_keys`)
For providers/resources that do not emit `identity_json` (or to capture secondary unique identifiers like `arn`, `url`, `bucket_domain_name`, `uuid`), `substate` inspects **ONLY top-level string fields** of `live_state_json` whose exact key is in `state_primary_keys` (`id`, `arn`, `uuid`, `name`, `bucket`, `url`, `queue_url`, `topic_arn`, `security_group_id`, etc.).

- **Never recursed into nested blocks**: `tags`, `tags_all`, `grant`, `environment`, `vpc_config`, `ingress`, `egress`, `filter_criteria`, `lifecycle_rule`, etc. are never walked.
- **Foreign keys and shared metadata are excluded by design**: `vpc_id`, `subnet_id`, `owner_id`, `hosted_zone_id`, `bucket_region`, `bucket_namespace`, `bucket_prefix`, `name_prefix`, `instance_type`, `volume_type`, `kms_key_id`, `role`, `role_arn`, `event_source_arn`, and any future provider computed metadata attribute are **never indexed** unless explicitly added to `state_primary_keys`.
- **Exception for `aws_vpc` / `aws_iam_role` / `aws_kms_key` / `aws_lambda_function`**: each resource owns its own top-level `"id"` and `"arn"` (and `"name"` where applicable), so mutating the resource itself still matches it cleanly without marking referencing child resources `DRIFTED`.

### Tier 3 — Value Sanity Guards
Values are rejected before indexing if they:
- are shorter than `4` bytes or longer than `256` bytes (`value_bounds`),
- start with `{` or `[` (embedded JSON documents like IAM/SQS policies), or
- match `rejected_generic_values` (case-insensitive: `true`, `false`, `null`, `none`, `global`, `default`, `regional`, `enabled`, `disabled`, `active`, `available`, `standard`).

---

## 2. Read-Side Event Filtering (EventBridge → Lambda ESM → `observe-lambda`)

Every layer enforces the same invariants (defense in depth):

1. **Mutating calls only**: `"readOnly": [false]` in EventBridge & Lambda ESM, plus runtime drop of `detail.readOnly == true` in `observe-lambda` and `observer.zig`.
2. **Successful calls only**: `"errorCode": [{"exists": false}]` in EventBridge & Lambda ESM, plus runtime drop of non-empty `detail.errorCode` in `observe-lambda` and `observer.zig` (failed/denied calls such as `AccessDenied` or `InvalidTag` never mutate cloud state and must not mark nodes `DRIFTED`).
3. **Boundary-safe deployer suppression preserving `AWSService` events**:
   - IAM role `--ignore-principal arn:aws:iam::<acct>:role/<name>` expands with a trailing slash to `arn:aws:sts::<acct>:assumed-role/<name>/`, preventing `role/deploy` from falsely suppressing `role/deploy-admin`.
   - EventBridge wraps the exclusion in `"$or": [{"userIdentity":{"arn":[{"exists":false}]}}, {"userIdentity":{"arn":[{"anything-but":{"prefix":[...]}}]}}]` (and Lambda ESM emits two OR'd `Filters` entries) so AWS control-plane (`AWSService`) mutations that omit `userIdentity.arn` are never silently dropped.
4. **Actor / envelope exclusion**: Read-side identifier extraction skips `cloudtrail_skip_keys` (including `userIdentity`, `eventID`, `requestID`, `accountId`, `recipientAccountId`, `tlsDetails`) so an actor's IAM role ARN never falsely marks the actor's `aws_iam_role` node `DRIFTED`.
5. **Active lease & `IN_FLIGHT` fencing**: `observe-lambda` and `observer.zig` never overwrite `IN_FLIGHT` nodes or nodes with an active unexpired row in `leases`.
6. **Zero blind window by default**: `observe-lambda` defaults to `SUBSTATE_CACHE_TTL_SEC=0` (direct `O(log N)` indexed lookup on `node_external_ids`), so brand-new resources created by `substate apply` are immediately observable.
