# AGENTS.md — AWS Cost & Safety Guardrails (MANDATORY)

Follow these rules strictly on all AWS work and sandbox tests:

1. **NEVER commit real AWS account IDs, IAM user/profile names, Organization IDs, emails, or credentials to git.**
   - Use synthetic placeholders (e.g., `111122223333`) in unit tests and examples. Live test scripts must resolve account/region dynamically from `AWS_PROFILE` / STS at runtime.
2. **NEVER create a second CloudTrail management trail.**
   - AWS delivers the first copy of management events in each Region for free ($0). Every additional management trail copy costs $2.00 per 100,000 events and can rapidly add up across an Organization.
   - Always check `aws cloudtrail describe-trails` before touching trails. For the Option B observe pipeline, subscribe directly to each account's default EventBridge bus (free ingestion).
3. **NEVER enable CloudTrail Data Events, CloudTrail Insights, or AWS Config for `substate` drift detection.**
   - Data Events ($0.10/100k), Insights ($0.35/100k), and AWS Config recording fees are unnecessary because `substate observe` reads live resource state via free AWS Describe/Get APIs (`resource.read`).
4. **ALWAYS filter EventBridge rules in the source account to mutating calls only.**
   - Keep rules in `state = "ENABLED"` (which natively drops read-only CloudTrail management events; never use `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`) with an explicit allow-listed `detail.eventSource` array (`s3.amazonaws.com`, `ec2.amazonaws.com`, `organizations.amazonaws.com`, `iam.amazonaws.com`, etc.) *before* cross-account delivery ($1.00/1M cross-account management events; $0 same-account).
5. **ALWAYS use SQS long polling (`WaitTimeSeconds = 20`) and batch deletes (`DeleteMessageBatch`).**
   - Keeps SQS requests well inside the 1M/month free tier ($0.40/1M beyond).
6. **ALWAYS use the cheapest option with very low Spot pricing when testing billable AWS resources, and NEVER leave them running.**
   - For paid compute/data-plane tests, pick the lowest-cost Spot instance type available in the region (e.g., `t4g.nano` or `t3.nano` via `instance_market_options.market_type = "spot"` with a tight `max_price` cap such as `$0.005`/hr, minimal AL2023 AMI, and no public Elastic IP / NAT Gateway).
   - Avoid expensive hourly resources (NAT Gateways, RDS, EKS, large On-Demand EC2 instances) in automated tests.
   - Every live AWS test script must register a `trap cleanup EXIT` (including defensive AWS CLI `terminate-instances` / delete fallbacks) so all disposable resources are destroyed immediately on success or failure.
7. **Keep `SUBSTATE_MAX_OPEN_PROVIDERS` bounded in long-running daemons.**
   - Each real `terraform-provider-aws v6.75.0` binary uses ~300 MB RSS. Cap open providers (e.g., `SUBSTATE_MAX_OPEN_PROVIDERS=2`–`4`) on small observer containers.
8. **Run slow global E2E tests (`scripts/aws-cloudfront-e2e.sh`) only on major engine or `tfshim` changes.**
   - CloudFront deployments and teardowns take ~6–12 minutes end-to-end; reserve them for major codec, planner, or execution changes rather than routine edits.
