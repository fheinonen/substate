# AGENTS.md — AWS Cost & Safety Guardrails (MANDATORY)

Follow these rules strictly on all AWS work and sandbox tests:

1. **NEVER commit real AWS account IDs, IAM user/profile names, Organization IDs, emails, or credentials to git.** (Mechanically enforced by `./scripts/verify.sh lint` in CI.)
   - Use synthetic placeholders (e.g., `111122223333`) in unit tests and examples. Live test scripts must resolve account/region dynamically from `AWS_PROFILE` / STS at runtime.
2. **NEVER create a second CloudTrail management trail.**
   - AWS delivers the first copy of management events in each Region for free ($0). Every additional management trail copy costs $2.00 per 100,000 events and can rapidly add up across an Organization.
   - Always check `aws cloudtrail describe-trails` before touching trails. For the Option B observe pipeline, subscribe directly to each account's default EventBridge bus (free ingestion).
3. **NEVER enable CloudTrail Data Events, CloudTrail Insights, or AWS Config for `substate` drift detection.** (Static patterns also enforced by `./scripts/verify.sh lint`.)
   - Data Events ($0.10/100k), Insights ($0.35/100k), and AWS Config recording fees are unnecessary because `substate observe` reads live resource state via free AWS Describe/Get APIs (`resource.read`).
4. **ALWAYS use the cheapest option with very low Spot pricing when testing billable AWS resources, and NEVER leave them running.** (`trap ... EXIT` and banned costly resources in `scripts/` are enforced by `./scripts/verify.sh lint`.)
   - For paid compute/data-plane tests, pick the lowest-cost Spot instance type available in the region (e.g., `t4g.nano` or `t3.nano` via `instance_market_options.market_type = "spot"` with a tight `max_price` cap such as `$0.005`/hr, minimal AL2023 AMI, and no public Elastic IP / NAT Gateway).
   - Avoid expensive hourly resources (NAT Gateways, RDS, EKS, large On-Demand EC2 instances) in automated tests.
   - Every live AWS test script must register a `trap cleanup EXIT` (including defensive AWS CLI `terminate-instances` / delete fallbacks) so all disposable resources are destroyed immediately on success or failure.
5. **Run slow global E2E tests (`scripts/aws-cloudfront-e2e.sh`) only on major engine or `tfshim` changes.**
   - CloudFront deployments and teardowns take ~6–12 minutes end-to-end; reserve them for major codec, planner, or execution changes rather than routine edits.
6. **NEVER run `gh run watch` with streaming output to monitor CI.**
   - `gh run watch` reprints the entire job tree every 3 seconds in non-TTY shells and burns excessive context tokens.
   - Do not auto-watch CI after every push; if checking CI is needed, run a single quiet one-shot check (`gh run view <id> --json status,conclusion`) or, when explicitly waiting for completion, redirect output (`gh run watch <id> --exit-status >/dev/null && gh run view <id> --json status,conclusion`) and fetch `--log-failed` only on failure.

See `docs/VERIFY_MAP.md` and run `./scripts/verify.sh fast` (or `./scripts/verify.sh all`) for local verification.

