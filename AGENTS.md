# AGENTS.md — substate Engineering & AWS Cost Rules

## AWS Cost & Safety Guardrails (MANDATORY)

Follow these rules strictly on all AWS work and sandbox tests:

1. **NEVER commit real AWS account IDs, IAM user/profile names, Organization IDs, emails, or credentials to git.**
   - Use synthetic placeholders (e.g., `111122223333`) in unit tests and examples. Live test scripts must resolve account/region dynamically from `AWS_PROFILE` / STS at runtime.
2. **NEVER create a second CloudTrail management trail.**
   - AWS delivers the first copy of management events in each Region for free ($0). Every additional management trail copy costs $2.00 per 100,000 events and can rapidly add up across an Organization.
   - Always check `aws cloudtrail describe-trails` before touching trails. For the Option B observe pipeline, subscribe directly to each account's default EventBridge bus (free ingestion).
3. **NEVER enable CloudTrail Data Events, CloudTrail Insights, or AWS Config for `substate` drift detection.**
   - Data Events ($0.10/100k), Insights ($0.35/100k), and AWS Config recording fees are unnecessary because `substate observe` reads live resource state via free AWS Describe/Get APIs (`resource.read`).
4. **ALWAYS filter EventBridge rules in the source account to mutating calls only.**
   - Include `"readOnly": [false]` and an explicit allow-listed `eventSource` array (`s3.amazonaws.com`, `ec2.amazonaws.com`, `organizations.amazonaws.com`, `iam.amazonaws.com`, etc.) on every EventBridge rule *before* cross-account delivery ($1.00/1M cross-account management events; $0 same-account).
5. **ALWAYS use SQS long polling (`WaitTimeSeconds = 20`) and batch deletes (`DeleteMessageBatch`).**
   - Keeps SQS requests well inside the 1M/month free tier ($0.40/1M beyond).
6. **NEVER leave billable test resources running after sandbox tests.**
   - Every live AWS test script must register a `trap cleanup EXIT` that destroys all disposable buckets, OUs, rules, or queues. Avoid launching paid hourly resources (NAT Gateways, RDS, EKS, EC2) in automated tests when free control-plane or mock verification suffices.
7. **Keep `SUBSTATE_MAX_OPEN_PROVIDERS` bounded in long-running daemons.**
   - Each real `terraform-provider-aws v6.75.0` binary uses ~300 MB RSS. Cap open providers (e.g., `SUBSTATE_MAX_OPEN_PROVIDERS=2`–`4`) on small observer containers.

## Architecture & Toolchain Contracts

- **Pinned stack**: Zig `0.17.1` (`x86_64-linux`), Go `1.26+` + `terraform-plugin-go v0.31.0`, OpenTofu Registry `hashicorp/aws v6.75.0`.
- **No `@cImport()`**: Zig `0.17.1` binds vendored SQLite3 (`vendor/sqlite/sqlite3.h` + `sqlite3.c`) via `b.addTranslateC` as `@import("sqlite3")`.
- **Zig `0.17.1` I/O**: Use `main(init: std.process.Init)` and explicit `std.Io` handles everywhere.
- **SQLite 4-table contract**: Keep `nodes`, `edges`, `wal_intents`, and `leases` behind the [`GraphStore`](src/store/graph_store.zig) vtable interface.
- **Crash-safe WAL invariant**:
  - `nodes.desired_config_json` represents the **last applied** config — `planGraph` must never overwrite it; only `commitApplyIntent` advances it atomically alongside `live_state_json` guarded by `WHERE fencing_token = ?`.
  - Every mutation writes an `IN_FLIGHT` WAL intent before calling `tfshim resource.apply`.
- **Verification**: Run `zig build test --summary all` before every commit; never commit `.substate/`, `*.db`, or AWS credentials.
