const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const substate = @import("substate");

const usage_text =
    \\substate - subgraph-level state locking IaC engine (Zig 0.17.1 + Go tfshim)
    \\
    \\Usage:
    \\  substate <command> [options]
    \\
    \\Commands:
    \\  plan <dir|file>                Compute topological DAG plan from HCL dir, .pkl, or IR JSON (--shadow, --refresh)
    \\  apply <dir|file>               Reconcile IN_FLIGHT, lock dirty subgraph, and apply DAG plan
    \\  destroy <dir|file>             Destroy all tracked resources in reverse DAG order
    \\  refresh <dir|file>             Force-refresh live state from providers
    \\  reconcile [dir|file]           Reconcile expired IN_FLIGHT WAL intents via resource.read
    \\  import-tfstate <f1.tfstate>... Import one or more .tfstate v4 JSON files into unified graph
    \\  export-tfstate [--out <path>]  Export tracked live state back to a Terraform v4 .tfstate JSON file
    \\  observe [dir|file]             Run continuous/one-shot drift observer sweep (add --reconcile for Mode 1 self-healing)
    \\  observe-health                 Check observer health (exits 0=healthy, 1=unhealthy; ECS Fargate CMD healthCheck)
    \\  observe-pause                  Break-glass pause auto-reconciliation (--ttl <sec>, --prefix <str>, --reason <text>)
    \\  observe-resume                 Resume auto-reconciliation (clears --prefix pause or all active pauses)
    \\  observe-pattern                Generate minimal EventBridge event_pattern or Lambda ESM FilterCriteria from GraphStore
    \\  ingest-event <event.json>      Mark nodes DRIFTED from an AWS CloudTrail/EventBridge or Azure Event Grid/Activity Log JSON event
    \\  provider fetch [ns/type] [ver] Fetch & verify provider binary from OpenTofu Registry
    \\  schema export-pkl <bin>        Generate strongly-typed Pkl classes from provider schema
    \\  migrate --from A --to B        Copy nodes/edges/WAL/idempotency from A to B and verify SHA-256 parity
    \\  migrate verify --from A --to B Verify bit-for-bit SHA-256 store parity between A and B
    \\  status                         Print nodes and status summary from the GraphStore
    \\  locks                          Show active subgraph leases (run_id, node_id, fence, remaining TTL)
    \\  state <list|show|rm> [node_id] Inspect or safely forget tracked nodes in GraphStore
    \\  output <dir|file> [name]       Evaluate and print root HCL outputs from tracked live state (--json)
    \\
    \\Global Options:
    \\  --db <path|url>                GraphStore path (SQLite) or postgres:// / postgresql:// URL (default: substate.db)
    \\  --from <dsn> / --to <dsn>      Source & destination DSNs for `substate migrate`
    \\  --tfshim <path>                Path to tfshim binary (default: $SUBSTATE_TFSHIM_BIN or zig-out/bin/tfshim)
    \\  --tfshim-socket <path>         Connect to warm `tfshim --listen` Unix socket (default: $SUBSTATE_TFSHIM_SOCKET)
    \\  --provider <path>              Default provider binary (default: $SUBSTATE_PROVIDER_BIN)
    \\  --shadow                       Strict read-only shadow mode (never acquires locks or mutates)
    \\  --refresh                      Force live refresh on all nodes during plan/apply
    \\  --no-refresh                   Trust cached state without requiring an active `substate observe` heartbeat
    \\  --refresh-mode <mode>          Plan refresh policy: auto (default: scoped observer fast-path + stale dep cone), deps, always, cached
    \\  --data-refresh <mode>          Data source policy: impure (default: re-read external/http/local), all, cached
    \\  --max-age <sec>                Per-node fleet staleness ceiling in seconds (default: 3600 = 1h poll / 86400 = 24h event-only; 0 = disable)
    \\  --dep-max-age <sec>            Upstream dependency staleness ceiling in auto mode (default: 300 = 5m; 0 = disable)
    \\  --target <addr>                Restrict plan/apply to matching node(s) plus upstream dependencies (repeatable)
    \\  --replace <addr>               Force REPLACE on a specific resource node ID (repeatable)
    \\  --parallelism <n>              Max concurrent provider RPC workers per DAG wave in plan (default: 8)
    \\  --json                         Emit JSON output (for `substate output` / `substate locks`)
    \\  --account <id>                 Cloud account / Azure subscription ID for import-tfstate / export-tfstate filter
    \\  --region <region>              Default AWS region (default: eu-north-1)
    \\  --prefix <str>                 Node ID prefix for import-tfstate / export-tfstate / state list / observe-pause / observe-resume
    \\  --max-accounts <n>             Blast-radius guardrail: max cloud accounts per apply (0 = unlimited)
    \\  --max-mutations <n>            Blast-radius guardrail: max total mutations per run (0 = unlimited)
    \\  --max-deletes <n>              Blast-radius guardrail: max DELETE mutations (0 = forbid all deletes)
    \\  --max-replaces <n>             Blast-radius guardrail: max REPLACE mutations (0 = forbid all replaces)
    \\  --max-delete-ratio <0..100>    Cloudflare guardrail: max % of tracked fleet deleted/replaced per run
    \\  --protect <type>               Block DELETE/REPLACE for this resource type (repeatable)
    \\  --allow-prefix <str>           Restrict mutating nodes to ID prefix (repeatable; RBAC ownership boundary)
    \\  --plan-out <path>              Write deterministic SHA-256 plan receipt JSON on `plan`
    \\  --plan-in <path>               Verify SHA-256 plan receipt before mutating on `apply` / `destroy`
    \\  --metrics-out <path>           Export run SLI metrics (.prom for Prometheus text, else append-only JSONL)
    \\  --idempotency-key <key>        Stripe-style idempotency key (replays cached result; rejects altered IR)
    \\  --idempotency-ttl <sec>        Idempotency key retention TTL in seconds (default: 86400)
    \\  --rollout <mode>               Cloudflare staged rollout: all|canary|by-region|by-account|by-env
    \\  --canary-count <n>             Wave 0 canary node count for `--rollout canary` (default: 1)
    \\  --chaos-seed <u64>             Netflix Chaos Monkey deterministic PRNG seed
    \\  --chaos-rpc-fail-rate <0..100> Inject retryable transient RPC failures at given % rate
    \\  --chaos-crash-rate <0..100>    Inject simulated mid-apply post-WAL crashes at given % rate
    \\  --chaos-latency-ms <ms>        Inject up to <ms> random RPC latency jitter
    \\  --max-retries <n>              Exponential-backoff retry attempts on transient RPC faults (default: 3)
    \\  --lease-ttl <sec>              Subgraph lease TTL in seconds (default: 30)
    \\  --rpc-timeout <sec>            Per-RPC timeout in seconds (default: $SUBSTATE_RPC_TIMEOUT_SEC or 300)
    \\  --run-id <id>                  Explicit run ID for lease/WAL tracking
    \\  --observer-id <id>             Observer identity for `observe` and `observe-health` (default: $SUBSTATE_OBSERVER_ID)
    \\  --health-file <path>           Atomic JSON health status file for `observe` / `observe-health` (default: $SUBSTATE_HEALTH_FILE)
    \\  --health-listen <addr:port>    Optional HTTP health/metrics server for `observe` (/healthz,/readyz,/livez,/metrics)
    \\  --once                         Run one observer sweep and exit
    \\  --daemon                       Run continuous observer loop
    \\  --interval <sec>               Observer poll interval in seconds (default: 30)
    \\  --sqs-queue-url <url>          SQS queue URL for Option B AWS EventBridge CloudTrail events
    \\  --azure-storage-account <name> Azure Storage account name for Event Grid queue (or $SUBSTATE_AZURE_STORAGE_ACCOUNT)
    \\  --azure-queue-name <name>      Azure Storage Queue name for Event Grid ARM events (or $SUBSTATE_AZURE_QUEUE_NAME)
    \\  --azure-auth-mode <login|key>  Azure Storage Queue auth mode (default: login; or $AZURE_STORAGE_CONNECTION_STRING)
    \\  --azure-visibility-timeout <s> Azure Storage Queue message visibility timeout in seconds (default: 60)
    \\  --ignore-principal <prefix>    Ignore events from AWS IAM ARN or Azure Entra appid/OID/UPN (repeatable; or $SUBSTATE_IGNORE_PRINCIPALS)
    \\  --reconcile                    Mode 1 self-healing: auto-remediate DRIFTED nodes back to stored desired config (UPDATE-only)
    \\  --reconcile-allow-create       Also recreate out-of-band deleted resources during `--reconcile`
    \\  --reconcile-prefix <str>       Restrict `--reconcile` to node ID prefix (repeatable)
    \\  --reconcile-type <t1,t2,...>   Restrict `--reconcile` to resource type(s) (repeatable/comma-separated)
    \\  --reconcile-max-per-sweep <n>  Max nodes auto-remediated per observe sweep (default: 10)
    \\  --reconcile-max-attempts <n>   Anti-flap limit per node per hour before quarantine (default: 3)
    \\  --reconcile-cooldown <sec>     Minimum cooldown between auto-fixes on the same node (default: 60)
    \\  --ttl <sec>                    Auto-expiring pause TTL in seconds for `observe-pause` (default: 3600)
    \\  --reason <text>                Reason/ticket annotation for `observe-pause`
    \\  --region-scope <mode>          Scope for `observe-pattern`: all|regional|global (us-east-1 global services)
    \\  --esm-filter                   Emit Lambda SQS Event Source Mapping FilterCriteria JSON in `observe-pattern`
    \\  --no-canary                    Omit synthetic canary heartbeat pass-through in `observe-pattern --esm-filter`
    \\  --aws-profile <name>           AWS CLI profile for SQS polling (default: $AWS_PROFILE)
    \\  --wait-sec <0..20>             SQS long-poll wait / Azure empty-queue poll pause in seconds (default: 20)
    \\  --drifted-only                 Only refresh DRIFTED/RECONCILE_NEEDED nodes during observe sweep
    \\  --resources <r1,r2,...>        Comma-separated resource types for `schema export-pkl`
    \\  --core-import <path>           Import path to Core.pkl for `schema export-pkl` (default: ../substate/Core.pkl)
    \\  --out <path>                   Output file path for `schema export-pkl` / `export-tfstate` (default: stdout)
    \\  --var <key=value>              HCL input variable override when targeting an HCL directory (repeatable)
    \\  --var-file <path>              HCL .tfvars file when targeting an HCL directory (repeatable)
    \\
;

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    substate.executor.shutdown_requested.store(true, .release);
}

fn installSignalHandlers() void {
    if (@import("builtin").os.tag == .windows) return;
    const act = std.posix.Sigaction{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
}

const CliConfig = struct {
    db: []const u8 = "substate.db",
    from_dsn: ?[]const u8 = null,
    to_dsn: ?[]const u8 = null,
    tfshim_bin: []const u8 = "zig-out/bin/tfshim",
    tfshim_socket: ?[]const u8 = null,
    provider_bin: ?[]const u8 = null,
    shadow_mode: bool = false,
    force_refresh: bool = false,
    refresh_mode: substate.planner.RefreshMode = .auto,
    max_age_sec: i64 = substate.planner.DEFAULT_MAX_AGE_SEC,
    max_age_explicit: bool = false,
    dep_max_age_sec: i64 = substate.planner.DEFAULT_DEP_MAX_AGE_SEC,
    parallelism: usize = substate.planner.DEFAULT_PLAN_PARALLELISM,
    json_output: bool = false,
    data_refresh: substate.planner.DataRefreshMode = .impure,
    account_id: []const u8 = "111122223333",
    account_filter: ?[]const u8 = null,
    region: []const u8 = "eu-north-1",
    prefix: []const u8 = "",
    prefix_set: bool = false,
    max_accounts: usize = 0,
    max_mutations: usize = 0,
    max_deletes: ?usize = null,
    max_replaces: ?usize = null,
    max_delete_ratio_pct: ?u8 = null,
    plan_out: ?[]const u8 = null,
    plan_in: ?[]const u8 = null,
    metrics_out: ?[]const u8 = null,
    idempotency_key: ?[]const u8 = null,
    idempotency_ttl: i64 = 86400,
    rollout_mode: substate.resilience.RolloutMode = .all,
    canary_count: usize = 1,
    chaos_seed: u64 = 0xC4A0_5111_BEEF_CAFE,
    chaos_rpc_fail_rate: u8 = 0,
    chaos_crash_rate: u8 = 0,
    chaos_latency_ms: u32 = 0,
    max_retries: u8 = 3,
    lease_ttl: i64 = 30,
    rpc_timeout_sec: i64 = 300,
    run_id: ?[]const u8 = null,
    observer_id: ?[]const u8 = null,
    health_file: ?[]const u8 = null,
    health_listen: ?[]const u8 = null,
    once: bool = true,
    interval_sec: i64 = 30,
    sqs_queue_url: ?[]const u8 = null,
    azure_storage_account: ?[]const u8 = null,
    azure_queue_name: ?[]const u8 = null,
    azure_auth_mode: []const u8 = "login",
    azure_connection_string: ?[]const u8 = null,
    azure_sas_token: ?[]const u8 = null,
    azure_visibility_timeout_sec: u32 = 60,
    aws_profile: ?[]const u8 = null,
    wait_sec: u8 = 20,
    drifted_only: bool = false,
    reconcile_enabled: bool = false,
    reconcile_allow_create: bool = false,
    reconcile_max_per_sweep: usize = 10,
    reconcile_max_attempts: usize = 3,
    reconcile_cooldown_sec: i64 = 60,
    pause_ttl_sec: i64 = 3600,
    pause_reason: []const u8 = "",
    resources_csv: ?[]const u8 = null,
    core_import: []const u8 = "../substate/Core.pkl",
    out_path: ?[]const u8 = null,
    protected_types: std.ArrayList([]const u8) = .empty,
    allowed_prefixes: std.ArrayList([]const u8) = .empty,
    targets: std.ArrayList([]const u8) = .empty,
    replace_targets: std.ArrayList([]const u8) = .empty,
    ignore_principals: std.ArrayList([]const u8) = .empty,
    reconcile_prefixes: std.ArrayList([]const u8) = .empty,
    reconcile_types: std.ArrayList([]const u8) = .empty,
    hcl_vars: std.ArrayList([]const u8) = .empty,
    hcl_var_files: std.ArrayList([]const u8) = .empty,
    provider_maps: std.ArrayList([]const u8) = .empty,
    positionals: std.ArrayList([]const u8) = .empty,
    pattern_scope: substate.observer.EventPatternScope = .all,
    esm_filter: bool = false,
    include_canary: bool = true,
};

pub fn main(init: std.process.Init) !u8 {
    runCli(init) catch |err| {
        if (err == error.ObserverUnhealthy) return 1;
        return err;
    };
    return 0;
}

fn runCli(init: std.process.Init) !void {
    installSignalHandlers();

    const alloc = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(alloc);

    var stdout_buf: [8192]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_writer.interface;
    defer out.flush() catch {};

    if (args.len < 2 or std.mem.eql(u8, args[1], "-h") or std.mem.eql(u8, args[1], "--help")) {
        try out.writeAll(usage_text);
        return;
    }

    var cfg = CliConfig{};
    if (init.environ_map.get("SUBSTATE_TFSHIM_BIN")) |v| cfg.tfshim_bin = v;
    if (init.environ_map.get("SUBSTATE_TFSHIM_SOCKET")) |v| {
        if (v.len > 0) cfg.tfshim_socket = v;
    }
    if (init.environ_map.get("SUBSTATE_PROVIDER_BIN")) |v| cfg.provider_bin = v;
    if (init.environ_map.get("SUBSTATE_DB")) |v| cfg.db = v;
    if (init.environ_map.get("SUBSTATE_METRICS_OUT")) |v| {
        if (v.len > 0) cfg.metrics_out = v;
    }
    if (init.environ_map.get("SUBSTATE_SQS_QUEUE_URL")) |v| cfg.sqs_queue_url = v;
    if (init.environ_map.get("AZURE_STORAGE_ACCOUNT")) |v| {
        if (v.len > 0) cfg.azure_storage_account = v;
    }
    if (init.environ_map.get("SUBSTATE_AZURE_STORAGE_ACCOUNT")) |v| {
        if (v.len > 0) cfg.azure_storage_account = v;
    }
    if (init.environ_map.get("SUBSTATE_AZURE_QUEUE_NAME")) |v| {
        if (v.len > 0) cfg.azure_queue_name = v;
    }
    if (init.environ_map.get("AZURE_STORAGE_AUTH_MODE")) |v| {
        if (v.len > 0) cfg.azure_auth_mode = v;
    }
    if (init.environ_map.get("SUBSTATE_AZURE_AUTH_MODE")) |v| {
        if (v.len > 0) cfg.azure_auth_mode = v;
    }
    if (init.environ_map.get("AZURE_STORAGE_CONNECTION_STRING")) |v| {
        if (v.len > 0) cfg.azure_connection_string = v;
    }
    if (init.environ_map.get("AZURE_STORAGE_SAS_TOKEN")) |v| {
        if (v.len > 0) cfg.azure_sas_token = v;
    }
    if (init.environ_map.get("SUBSTATE_IGNORE_PRINCIPALS")) |v| {
        var it = std.mem.splitScalar(u8, v, ',');
        while (it.next()) |tok| {
            const trimmed = std.mem.trim(u8, tok, " \t\r\n");
            if (trimmed.len > 0) try cfg.ignore_principals.append(alloc, trimmed);
        }
    }
    if (init.environ_map.get("SUBSTATE_OBSERVER_ID")) |v| {
        if (v.len > 0) cfg.observer_id = v;
    }
    if (init.environ_map.get("SUBSTATE_HEALTH_FILE")) |v| {
        if (v.len > 0) cfg.health_file = v;
    }
    if (init.environ_map.get("SUBSTATE_HEALTH_LISTEN")) |v| {
        if (v.len > 0) cfg.health_listen = v;
    }
    if (init.environ_map.get("SUBSTATE_RPC_TIMEOUT_SEC")) |v| {
        if (std.fmt.parseInt(i64, v, 10)) |sec| {
            cfg.rpc_timeout_sec = sec;
        } else |_| {}
    }
    if (init.environ_map.get("AWS_PROFILE")) |v| cfg.aws_profile = v;
    if (init.environ_map.get("AWS_REGION")) |v| cfg.region = v;

    const cmd = args[1];
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db") and i + 1 < args.len) {
            i += 1;
            cfg.db = args[i];
        } else if (std.mem.eql(u8, arg, "--from") and i + 1 < args.len) {
            i += 1;
            cfg.from_dsn = args[i];
        } else if (std.mem.eql(u8, arg, "--to") and i + 1 < args.len) {
            i += 1;
            cfg.to_dsn = args[i];
        } else if (std.mem.eql(u8, arg, "--tfshim") and i + 1 < args.len) {
            i += 1;
            cfg.tfshim_bin = args[i];
        } else if (std.mem.eql(u8, arg, "--tfshim-socket") and i + 1 < args.len) {
            i += 1;
            cfg.tfshim_socket = args[i];
        } else if (std.mem.eql(u8, arg, "--provider") and i + 1 < args.len) {
            i += 1;
            cfg.provider_bin = args[i];
        } else if (std.mem.eql(u8, arg, "--shadow")) {
            cfg.shadow_mode = true;
        } else if (std.mem.eql(u8, arg, "--refresh")) {
            cfg.force_refresh = true;
            cfg.refresh_mode = .always;
        } else if (std.mem.eql(u8, arg, "--no-refresh") or std.mem.eql(u8, arg, "--fast-path")) {
            cfg.force_refresh = false;
            cfg.refresh_mode = .cached;
        } else if (std.mem.eql(u8, arg, "--refresh-mode") and i + 1 < args.len) {
            i += 1;
            cfg.refresh_mode = try substate.planner.RefreshMode.parse(args[i]);
            cfg.force_refresh = (cfg.refresh_mode == .always);
        } else if (std.mem.eql(u8, arg, "--max-age") and i + 1 < args.len) {
            i += 1;
            cfg.max_age_sec = try std.fmt.parseInt(i64, args[i], 10);
            cfg.max_age_explicit = true;
        } else if (std.mem.eql(u8, arg, "--dep-max-age") and i + 1 < args.len) {
            i += 1;
            cfg.dep_max_age_sec = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--target") and i + 1 < args.len) {
            i += 1;
            try cfg.targets.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--replace") and i + 1 < args.len) {
            i += 1;
            try cfg.replace_targets.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--parallelism") and i + 1 < args.len) {
            i += 1;
            cfg.parallelism = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--json")) {
            cfg.json_output = true;
        } else if (std.mem.eql(u8, arg, "--account") and i + 1 < args.len) {
            i += 1;
            cfg.account_id = args[i];
            cfg.account_filter = args[i];
        } else if (std.mem.eql(u8, arg, "--region") and i + 1 < args.len) {
            i += 1;
            cfg.region = args[i];
        } else if (std.mem.eql(u8, arg, "--prefix") and i + 1 < args.len) {
            i += 1;
            cfg.prefix = args[i];
            cfg.prefix_set = true;
        } else if (std.mem.eql(u8, arg, "--max-accounts") and i + 1 < args.len) {
            i += 1;
            cfg.max_accounts = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--max-mutations") and i + 1 < args.len) {
            i += 1;
            cfg.max_mutations = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--max-deletes") and i + 1 < args.len) {
            i += 1;
            cfg.max_deletes = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--max-replaces") and i + 1 < args.len) {
            i += 1;
            cfg.max_replaces = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--max-delete-ratio") and i + 1 < args.len) {
            i += 1;
            cfg.max_delete_ratio_pct = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--protect") and i + 1 < args.len) {
            i += 1;
            try cfg.protected_types.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--allow-prefix") and i + 1 < args.len) {
            i += 1;
            try cfg.allowed_prefixes.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--plan-out") and i + 1 < args.len) {
            i += 1;
            cfg.plan_out = args[i];
        } else if (std.mem.eql(u8, arg, "--plan-in") and i + 1 < args.len) {
            i += 1;
            cfg.plan_in = args[i];
        } else if (std.mem.eql(u8, arg, "--metrics-out") and i + 1 < args.len) {
            i += 1;
            cfg.metrics_out = args[i];
        } else if (std.mem.eql(u8, arg, "--idempotency-key") and i + 1 < args.len) {
            i += 1;
            cfg.idempotency_key = args[i];
        } else if (std.mem.eql(u8, arg, "--idempotency-ttl") and i + 1 < args.len) {
            i += 1;
            cfg.idempotency_ttl = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--rollout") and i + 1 < args.len) {
            i += 1;
            cfg.rollout_mode = substate.resilience.RolloutMode.fromString(args[i]) orelse return error.InvalidRolloutMode;
        } else if (std.mem.eql(u8, arg, "--canary-count") and i + 1 < args.len) {
            i += 1;
            cfg.canary_count = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--chaos-seed") and i + 1 < args.len) {
            i += 1;
            cfg.chaos_seed = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--chaos-rpc-fail-rate") and i + 1 < args.len) {
            i += 1;
            cfg.chaos_rpc_fail_rate = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--chaos-crash-rate") and i + 1 < args.len) {
            i += 1;
            cfg.chaos_crash_rate = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--chaos-latency-ms") and i + 1 < args.len) {
            i += 1;
            cfg.chaos_latency_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--max-retries") and i + 1 < args.len) {
            i += 1;
            cfg.max_retries = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--lease-ttl") and i + 1 < args.len) {
            i += 1;
            cfg.lease_ttl = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--rpc-timeout") and i + 1 < args.len) {
            i += 1;
            cfg.rpc_timeout_sec = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--run-id") and i + 1 < args.len) {
            i += 1;
            cfg.run_id = args[i];
        } else if (std.mem.eql(u8, arg, "--observer-id") and i + 1 < args.len) {
            i += 1;
            cfg.observer_id = args[i];
        } else if (std.mem.eql(u8, arg, "--health-file") and i + 1 < args.len) {
            i += 1;
            cfg.health_file = args[i];
        } else if (std.mem.eql(u8, arg, "--health-listen") and i + 1 < args.len) {
            i += 1;
            cfg.health_listen = args[i];
        } else if (std.mem.eql(u8, arg, "--once")) {
            cfg.once = true;
        } else if (std.mem.eql(u8, arg, "--daemon")) {
            cfg.once = false;
        } else if (std.mem.eql(u8, arg, "--interval") and i + 1 < args.len) {
            i += 1;
            cfg.interval_sec = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--sqs-queue-url") and i + 1 < args.len) {
            i += 1;
            cfg.sqs_queue_url = args[i];
        } else if (std.mem.eql(u8, arg, "--azure-storage-account") and i + 1 < args.len) {
            i += 1;
            cfg.azure_storage_account = args[i];
        } else if (std.mem.eql(u8, arg, "--azure-queue-name") and i + 1 < args.len) {
            i += 1;
            cfg.azure_queue_name = args[i];
        } else if (std.mem.eql(u8, arg, "--azure-auth-mode") and i + 1 < args.len) {
            i += 1;
            cfg.azure_auth_mode = args[i];
        } else if (std.mem.eql(u8, arg, "--azure-visibility-timeout") and i + 1 < args.len) {
            i += 1;
            cfg.azure_visibility_timeout_sec = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--ignore-principal") and i + 1 < args.len) {
            i += 1;
            try cfg.ignore_principals.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--reconcile")) {
            cfg.reconcile_enabled = true;
        } else if (std.mem.eql(u8, arg, "--reconcile-allow-create")) {
            cfg.reconcile_allow_create = true;
        } else if (std.mem.eql(u8, arg, "--reconcile-prefix") and i + 1 < args.len) {
            i += 1;
            try cfg.reconcile_prefixes.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--reconcile-type") and i + 1 < args.len) {
            i += 1;
            var tit = std.mem.splitScalar(u8, args[i], ',');
            while (tit.next()) |tok| {
                const tr = std.mem.trim(u8, tok, " \t\r\n");
                if (tr.len > 0) try cfg.reconcile_types.append(alloc, tr);
            }
        } else if (std.mem.eql(u8, arg, "--reconcile-max-per-sweep") and i + 1 < args.len) {
            i += 1;
            cfg.reconcile_max_per_sweep = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--reconcile-max-attempts") and i + 1 < args.len) {
            i += 1;
            cfg.reconcile_max_attempts = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--reconcile-cooldown") and i + 1 < args.len) {
            i += 1;
            cfg.reconcile_cooldown_sec = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--ttl") and i + 1 < args.len) {
            i += 1;
            cfg.pause_ttl_sec = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--reason") and i + 1 < args.len) {
            i += 1;
            cfg.pause_reason = args[i];
        } else if (std.mem.eql(u8, arg, "--region-scope") and i + 1 < args.len) {
            i += 1;
            cfg.pattern_scope = substate.observer.EventPatternScope.fromString(args[i]) orelse return error.InvalidRegionScope;
        } else if (std.mem.eql(u8, arg, "--esm-filter")) {
            cfg.esm_filter = true;
        } else if (std.mem.eql(u8, arg, "--no-canary")) {
            cfg.include_canary = false;
        } else if (std.mem.eql(u8, arg, "--aws-profile") and i + 1 < args.len) {
            i += 1;
            cfg.aws_profile = args[i];
        } else if (std.mem.eql(u8, arg, "--wait-sec") and i + 1 < args.len) {
            i += 1;
            cfg.wait_sec = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--drifted-only")) {
            cfg.drifted_only = true;
        } else if (std.mem.eql(u8, arg, "--resources") and i + 1 < args.len) {
            i += 1;
            cfg.resources_csv = args[i];
        } else if (std.mem.eql(u8, arg, "--core-import") and i + 1 < args.len) {
            i += 1;
            cfg.core_import = args[i];
        } else if (std.mem.eql(u8, arg, "--out") and i + 1 < args.len) {
            i += 1;
            cfg.out_path = args[i];
        } else if (std.mem.eql(u8, arg, "--var") and i + 1 < args.len) {
            i += 1;
            try cfg.hcl_vars.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--var-file") and i + 1 < args.len) {
            i += 1;
            try cfg.hcl_var_files.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--provider-map") and i + 1 < args.len) {
            i += 1;
            try cfg.provider_maps.append(alloc, args[i]);
        } else if (std.mem.eql(u8, arg, "--data-refresh") and i + 1 < args.len) {
            i += 1;
            cfg.data_refresh = try substate.planner.DataRefreshMode.parse(args[i]);
        } else {
            try cfg.positionals.append(alloc, arg);
        }
    }

    if (std.mem.eql(u8, cmd, "schema")) {
        if (cfg.positionals.items.len >= 2 and std.mem.eql(u8, cfg.positionals.items[0], "export-pkl")) {
            const prov_bin = cfg.positionals.items[1];
            var res_list: std.ArrayList([]const u8) = .empty;
            if (cfg.resources_csv) |csv| {
                var it = std.mem.splitScalar(u8, csv, ',');
                while (it.next()) |tok| {
                    const trimmed = std.mem.trim(u8, tok, " \t\r\n");
                    if (trimmed.len > 0) try res_list.append(alloc, trimmed);
                }
            }
            const shim_client = try substate.shim.Client.initAuto(alloc, io, cfg.tfshim_bin, cfg.tfshim_socket);
            defer shim_client.deinit();
            var open_res = try shim_client.openProvider(.{
                .provider_key = "schema:export",
                .binary_path = prov_bin,
                .schema_only = true,
            });
            defer open_res.deinit();
            var exp = try shim_client.exportPklSchema(.{
                .provider_key = "schema:export",
                .resources = res_list.items,
                .core_import = cfg.core_import,
            });
            defer exp.deinit();
            if (cfg.out_path) |path| {
                try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = exp.pkl });
                try out.print("Exported {d} typed Pkl resource schemas to {s}\n", .{ exp.resource_count, path });
            } else {
                try out.writeAll(exp.pkl);
            }
            return;
        }
        try out.writeAll("Usage: substate schema export-pkl <provider-binary> [--resources a,b,...] [--core-import path] [--out file.pkl]\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "provider")) {
        if (cfg.positionals.items.len >= 1 and std.mem.eql(u8, cfg.positionals.items[0], "fetch")) {
            const spec: []const u8 = if (cfg.positionals.items.len >= 2)
                cfg.positionals.items[1]
            else
                substate.opentofu.DEFAULT_AWS_NAMESPACE ++ "/" ++ substate.opentofu.DEFAULT_AWS_TYPE;
            const ver: []const u8 = if (cfg.positionals.items.len >= 3) cfg.positionals.items[2] else "";
            const bin_path = try substate.opentofu.fetchProviderBinaryBySource(alloc, io, spec, ver);
            try out.print("{s}\n", .{bin_path});
            return;
        }
        try out.writeAll("Usage: substate provider fetch [namespace/type] [version-or-constraint]\n");
        return;
    }

    // One-shot GraphStore migration (e.g. SQLite -> Postgres) with automatic SHA-256 parity check.
    if (std.mem.eql(u8, cmd, "migrate")) {
        if (cfg.from_dsn == null or cfg.to_dsn == null) {
            try out.writeAll("Usage: substate migrate [verify] --from <src-dsn> --to <dst-dsn>\n");
            return error.MissingArgument;
        }
        const src_store = try openStore(alloc, io, cfg.from_dsn.?);
        defer src_store.deinit();
        const dst_store = try openStore(alloc, io, cfg.to_dsn.?);
        defer dst_store.deinit();

        const is_verify_only = cfg.positionals.items.len >= 1 and std.mem.eql(u8, cfg.positionals.items[0], "verify");
        if (is_verify_only) {
            const par = try substate.migrate_store.verifyStoreParity(alloc, src_store, dst_store);
            try out.print(
                "Parity check ({s}): src_nodes={d} dst_nodes={d} src_edges={d} dst_edges={d} src_wal={d} dst_wal={d} src_idem={d} dst_idem={d} missing={d} extra={d} mismatched={d}\n  src_sha256={s}\n  dst_sha256={s}\n",
                .{
                    if (par.in_sync) "IN_SYNC" else "OUT_OF_SYNC",
                    par.src_nodes,
                    par.dst_nodes,
                    par.src_edges,
                    par.dst_edges,
                    par.src_wal_intents,
                    par.dst_wal_intents,
                    par.src_idempotency_keys,
                    par.dst_idempotency_keys,
                    par.missing_in_dst,
                    par.extra_in_dst,
                    par.mismatched_nodes,
                    par.src_sha256,
                    par.dst_sha256,
                },
            );
            if (!par.in_sync) return error.StoreParityMismatch;
            return;
        }

        const rep = try substate.migrate_store.migrateStore(alloc, io, src_store, dst_store);
        try out.print(
            "Migration complete (IN_SYNC): nodes={d} edges={d} wal_intents={d} idempotency_keys={d} sha256={s}\n",
            .{ rep.nodes_copied, rep.edges_copied, rep.wal_intents_copied, rep.idempotency_keys_copied, rep.parity.dst_sha256 },
        );
        return;
    }

    // Observer health check command (exit 0 = healthy, exit 1 = unhealthy).
    // Designed for ECS Fargate container healthCheck (`["CMD", "substate", "observe-health", ...]`),
    // Kubernetes exec probes, and external monitoring scripts (no HTTP port or `curl` required).
    if (std.mem.eql(u8, cmd, "observe-health") or std.mem.eql(u8, cmd, "health")) {
        const now_sec = substate.executor.nowUnixSeconds(io);
        if (cfg.health_file) |hpath| {
            var res = try substate.health.checkHealthFile(alloc, io, hpath, now_sec);
            defer res.deinit(alloc);
            try out.writeAll(res.json);
            try out.flush();
            if (!res.healthy) return error.ObserverUnhealthy;
            return;
        }

        const health_store = openStore(alloc, io, cfg.db) catch |err| {
            try out.print(
                "{{\"healthy\":false,\"status\":\"unhealthy\",\"reason\":\"store_unreachable\",\"last_error\":\"{s}\"}}\n",
                .{@errorName(err)},
            );
            try out.flush();
            return error.ObserverUnhealthy;
        };
        defer health_store.deinit();

        const filter_id = cfg.observer_id orelse cfg.run_id;
        var res = substate.health.checkStoreHealth(alloc, health_store, filter_id, now_sec) catch |err| {
            try out.print(
                "{{\"healthy\":false,\"status\":\"unhealthy\",\"reason\":\"store_error\",\"last_error\":\"{s}\"}}\n",
                .{@errorName(err)},
            );
            try out.flush();
            return error.ObserverUnhealthy;
        };
        defer res.deinit(alloc);
        try out.writeAll(res.json);
        try out.flush();
        if (!res.healthy) return error.ObserverUnhealthy;
        return;
    }

    // Open GraphStore (PostgreSQL if DSN starts with postgres:// or postgresql://, else SQLite3).
    const store = try openStore(alloc, io, cfg.db);
    defer store.deinit();

    if (std.mem.eql(u8, cmd, "status")) {
        const nodes = try store.listNodes(alloc);
        try out.print("GraphStore ({s}): {d} nodes\n", .{ cfg.db, nodes.len });
        for (nodes) |n| {
            try out.print("  {s}  [{s}]  acct={s}  region={s}  type={s}  prov_ver={s}  fence={d}  live={}\n", .{
                n.node_id,
                n.status.toString(),
                n.account_id,
                n.region,
                n.type_name,
                n.provider_version orelse "-",
                n.fencing_token,
                n.live_state_json != null,
            });
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "locks")) {
        const now_sec = substate.executor.nowUnixSeconds(io);
        const leases = try store.listActiveLeases(alloc, now_sec);
        if (cfg.json_output) {
            try out.writeByte('[');
            for (leases, 0..) |l, idx| {
                if (idx > 0) try out.writeByte(',');
                const nid_s = try substate.graph_ir.stringifyValue(alloc, .{ .string = l.node_id });
                const rid_s = try substate.graph_ir.stringifyValue(alloc, .{ .string = l.run_id });
                const rem: i64 = @max(l.expires_at - now_sec, 0);
                try out.print("{{\"node_id\":{s},\"run_id\":{s},\"fencing_token\":{d},\"expires_at\":{d},\"expires_in_sec\":{d}}}", .{
                    nid_s,
                    rid_s,
                    l.fencing_token,
                    l.expires_at,
                    rem,
                });
            }
            try out.writeAll("]\n");
        } else if (leases.len == 0) {
            try out.writeAll("No active subgraph leases.\n");
        } else {
            try out.print("Active subgraph leases ({d}):\n", .{leases.len});
            for (leases) |l| {
                const rem: i64 = @max(l.expires_at - now_sec, 0);
                try out.print("  run={s}  fence={d}  expires_in={d}s  node={s}\n", .{
                    l.run_id,
                    l.fencing_token,
                    rem,
                    l.node_id,
                });
            }
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "state")) {
        if (cfg.positionals.items.len < 1) {
            try out.writeAll("Usage: substate state <list|show|rm> [node_id] [--prefix <str>]\n");
            return error.MissingArgument;
        }
        const sub = cfg.positionals.items[0];
        if (std.mem.eql(u8, sub, "list")) {
            const nodes = try store.listNodes(alloc);
            for (nodes) |n| {
                if (n.live_state_json == null) continue;
                if (cfg.prefix_set and !std.mem.startsWith(u8, n.node_id, cfg.prefix)) continue;
                try out.print("{s}\n", .{n.node_id});
            }
            return;
        } else if (std.mem.eql(u8, sub, "show")) {
            if (cfg.positionals.items.len < 2) {
                try out.writeAll("Usage: substate state show <node_id>\n");
                return error.MissingArgument;
            }
            const target_id = cfg.positionals.items[1];
            const rec_opt = try store.getNode(alloc, target_id);
            if (rec_opt == null) {
                try out.print("Node not found in GraphStore: {s}\n", .{target_id});
                return error.NodeNotFound;
            }
            const n = rec_opt.?;
            try out.print("# {s}\n", .{n.node_id});
            try out.print("type             = {s}\n", .{n.type_name});
            try out.print("account_id       = {s}\n", .{n.account_id});
            try out.print("region           = {s}\n", .{n.region});
            try out.print("provider_key     = {s}\n", .{n.provider_key});
            try out.print("provider_version = {s}\n", .{n.provider_version orelse "-"});
            try out.print("status           = {s}\n", .{n.status.toString()});
            try out.print("fencing_token    = {d}\n", .{n.fencing_token});
            try out.print("last_observed_at = {d}\n", .{n.last_observed_at});
            try out.print("live_state       = {s}\n", .{n.live_state_json orelse "null"});
            return;
        } else if (std.mem.eql(u8, sub, "rm")) {
            if (cfg.positionals.items.len < 2) {
                try out.writeAll("Usage: substate state rm <node_id>\n");
                return error.MissingArgument;
            }
            const target_id = cfg.positionals.items[1];
            const now_sec = substate.executor.nowUnixSeconds(io);
            const rec_opt = try store.getNode(alloc, target_id);
            if (rec_opt == null) {
                try out.print("Node not found in GraphStore: {s}\n", .{target_id});
                return error.NodeNotFound;
            }
            if (rec_opt.?.status == .IN_FLIGHT) {
                try out.print("Refusing to remove IN_FLIGHT node '{s}'; run `substate reconcile` first.\n", .{target_id});
                return error.SubgraphLocked;
            }
            const active_leases = try store.listActiveLeases(alloc, now_sec);
            for (active_leases) |l| {
                if (std.mem.eql(u8, l.node_id, target_id)) {
                    const rem: i64 = @max(l.expires_at - now_sec, 0);
                    try out.print("Refusing to remove leased node '{s}' (held by run={s}, fence={d}, expires_in={d}s).\n", .{
                        target_id,
                        l.run_id,
                        l.fencing_token,
                        rem,
                    });
                    return error.SubgraphLocked;
                }
            }
            try store.forgetNode(target_id);
            try out.print("Removed '{s}' from GraphStore (cloud resource was NOT destroyed).\n", .{target_id});
            return;
        } else {
            try out.print("Unknown state subcommand '{s}'. Expected: list, show, rm\n", .{sub});
            return error.UnknownCommand;
        }
    }

    if (std.mem.eql(u8, cmd, "observe-pause")) {
        const now_sec = substate.executor.nowUnixSeconds(io);
        const pref = if (cfg.prefix_set) cfg.prefix else "";
        try store.setReconcilePause(pref, cfg.pause_reason, now_sec, cfg.pause_ttl_sec);
        const scope = if (pref.len == 0) "ALL" else pref;
        try out.print("Paused auto-reconciliation for scope='{s}' for {d}s (expires_at={d}, reason='{s}')\n", .{
            scope,
            @max(cfg.pause_ttl_sec, 1),
            now_sec + @max(cfg.pause_ttl_sec, 1),
            cfg.pause_reason,
        });
        return;
    }

    if (std.mem.eql(u8, cmd, "observe-resume")) {
        const target: ?[]const u8 = if (cfg.prefix_set) cfg.prefix else null;
        try store.clearReconcilePause(target);
        if (target) |pref| {
            try out.print("Resumed auto-reconciliation for prefix='{s}'\n", .{pref});
        } else {
            try out.writeAll("Resumed auto-reconciliation (cleared all active pauses).\n");
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "observe-pattern")) {
        const pattern_json = try substate.observer.generateObservePatternJson(alloc, store, .{
            .scope = cfg.pattern_scope,
            .ignore_principals = cfg.ignore_principals.items,
            .esm_filter = cfg.esm_filter,
            .include_canary = cfg.include_canary,
        });
        defer alloc.free(pattern_json);
        if (cfg.out_path) |opath| {
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = opath, .data = pattern_json });
            try out.print("Wrote observe pattern to {s} ({d} bytes)\n", .{ opath, pattern_json.len });
        } else {
            try out.print("{s}\n", .{pattern_json});
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "import-tfstate")) {
        if (cfg.positionals.items.len == 0) {
            try out.writeAll("Error: specify at least one .tfstate file\n");
            return error.MissingArgument;
        }
        var blobs: std.ArrayList([]const u8) = .empty;
        for (cfg.positionals.items) |path| {
            const bytes = try Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(64 * 1024 * 1024));
            try blobs.append(alloc, bytes);
        }
        const res = try substate.tfstate.importTfStates(alloc, store, blobs.items, .{
            .account_id = cfg.account_id,
            .default_region = cfg.region,
            .node_id_prefix = cfg.prefix,
            .now_sec = substate.executor.nowUnixSeconds(io),
        });
        try out.print("Imported {d} resources and {d} edges from {d} state file(s).\n", .{
            res.resources_imported,
            res.edges_created,
            res.files_imported,
        });
        return;
    }

    if (std.mem.eql(u8, cmd, "export-tfstate")) {
        var exp = try substate.tfstate.exportTfState(alloc, store, .{
            .account_id = cfg.account_filter,
            .node_id_prefix = cfg.prefix,
        });
        defer exp.deinit(alloc);
        if (cfg.out_path) |path| {
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = exp.json });
            try out.print("Exported {d} resources to {s}\n", .{ exp.resources_exported, path });
        } else {
            try out.writeAll(exp.json);
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "ingest-event")) {
        if (cfg.positionals.items.len == 0) return error.MissingArgument;
        const ev_bytes = try Io.Dir.cwd().readFileAlloc(io, cfg.positionals.items[0], alloc, .limited(16 * 1024 * 1024));
        const marked = try substate.observer.ingestEventWithOptions(alloc, io, store, ev_bytes, .{
            .ignore_principals = cfg.ignore_principals.items,
        });
        try out.print("Marked {d} node(s) DRIFTED from event.\n", .{marked});
        return;
    }

    // Commands below interact with tfshim (warm Unix socket daemon if configured, else stdio child).
    const shim_client = try substate.shim.Client.initAuto(alloc, io, cfg.tfshim_bin, cfg.tfshim_socket);
    defer shim_client.deinit();
    shim_client.setRpcTimeoutSec(cfg.rpc_timeout_sec);

    var maybe_ir: ?substate.graph_ir.GraphIR = null;
    var raw_ir_bytes: []const u8 = "";
    if (cfg.positionals.items.len >= 1) {
        raw_ir_bytes = try loadRawGraphIRWithStore(alloc, io, cfg.positionals.items[0], &cfg, init.environ_map, store, shim_client);
        maybe_ir = try substate.graph_ir.parseGraphIR(alloc, raw_ir_bytes);
    }
    defer if (maybe_ir) |*ir| ir.deinit();

    var providers = substate.planner.ProviderManager.init(
        alloc,
        io,
        shim_client,
        if (maybe_ir) |*ir| ir else null,
        cfg.provider_bin,
    );
    defer providers.deinit();

    if (std.mem.eql(u8, cmd, "reconcile")) {
        const count = try substate.executor.reconcileInFlight(alloc, io, store, &providers);
        try out.print("Reconciled {d} IN_FLIGHT node(s).\n", .{count});
        return;
    }

    if (std.mem.eql(u8, cmd, "observe")) {
        if (cfg.azure_queue_name != null and cfg.azure_storage_account == null and cfg.azure_connection_string == null) {
            try out.print("Error: --azure-queue-name requires --azure-storage-account (or $AZURE_STORAGE_CONNECTION_STRING).\n", .{});
            return error.MissingAzureStorageAccount;
        }

        const obs_id = cfg.observer_id orelse cfg.run_id orelse "substate-observe";
        const heartbeat_ttl_sec = @max(cfg.interval_sec * 3, 180);
        const start_sec = substate.executor.nowUnixSeconds(io);
        const event_queue_enabled = (cfg.sqs_queue_url != null) or (cfg.azure_queue_name != null);

        var health_state = substate.health.HealthState.init(
            io,
            obs_id,
            event_queue_enabled,
            heartbeat_ttl_sec,
            start_sec,
        );
        if (cfg.health_file) |hpath| {
            health_state.writeHealthFile(alloc, io, hpath, start_sec) catch {};
        }

        var health_server: ?*substate.health.HealthServer = null;
        if (cfg.health_listen) |listen_spec| {
            health_server = try substate.health.HealthServer.start(alloc, io, listen_spec, &health_state);
            try out.print("Observer health endpoint listening on {s} (/healthz, /readyz, /livez, /metrics)\n", .{listen_spec});
            try out.flush();
        }
        defer if (health_server) |srv| srv.stop();

        var singleflight = substate.observer.ReadSingleflight.init(alloc, io);
        defer singleflight.deinit();
        var flap_tracker = substate.reconciler.FlapTracker.init(alloc, io);
        defer flap_tracker.deinit();
        var last_full_sweep_sec: i64 = 0;

        while (!substate.executor.shutdown_requested.load(.acquire)) {
            const sweep_start_ns = Io.Clock.real.now(io).nanoseconds;
            var queue_ingest_errors: usize = 0;
            var queue_ingest_err_label: []const u8 = "";
            var azure_msgs_received: usize = 0;

            if (cfg.sqs_queue_url) |queue_url| {
                const sqs_res = substate.observer.pollSqsQueueOnce(alloc, io, store, .{
                    .queue_url = queue_url,
                    .region = cfg.region,
                    .aws_profile = cfg.aws_profile,
                    .wait_time_sec = cfg.wait_sec,
                    .ignore_principals = cfg.ignore_principals.items,
                }) catch |err| {
                    const err_now = substate.executor.nowUnixSeconds(io);
                    health_state.recordFailure(err_now, @errorName(err));
                    if (cfg.health_file) |hpath| {
                        health_state.writeHealthFile(alloc, io, hpath, err_now) catch {};
                    }
                    store.recordObserverHeartbeat(obs_id, "error", true, 0, 0, 0) catch |hb_err| {
                        std.log.err("failed to invalidate observer heartbeat ({s}) after SQS error: {s}", .{ obs_id, @errorName(hb_err) });
                    };
                    if (cfg.metrics_out) |mpath| {
                        const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - sweep_start_ns, 1_000_000));
                        substate.metrics.writeMetrics(alloc, io, mpath, .{
                            .timestamp = err_now,
                            .command = "observe",
                            .run_id = obs_id,
                            .outcome = "error",
                            .error_name = @errorName(err),
                            .duration_ms = dur_ms,
                        }) catch {};
                    }
                    try out.print("Observe SQS error: {s} (health=unhealthy)\n", .{@errorName(err)});
                    try out.flush();
                    if (cfg.once) return err;
                    const backoff_sec = @max(@min(cfg.interval_sec, 10), 1);
                    Io.sleep(io, Io.Duration.fromSeconds(backoff_sec), .awake) catch break;
                    continue;
                };
                try out.print("SQS poll: received={d} marked_drifted={d} deleted={d} errors={d}\n", .{
                    sqs_res.messages_received,
                    sqs_res.nodes_marked_drifted,
                    sqs_res.messages_deleted,
                    sqs_res.ingest_errors,
                });
                try out.flush();
                if (sqs_res.ingest_errors > 0) {
                    queue_ingest_errors += sqs_res.ingest_errors;
                    queue_ingest_err_label = "SqsMessageIngestError";
                }
            }

            if (cfg.azure_queue_name) |az_queue| {
                const az_res = substate.observer.pollAzureQueueOnce(alloc, io, store, .{
                    .storage_account = cfg.azure_storage_account orelse "",
                    .queue_name = az_queue,
                    .auth_mode = cfg.azure_auth_mode,
                    .connection_string = cfg.azure_connection_string,
                    .sas_token = cfg.azure_sas_token,
                    .visibility_timeout_sec = cfg.azure_visibility_timeout_sec,
                    .ignore_principals = cfg.ignore_principals.items,
                }) catch |err| {
                    const err_now = substate.executor.nowUnixSeconds(io);
                    health_state.recordFailure(err_now, @errorName(err));
                    if (cfg.health_file) |hpath| {
                        health_state.writeHealthFile(alloc, io, hpath, err_now) catch {};
                    }
                    store.recordObserverHeartbeat(obs_id, "error", true, 0, 0, 0) catch |hb_err| {
                        std.log.err("failed to invalidate observer heartbeat ({s}) after Azure Queue error: {s}", .{ obs_id, @errorName(hb_err) });
                    };
                    if (cfg.metrics_out) |mpath| {
                        const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - sweep_start_ns, 1_000_000));
                        substate.metrics.writeMetrics(alloc, io, mpath, .{
                            .timestamp = err_now,
                            .command = "observe",
                            .run_id = obs_id,
                            .outcome = "error",
                            .error_name = @errorName(err),
                            .duration_ms = dur_ms,
                        }) catch {};
                    }
                    try out.print("Observe Azure Queue error: {s} (health=unhealthy)\n", .{@errorName(err)});
                    try out.flush();
                    if (cfg.once) return err;
                    const backoff_sec = @max(@min(cfg.interval_sec, 10), 1);
                    Io.sleep(io, Io.Duration.fromSeconds(backoff_sec), .awake) catch break;
                    continue;
                };
                azure_msgs_received = az_res.messages_received;
                try out.print("Azure Queue poll: received={d} marked_drifted={d} deleted={d} errors={d}\n", .{
                    az_res.messages_received,
                    az_res.nodes_marked_drifted,
                    az_res.messages_deleted,
                    az_res.ingest_errors,
                });
                try out.flush();
                if (az_res.ingest_errors > 0) {
                    queue_ingest_errors += az_res.ingest_errors;
                    queue_ingest_err_label = "AzureQueueMessageIngestError";
                }
            }

            const now_sec = substate.executor.nowUnixSeconds(io);
            const run_drifted_only = cfg.drifted_only or
                (event_queue_enabled and !cfg.once and (now_sec - last_full_sweep_sec) < cfg.interval_sec);
            if (!run_drifted_only) last_full_sweep_sec = now_sec;

            const sweep = substate.observer.runObserveSweep(alloc, io, store, &providers, .{
                .drifted_only = run_drifted_only,
                .singleflight = &singleflight,
                .observer_id = obs_id,
                .heartbeat_ttl_sec = if (queue_ingest_errors > 0) 0 else heartbeat_ttl_sec,
                .sqs_enabled = event_queue_enabled,
            }) catch |err| {
                const err_now = substate.executor.nowUnixSeconds(io);
                health_state.recordFailure(err_now, @errorName(err));
                if (cfg.health_file) |hpath| {
                    health_state.writeHealthFile(alloc, io, hpath, err_now) catch {};
                }
                store.recordObserverHeartbeat(obs_id, "error", event_queue_enabled, 0, 0, 0) catch |hb_err| {
                    std.log.err("failed to invalidate observer heartbeat ({s}) after sweep error: {s}", .{ obs_id, @errorName(hb_err) });
                };
                if (cfg.metrics_out) |mpath| {
                    const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - sweep_start_ns, 1_000_000));
                    substate.metrics.writeMetrics(alloc, io, mpath, .{
                        .timestamp = err_now,
                        .command = "observe",
                        .run_id = obs_id,
                        .outcome = "error",
                        .error_name = @errorName(err),
                        .duration_ms = dur_ms,
                    }) catch {};
                }
                try out.print("Observe sweep error: {s} (health=unhealthy)\n", .{@errorName(err)});
                try out.flush();
                if (cfg.once) return err;
                const backoff_sec = @max(@min(cfg.interval_sec, 10), 1);
                Io.sleep(io, Io.Duration.fromSeconds(backoff_sec), .awake) catch break;
                continue;
            };

            const done_now = substate.executor.nowUnixSeconds(io);
            if (sweep.errors > 0) {
                health_state.recordPartialObserveErrors(done_now, sweep.polled, sweep.drifted, sweep.errors);
            } else if (queue_ingest_errors > 0) {
                health_state.recordFailure(done_now, queue_ingest_err_label);
                store.recordObserverHeartbeat(obs_id, "error", event_queue_enabled, 0, 0, 0) catch |hb_err| {
                    std.log.err("failed to invalidate observer heartbeat ({s}) after queue ingest errors: {s}", .{ obs_id, @errorName(hb_err) });
                };
            } else {
                health_state.recordSuccess(done_now, sweep.polled, sweep.drifted);
            }
            if (cfg.health_file) |hpath| {
                health_state.writeHealthFile(alloc, io, hpath, done_now) catch {};
            }

            if (cfg.metrics_out) |mpath| {
                const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - sweep_start_ns, 1_000_000));
                const had_cycle_err = sweep.errors > 0 or queue_ingest_errors > 0;
                substate.metrics.writeMetrics(alloc, io, mpath, .{
                    .timestamp = done_now,
                    .command = "observe",
                    .run_id = obs_id,
                    .outcome = if (had_cycle_err) "error" else "success",
                    .error_name = if (sweep.errors > 0) "ObserveResourceReadErrors" else if (queue_ingest_errors > 0) queue_ingest_err_label else "",
                    .duration_ms = dur_ms,
                    .nodes_total = sweep.polled,
                    .drifted = sweep.drifted,
                    .refreshed = sweep.polled,
                }) catch {};
            }
            if (sweep.errors > 0) {
                try out.print("Observe sweep: polled={d} clean={d} drifted={d} errors={d} (health=unhealthy)\n", .{
                    sweep.polled,
                    sweep.clean,
                    sweep.drifted,
                    sweep.errors,
                });
            } else if (sweep.coalesced > 0) {
                try out.print("Observe sweep: polled={d} clean={d} drifted={d} coalesced={d}\n", .{
                    sweep.polled,
                    sweep.clean,
                    sweep.drifted,
                    sweep.coalesced,
                });
            } else {
                try out.print("Observe sweep: polled={d} clean={d} drifted={d}\n", .{
                    sweep.polled,
                    sweep.clean,
                    sweep.drifted,
                });
            }

            var reconcile_had_errors = false;
            if (cfg.reconcile_enabled and sweep.errors == 0 and !substate.executor.shutdown_requested.load(.acquire)) {
                const rec = substate.reconciler.reconcileDriftedNodes(alloc, io, store, &providers, &flap_tracker, .{
                    .allow_create = cfg.reconcile_allow_create,
                    .allow_replace = false,
                    .allowed_prefixes = cfg.reconcile_prefixes.items,
                    .allowed_types = cfg.reconcile_types.items,
                    .max_per_sweep = cfg.reconcile_max_per_sweep,
                    .max_attempts_per_window = cfg.reconcile_max_attempts,
                    .cooldown_sec = cfg.reconcile_cooldown_sec,
                    .lease_ttl_sec = cfg.lease_ttl,
                    .observer_id = obs_id,
                }) catch |err| blk: {
                    const rec_err_now = substate.executor.nowUnixSeconds(io);
                    health_state.recordFailure(rec_err_now, @errorName(err));
                    if (cfg.health_file) |hpath| {
                        health_state.writeHealthFile(alloc, io, hpath, rec_err_now) catch {};
                    }
                    store.recordObserverHeartbeat(obs_id, "error", event_queue_enabled, 0, 0, 0) catch |hb_err| {
                        std.log.err("failed to invalidate observer heartbeat ({s}) after reconcile error: {s}", .{ obs_id, @errorName(hb_err) });
                    };
                    try out.print("Observe reconcile error: {s} (health=unhealthy)\n", .{@errorName(err)});
                    reconcile_had_errors = true;
                    break :blk substate.reconciler.ReconcileSummary{ .errors = 1 };
                };
                if (!reconcile_had_errors) {
                    const rec_now = substate.executor.nowUnixSeconds(io);
                    const total_quarantined = @max(rec.quarantined, flap_tracker.quarantinedCount(rec_now));
                    health_state.recordReconcile(rec_now, rec.remediated, rec.blocked_unsafe, total_quarantined, rec.errors);
                    if (cfg.health_file) |hpath| {
                        health_state.writeHealthFile(alloc, io, hpath, rec_now) catch {};
                    }
                    if (rec.errors > 0) {
                        reconcile_had_errors = true;
                        store.recordObserverHeartbeat(obs_id, "error", event_queue_enabled, 0, 0, 0) catch |hb_err| {
                            std.log.err("failed to invalidate observer heartbeat ({s}) after partial reconcile errors: {s}", .{ obs_id, @errorName(hb_err) });
                        };
                    }
                    try out.print(
                        "Observe reconcile: remediated={d} (updated={d} created={d}) clean={d} blocked={d} quarantined={d} paused={d} locked={d} errors={d}\n",
                        .{
                            rec.remediated,
                            rec.updated,
                            rec.created,
                            rec.already_clean,
                            rec.blocked_unsafe,
                            total_quarantined,
                            rec.paused_skipped,
                            rec.locked_skipped,
                            rec.errors,
                        },
                    );
                }
            }

            try out.flush();
            if (cfg.once) {
                if (sweep.errors > 0 or reconcile_had_errors or queue_ingest_errors > 0) return error.ObserverUnhealthy;
                break;
            }
            if (substate.executor.shutdown_requested.load(.acquire)) break;
            if (cfg.sqs_queue_url == null) {
                if (cfg.azure_queue_name != null) {
                    // Azure Storage Queue `message get` returns immediately (no server-side long poll).
                    // Drain immediately on bursts; pause `--wait-sec` (bounded by `--interval`) when empty.
                    if (azure_msgs_received == 0) {
                        const wait_i64: i64 = @intCast(cfg.wait_sec);
                        const sleep_sec = @max(@min(wait_i64, cfg.interval_sec), 1);
                        Io.sleep(io, Io.Duration.fromSeconds(sleep_sec), .awake) catch break;
                    }
                } else {
                    Io.sleep(io, Io.Duration.fromSeconds(cfg.interval_sec), .awake) catch break;
                }
            }
        }

        if (substate.executor.shutdown_requested.load(.acquire)) {
            const drain_now = substate.executor.nowUnixSeconds(io);
            health_state.setDraining();
            if (cfg.health_file) |hpath| {
                health_state.writeHealthFile(alloc, io, hpath, drain_now) catch {};
            }
            store.recordObserverHeartbeat(obs_id, "draining", event_queue_enabled, 0, 0, 0) catch |hb_err| {
                std.log.err("failed to mark observer heartbeat draining ({s}): {s}", .{ obs_id, @errorName(hb_err) });
            };
        }
        return;
    }

    if (maybe_ir == null) {
        try out.print("Error: command '{s}' requires a Graph IR JSON file.\n", .{cmd});
        return error.MissingArgument;
    }
    const graph_ir = &maybe_ir.?;

    if (std.mem.eql(u8, cmd, "output")) {
        const stored_nodes = try store.listNodes(alloc);
        var eval_states: std.StringHashMapUnmanaged([]const u8) = .{};
        for (stored_nodes) |n| {
            if (n.live_state_json) |ls| {
                try eval_states.put(alloc, n.node_id, ls);
            }
        }
        const filter_name: ?[]const u8 = if (cfg.positionals.items.len >= 2) cfg.positionals.items[1] else null;
        if (filter_name) |want| {
            for (graph_ir.outputs) |o| {
                if (!std.mem.eql(u8, o.name, want)) continue;
                const resolved = try substate.hcl_runtime.resolveConfigFull(alloc, o.value_json, &eval_states, &providers);
                if (cfg.json_output) {
                    try out.print("{s}\n", .{resolved});
                } else if (o.sensitive) {
                    try out.writeAll("(sensitive value)\n");
                } else {
                    try out.print("{s}\n", .{resolved});
                }
                return;
            }
            try out.print("Output not found: {s}\n", .{want});
            return error.OutputNotFound;
        }
        if (cfg.json_output) {
            try out.writeByte('{');
            for (graph_ir.outputs, 0..) |o, idx| {
                if (idx > 0) try out.writeByte(',');
                const resolved = try substate.hcl_runtime.resolveConfigFull(alloc, o.value_json, &eval_states, &providers);
                const name_s = try substate.graph_ir.stringifyValue(alloc, .{ .string = o.name });
                try out.print("{s}:{{\"sensitive\":{},\"value\":{s}}}", .{ name_s, o.sensitive, resolved });
            }
            try out.writeAll("}\n");
        } else if (graph_ir.outputs.len == 0) {
            try out.writeAll("No outputs defined.\n");
        } else {
            for (graph_ir.outputs) |o| {
                if (o.sensitive) {
                    try out.print("{s} = (sensitive value)\n", .{o.name});
                } else {
                    const resolved = try substate.hcl_runtime.resolveConfigFull(alloc, o.value_json, &eval_states, &providers);
                    try out.print("{s} = {s}\n", .{ o.name, resolved });
                }
            }
        }
        return;
    }

    const policy = substate.planner.BlastRadiusPolicy{
        .max_accounts = cfg.max_accounts,
        .max_mutations = cfg.max_mutations,
        .max_deletes = cfg.max_deletes,
        .max_replaces = cfg.max_replaces,
        .max_delete_ratio_pct = cfg.max_delete_ratio_pct,
        .protected_types = cfg.protected_types.items,
        .allowed_prefixes = cfg.allowed_prefixes.items,
        .shadow_mode = cfg.shadow_mode,
    };

    if (std.mem.eql(u8, cmd, "plan") or std.mem.eql(u8, cmd, "refresh")) {
        const start_ns = Io.Clock.real.now(io).nanoseconds;
        var plan = substate.planner.planGraph(alloc, io, store, &providers, graph_ir, .{
            .shadow_mode = cfg.shadow_mode,
            .force_refresh = cfg.force_refresh or std.mem.eql(u8, cmd, "refresh"),
            .refresh_mode = if (std.mem.eql(u8, cmd, "refresh")) .always else cfg.refresh_mode,
            .max_age_sec = cfg.max_age_sec,
            .max_age_explicit = cfg.max_age_explicit,
            .dep_max_age_sec = cfg.dep_max_age_sec,
            .data_refresh = cfg.data_refresh,
            .targets = cfg.targets.items,
            .replace_targets = cfg.replace_targets.items,
            .parallelism = cfg.parallelism,
            .policy = policy,
        }) catch |err| {
            if (cfg.metrics_out) |mpath| {
                const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
                substate.metrics.writeMetrics(alloc, io, mpath, .{
                    .timestamp = substate.executor.nowUnixSeconds(io),
                    .command = cmd,
                    .run_id = cfg.run_id orelse "",
                    .outcome = "error",
                    .error_name = @errorName(err),
                    .duration_ms = dur_ms,
                }) catch {};
            }
            return err;
        };
        defer plan.deinit();
        try printPlan(alloc, out, &plan, cfg.shadow_mode);
        plan.enforcePolicy(policy) catch |err| {
            if (cfg.metrics_out) |mpath| {
                const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
                substate.metrics.writeMetrics(alloc, io, mpath, .{
                    .timestamp = substate.executor.nowUnixSeconds(io),
                    .command = cmd,
                    .run_id = cfg.run_id orelse "",
                    .outcome = "error",
                    .error_name = @errorName(err),
                    .duration_ms = dur_ms,
                    .nodes_total = plan.items.len,
                    .mutations_total = plan.mutationCount(),
                    .drifted = plan.driftCount(),
                    .refreshed = plan.refreshed_count,
                }) catch {};
            }
            return err;
        };
        if (cfg.plan_out) |receipt_path| {
            const digest = try plan.writePlanReceipt(alloc, io, receipt_path);
            try out.print("Plan receipt written to {s} (sha256={s})\n", .{ receipt_path, digest });
        }
        if (cfg.metrics_out) |mpath| {
            const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
            try substate.metrics.writeMetrics(alloc, io, mpath, .{
                .timestamp = substate.executor.nowUnixSeconds(io),
                .command = cmd,
                .run_id = cfg.run_id orelse "",
                .outcome = "success",
                .duration_ms = dur_ms,
                .nodes_total = plan.items.len,
                .mutations_total = plan.mutationCount(),
                .drifted = plan.driftCount(),
                .refreshed = plan.refreshed_count,
            });
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "apply") or std.mem.eql(u8, cmd, "destroy")) {
        const start_ns = Io.Clock.real.now(io).nanoseconds;
        const is_destroy = std.mem.eql(u8, cmd, "destroy");
        const run_id = cfg.run_id orelse try std.fmt.allocPrint(alloc, "run-{d}", .{start_ns});

        const reconciled_pre = substate.executor.reconcileInFlight(alloc, io, store, &providers) catch |err| {
            if (cfg.metrics_out) |mpath| {
                const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
                substate.metrics.writeMetrics(alloc, io, mpath, .{
                    .timestamp = substate.executor.nowUnixSeconds(io),
                    .command = cmd,
                    .run_id = run_id,
                    .outcome = "error",
                    .error_name = @errorName(err),
                    .duration_ms = dur_ms,
                }) catch {};
            }
            return err;
        };

        var plan = substate.planner.planGraph(alloc, io, store, &providers, graph_ir, .{
            .shadow_mode = cfg.shadow_mode,
            .force_refresh = cfg.force_refresh,
            .refresh_mode = cfg.refresh_mode,
            .max_age_sec = cfg.max_age_sec,
            .max_age_explicit = cfg.max_age_explicit,
            .dep_max_age_sec = cfg.dep_max_age_sec,
            .data_refresh = cfg.data_refresh,
            .targets = cfg.targets.items,
            .replace_targets = cfg.replace_targets.items,
            .parallelism = cfg.parallelism,
            .destroy_all = is_destroy,
            .policy = policy,
        }) catch |err| {
            if (cfg.metrics_out) |mpath| {
                const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
                substate.metrics.writeMetrics(alloc, io, mpath, .{
                    .timestamp = substate.executor.nowUnixSeconds(io),
                    .command = cmd,
                    .run_id = run_id,
                    .outcome = "error",
                    .error_name = @errorName(err),
                    .duration_ms = dur_ms,
                    .reconciled = reconciled_pre,
                }) catch {};
            }
            return err;
        };
        defer plan.deinit();

        if (cfg.plan_in) |receipt_path| {
            plan.verifyPlanReceipt(alloc, io, receipt_path) catch |err| {
                if (cfg.metrics_out) |mpath| {
                    const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
                    substate.metrics.writeMetrics(alloc, io, mpath, .{
                        .timestamp = substate.executor.nowUnixSeconds(io),
                        .command = cmd,
                        .run_id = run_id,
                        .outcome = "error",
                        .error_name = @errorName(err),
                        .duration_ms = dur_ms,
                        .nodes_total = plan.items.len,
                        .mutations_total = plan.mutationCount(),
                        .reconciled = reconciled_pre,
                    }) catch {};
                }
                return err;
            };
        }

        const chaos_kill = if (init.environ_map.get("SUBSTATE_CHAOS_KILL_AFTER_APPLY")) |v|
            std.mem.eql(u8, v, "1")
        else
            false;
        const idem_fp = substate.resilience.computeRequestFingerprint(cmd, raw_ir_bytes, cfg.rollout_mode.toString());
        const chaos_enabled = cfg.chaos_rpc_fail_rate > 0 or cfg.chaos_crash_rate > 0 or cfg.chaos_latency_ms > 0;
        const summary = substate.executor.applyPlan(alloc, io, store, &providers, graph_ir, &plan, .{
            .run_id = run_id,
            .lease_ttl_sec = cfg.lease_ttl,
            .policy = policy,
            .idempotency_key = cfg.idempotency_key,
            .idempotency_fingerprint = if (cfg.idempotency_key != null) &idem_fp else null,
            .idempotency_ttl_sec = cfg.idempotency_ttl,
            .rollout = .{
                .mode = cfg.rollout_mode,
                .canary_count = cfg.canary_count,
            },
            .chaos = .{
                .enabled = chaos_enabled,
                .seed = cfg.chaos_seed,
                .rpc_fail_rate_pct = cfg.chaos_rpc_fail_rate,
                .crash_rate_pct = cfg.chaos_crash_rate,
                .max_latency_ms = cfg.chaos_latency_ms,
                .max_retries = cfg.max_retries,
            },
            .chaos_kill_after_apply = chaos_kill,
        }) catch |err| {
            if (err == error.SubgraphLocked) {
                const lock_now = substate.executor.nowUnixSeconds(io);
                if (store.listActiveLeases(alloc, lock_now)) |leases| {
                    if (leases.len > 0) {
                        out.print("Subgraph locked by active lease(s) (inspect with `substate locks`):\n", .{}) catch {};
                        for (leases) |l| {
                            const rem: i64 = @max(l.expires_at - lock_now, 0);
                            out.print("  run={s}  fence={d}  expires_in={d}s  node={s}\n", .{ l.run_id, l.fencing_token, rem, l.node_id }) catch {};
                        }
                    }
                } else |_| {}
            }
            if (cfg.metrics_out) |mpath| {
                const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
                substate.metrics.writeMetrics(alloc, io, mpath, .{
                    .timestamp = substate.executor.nowUnixSeconds(io),
                    .command = cmd,
                    .run_id = run_id,
                    .outcome = "error",
                    .error_name = @errorName(err),
                    .duration_ms = dur_ms,
                    .nodes_total = plan.items.len,
                    .mutations_total = plan.mutationCount(),
                    .drifted = plan.driftCount(),
                    .refreshed = plan.refreshed_count,
                    .reconciled = reconciled_pre,
                }) catch {};
            }
            return err;
        };

        if (cfg.metrics_out) |mpath| {
            const dur_ms: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds - start_ns, 1_000_000));
            try substate.metrics.writeMetrics(alloc, io, mpath, .{
                .timestamp = substate.executor.nowUnixSeconds(io),
                .command = cmd,
                .run_id = run_id,
                .outcome = "success",
                .duration_ms = dur_ms,
                .nodes_total = plan.items.len,
                .mutations_total = summary.created + summary.updated + summary.replaced + summary.deleted,
                .created = summary.created,
                .updated = summary.updated,
                .replaced = summary.replaced,
                .deleted = summary.deleted,
                .noop = summary.noop,
                .drifted = plan.driftCount(),
                .refreshed = plan.refreshed_count,
                .reconciled = reconciled_pre + summary.reconciled,
                .replayed = summary.replayed,
                .waves_completed = summary.waves_completed,
                .waves_total = summary.waves_total,
                .chaos_retries = summary.chaos.retries_performed,
            });
        }

        if (summary.replayed) {
            try out.print("Apply complete [IDEMPOTENT REPLAY] (fence={d}): reconciled={d} created={d} updated={d} replaced={d} deleted={d} noop={d}\n", .{
                summary.fencing_token,
                summary.reconciled,
                summary.created,
                summary.updated,
                summary.replaced,
                summary.deleted,
                summary.noop,
            });
        } else {
            try out.print("Apply complete (fence={d}): reconciled={d} created={d} updated={d} replaced={d} deleted={d} noop={d}\n", .{
                summary.fencing_token,
                reconciled_pre + summary.reconciled,
                summary.created,
                summary.updated,
                summary.replaced,
                summary.deleted,
                summary.noop,
            });
            if (summary.waves_total > 1) {
                try out.print("  Rollout ({s}): waves_completed={d}/{d}\n", .{
                    cfg.rollout_mode.toString(),
                    summary.waves_completed,
                    summary.waves_total,
                });
            }
            if (chaos_enabled) {
                try out.print("  Chaos Monkey (seed={d}): injected_rpc_failures={d} retries={d} backoff_ms={d}\n", .{
                    cfg.chaos_seed,
                    summary.chaos.injected_rpc_failures,
                    summary.chaos.retries_performed,
                    summary.chaos.total_backoff_ms,
                });
            }
        }
        return;
    }

    try out.print("Unknown command: {s}\n\n{s}", .{ cmd, usage_text });
    return error.UnknownCommand;
}

fn openStore(alloc: Allocator, io: Io, db: []const u8) !substate.graph_store.GraphStore {
    const trimmed = std.mem.trim(u8, db, " \t\r\n");
    if (std.mem.startsWith(u8, trimmed, "postgres://") or std.mem.startsWith(u8, trimmed, "postgresql://")) {
        const pg = try substate.postgres_store.PostgresStore.init(alloc, io, trimmed);
        return pg.graphStore();
    }
    const sqlite = try substate.sqlite_store.SqliteStore.open(alloc, io, trimmed);
    return sqlite.graphStore();
}

fn printPlan(alloc: Allocator, out: anytype, plan: *const substate.planner.GraphPlan, shadow_mode: bool) !void {
    const eval_ms = @divTrunc(plan.local_eval_ns, 1_000_000);
    const mode_label: []const u8 = if (shadow_mode)
        "shadow-readonly"
    else if (plan.refresh_mode == .deps)
        "deps-refresh"
    else if (plan.fast_path_enabled)
        (if (plan.observer_active) "fast-path, observer active" else "fast-path, --no-refresh")
    else
        (if (plan.observer_active) "full-refresh, --refresh" else "full-refresh, no active observer");
    if (plan.dep_refreshed_count > 0) {
        try out.print("Plan ({s}): {d} nodes, {d} mutations, {d} drifted, {d} refreshed ({d} upstream deps) ({d}ms)\n", .{
            mode_label,
            plan.items.len,
            plan.mutationCount(),
            plan.driftCount(),
            plan.refreshed_count,
            plan.dep_refreshed_count,
            eval_ms,
        });
    } else {
        try out.print("Plan ({s}): {d} nodes, {d} mutations, {d} drifted, {d} refreshed ({d}ms)\n", .{
            mode_label,
            plan.items.len,
            plan.mutationCount(),
            plan.driftCount(),
            plan.refreshed_count,
            eval_ms,
        });
    }
    if (plan.check_warnings > 0) {
        try out.print("  [WARN] {d} check assertion(s) failed\n", .{plan.check_warnings});
    }
    for (plan.items) |*item| {
        if (item.action == .NOOP and !item.drifted and !item.imported) continue;
        const data_tag: []const u8 = if (item.kind == .data) switch (item.data_status) {
            .changed => " [re-read: CHANGED]",
            .unchanged => " [re-read: unchanged]",
            .deferred => " [DEFERRED until apply]",
            .cached => " [cached]",
            .none => "",
        } else if (item.imported) " [IMPORTED]" else "";
        const unknown_tag: []const u8 = if (item.kind == .resource and item.action.isMutation() and
            item.resolved_config_json != null and substate.graph_ir.containsUnknown(alloc, item.resolved_config_json.?))
            " (known after apply)"
        else
            "";
        try out.print("  {s: <9} {s} ({s}, acct={s}, region={s}){s}{s}{s}\n", .{
            item.action.toString(),
            item.node_id,
            item.type_name,
            item.account_id,
            item.region,
            if (item.drifted) " [DRIFTED]" else "",
            data_tag,
            unknown_tag,
        });
        if (item.action.isMutation()) {
            const diff_text = try substate.planner.formatNodeDiff(alloc, item);
            defer alloc.free(diff_text);
            if (diff_text.len > 0) {
                try out.writeAll(diff_text);
            }
        }
    }
}

/// Loads Graph IR v1 JSON transparently from HCL2, `.pkl`, or raw `.ir.json`.
/// For HCL2 directories, automatically supports two-phase data-backed `count`/`for_each`/`locals`:
/// Pass 1 injects cached `data.*` states from `GraphStore` (0 provider calls when warm);
/// if `needs_data` is non-empty, resolves those exact `data` sources via `ProviderManager`
/// and runs Pass 2 to expand the full graph.
fn loadRawGraphIRWithStore(
    alloc: Allocator,
    io: Io,
    target_path: []const u8,
    cfg: *const CliConfig,
    env_map: *const std.process.Environ.Map,
    store: substate.graph_store.GraphStore,
    shim_client: *substate.shim.Client,
) ![]u8 {
    var hcl_dir_opt: ?[]const u8 = null;
    if (Io.Dir.cwd().openDir(io, target_path, .{})) |dir| {
        dir.close(io);
        hcl_dir_opt = target_path;
    } else |_| {
        if (std.mem.endsWith(u8, target_path, ".tf")) {
            hcl_dir_opt = std.fs.path.dirname(target_path) orelse ".";
        }
    }

    if (hcl_dir_opt) |hcl_dir| {
        // Seed data_states map from cached GraphStore `data.*` nodes when available.
        var data_states: std.StringHashMapUnmanaged([]const u8) = .{};
        defer {
            var it = data_states.iterator();
            while (it.next()) |e| {
                alloc.free(e.key_ptr.*);
                alloc.free(e.value_ptr.*);
            }
            data_states.deinit(alloc);
        }

        if (store.listNodes(alloc)) |stored_nodes| {
            defer {
                for (stored_nodes) |*n| n.deinit(alloc);
                alloc.free(stored_nodes);
            }
            for (stored_nodes) |n| {
                if (n.live_state_json) |ls| {
                    if (std.mem.startsWith(u8, n.node_id, "data.") or std.mem.indexOf(u8, n.node_id, ".data.") != null) {
                        try data_states.put(alloc, try alloc.dupe(u8, n.node_id), try alloc.dupe(u8, ls));
                    }
                }
            }
        } else |_| {}

        const tmp_path = try std.fmt.allocPrint(alloc, "/tmp/substate-data-states-{d}.json", .{Io.Clock.real.now(io).nanoseconds});
        defer {
            Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
            alloc.free(tmp_path);
        }

        var pass1_file: ?[]const u8 = null;
        if (data_states.count() > 0) {
            try writeDataStatesFile(alloc, io, tmp_path, &data_states);
            pass1_file = tmp_path;
        }

        const pass1_bytes = try compileHclDirToIR(alloc, io, hcl_dir, cfg, env_map, pass1_file);
        var pass1_ir = substate.graph_ir.parseGraphIR(alloc, pass1_bytes) catch return pass1_bytes;
        defer pass1_ir.deinit();

        if (pass1_ir.needs_data.len == 0) {
            return pass1_bytes;
        }

        // Two-phase data-backed expansion: resolve missing `data.*` nodes via ProviderManager
        // and recompile Pass 2 with concrete data values!
        var temp_pm = substate.planner.ProviderManager.init(alloc, io, shim_client, &pass1_ir, cfg.provider_bin);
        defer temp_pm.deinit();

        for (pass1_ir.needs_data) |dnid| {
            if (data_states.contains(dnid)) continue;
            const dspec = pass1_ir.findNode(dnid) orelse continue;
            _ = try temp_pm.ensureOpen(dspec.provider_key);
            const rcfg = try substate.graph_ir.resolveConfigRefs(alloc, dspec.config_json, &data_states);
            defer alloc.free(rcfg);
            var dres = try shim_client.dataRead(.{
                .provider_key = dspec.provider_key,
                .type_name = dspec.type_name,
                .config_json = rcfg,
            });
            defer dres.deinit();
            if (dres.has_error_diag) return error.ProviderDiagnosticError;
            try data_states.put(alloc, try alloc.dupe(u8, dnid), try alloc.dupe(u8, dres.state_json));
        }

        alloc.free(pass1_bytes);
        try writeDataStatesFile(alloc, io, tmp_path, &data_states);
        return compileHclDirToIR(alloc, io, hcl_dir, cfg, env_map, tmp_path);
    }

    if (std.mem.endsWith(u8, target_path, ".pkl")) {
        const pkl_bin = env_map.get("SUBSTATE_PKL_BIN") orelse "pkl";
        return runCommandCaptureStdout(alloc, io, &.{ pkl_bin, "eval", target_path });
    }

    return try Io.Dir.cwd().readFileAlloc(io, target_path, alloc, .limited(64 * 1024 * 1024));
}

fn writeDataStatesFile(
    alloc: Allocator,
    io: Io,
    path: []const u8,
    data_states: *const std.StringHashMapUnmanaged([]const u8),
) !void {
    var buf: std.Io.Writer.Allocating = .init(alloc);
    defer buf.deinit();
    const w = &buf.writer;
    try w.writeByte('{');
    var first = true;
    var it = data_states.iterator();
    while (it.next()) |entry| {
        if (!first) try w.writeByte(',');
        first = false;
        try substate.shim.writeJsonString(w, entry.key_ptr.*);
        try w.writeByte(':');
        try w.writeAll(entry.value_ptr.*);
    }
    try w.writeByte('}');
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = buf.written() });
}

fn compileHclDirToIR(
    alloc: Allocator,
    io: Io,
    hcl_dir: []const u8,
    cfg: *const CliConfig,
    env_map: *const std.process.Environ.Map,
    data_states_file: ?[]const u8,
) ![]u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);

    if (env_map.get("SUBSTATE_HCL_COMPILER")) |custom_compiler| {
        if (custom_compiler.len > 0) {
            const provider_bin = cfg.provider_bin orelse try substate.opentofu.fetchProviderBinary(
                alloc,
                io,
                substate.opentofu.DEFAULT_AWS_NAMESPACE,
                substate.opentofu.DEFAULT_AWS_TYPE,
                substate.opentofu.DEFAULT_AWS_VERSION,
            );
            if (std.mem.endsWith(u8, custom_compiler, ".py")) {
                try argv.appendSlice(alloc, &.{ "python3", custom_compiler });
            } else {
                try argv.append(alloc, custom_compiler);
            }
            try argv.appendSlice(alloc, &.{
                hcl_dir,
                "--provider",
                provider_bin,
                "--account",
                cfg.account_id,
                "--region",
                cfg.region,
            });
            if (env_map.get("AWS_ENDPOINT_URL")) |ep| {
                if (ep.len > 0) try argv.append(alloc, "--s3-path-style");
            }
            return runCommandCaptureStdout(alloc, io, argv.items);
        }
    }

    // Default: built-in native Go HCL2 compiler inside `tfshim` (zero `tofu`/Python dependency,
    // supports arbitrary & mixed providers via `required_providers` and `provider` blocks).
    try argv.appendSlice(alloc, &.{
        cfg.tfshim_bin,
        "--compile-hcl",
        hcl_dir,
        "--account",
        cfg.account_id,
        "--region",
        cfg.region,
    });
    if (cfg.provider_bin) |pb| {
        try argv.appendSlice(alloc, &.{ "--provider", pb });
    }
    for (cfg.provider_maps.items) |pm| {
        try argv.appendSlice(alloc, &.{ "--provider-map", pm });
    }
    for (cfg.hcl_vars.items) |kv| {
        try argv.appendSlice(alloc, &.{ "--var", kv });
    }
    for (cfg.hcl_var_files.items) |vf| {
        try argv.appendSlice(alloc, &.{ "--var-file", vf });
    }
    if (data_states_file) |dsf| {
        try argv.appendSlice(alloc, &.{ "--data-states", dsf });
    }
    if (env_map.get("AWS_ENDPOINT_URL")) |ep| {
        if (ep.len > 0) try argv.append(alloc, "--s3-path-style");
    }

    return runCommandCaptureStdout(alloc, io, argv.items);
}

fn runCommandCaptureStdout(alloc: Allocator, io: Io, argv: []const []const u8) ![]u8 {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    var waited = false;
    errdefer if (!waited) child.kill(io);

    var buf_out: std.ArrayList(u8) = .empty;
    errdefer buf_out.deinit(alloc);

    if (child.stdout) |stdout_file| {
        var tmp: [8192]u8 = undefined;
        while (true) {
            var slices = [_][]u8{&tmp};
            const n = stdout_file.readStreaming(io, &slices) catch break;
            if (n == 0) break;
            if (buf_out.items.len + n > 64 * 1024 * 1024) return error.StreamTooLong;
            try buf_out.appendSlice(alloc, tmp[0..n]);
        }
        stdout_file.close(io);
        child.stdout = null;
    }

    waited = true;
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return error.FrontendCompileFailed,
        else => return error.FrontendCompileFailed,
    }
    return try buf_out.toOwnedSlice(alloc);
}
