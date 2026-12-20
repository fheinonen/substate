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
    \\  plan <ir.json>                 Compute topological DAG plan (supports --shadow, --refresh)
    \\  apply <ir.json>                Reconcile IN_FLIGHT, lock dirty subgraph, and apply DAG plan
    \\  destroy <ir.json>              Destroy all tracked resources in reverse DAG order
    \\  refresh <ir.json>              Force-refresh live state from providers
    \\  reconcile [ir.json]            Reconcile expired IN_FLIGHT WAL intents via resource.read
    \\  import-tfstate <f1.tfstate>... Import one or more .tfstate v4 JSON files into unified graph
    \\  observe [ir.json]              Run continuous/one-shot drift observer sweep
    \\  ingest-event <event.json>      Mark nodes DRIFTED from an EventBridge/CloudTrail JSON event
    \\  provider fetch [ns/type] [ver] Fetch & verify provider binary from OpenTofu Registry
    \\  schema export-pkl <bin>        Generate strongly-typed Pkl classes from provider schema
    \\  slo status                     Evaluate Google SRE rolling-window SLO & error budget
    \\  migrate backfill --from A --to B   Online zero-downtime backfill from GraphStore A to B
    \\  migrate verify --from A --to B     Verify bit-for-bit SHA-256 node & edge parity between A and B
    \\  status                         Print nodes and status summary from the GraphStore
    \\
    \\Global Options:
    \\  --db <dsn[,dsn2,...]>          GraphStore: SQLite path, postgres:// URL, or comma-separated shards
    \\  --db-shadow <dsn>              Discord-style live dual-write + shadow-read verification target store
    \\  --from <dsn> / --to <dsn>      Source & destination DSNs for `substate migrate backfill|verify`
    \\  --tfshim <path>                Path to tfshim binary (default: $SUBSTATE_TFSHIM_BIN or zig-out/bin/tfshim)
    \\  --tfshim-socket <path>         Connect to warm `tfshim --listen` Unix socket (default: $SUBSTATE_TFSHIM_SOCKET)
    \\  --provider <path>              Default provider binary (default: $SUBSTATE_PROVIDER_BIN)
    \\  --shadow                       Strict read-only shadow mode (never acquires locks or mutates)
    \\  --refresh                      Force refresh all nodes during plan
    \\  --max-age <sec>                Staleness fail-safe: auto-refresh clean nodes older than <sec> (0 = disabled)
    \\  --account <id>                 AWS account ID for import-tfstate (default: 111122223333)
    \\  --region <region>              Default AWS region (default: eu-north-1)
    \\  --prefix <str>                 Node ID prefix for import-tfstate
    \\  --max-accounts <n>             Blast-radius guardrail: max AWS accounts per apply (0 = unlimited)
    \\  --max-mutations <n>            Blast-radius guardrail: max total mutations per run (0 = unlimited)
    \\  --max-deletes <n>              Blast-radius guardrail: max DELETE mutations (0 = forbid all deletes)
    \\  --max-replaces <n>             Blast-radius guardrail: max REPLACE mutations (0 = forbid all replaces)
    \\  --max-delete-ratio <0..100>    Cloudflare guardrail: max % of tracked fleet deleted/replaced per run
    \\  --protect <type>               Block DELETE/REPLACE for this resource type (repeatable)
    \\  --allow-prefix <str>           Restrict mutating nodes to ID prefix (repeatable; RBAC ownership boundary)
    \\  --plan-out <path>              Write deterministic SHA-256 plan receipt JSON on `plan`
    \\  --plan-in <path>               Verify SHA-256 plan receipt before mutating on `apply` / `destroy`
    \\  --idempotency-key <key>        Stripe-style idempotency key (replays cached result; rejects altered IR)
    \\  --idempotency-ttl <sec>        Idempotency key retention TTL in seconds (default: 86400)
    \\  --rollout <mode>               Cloudflare staged rollout: all|canary|by-region|by-account|by-env
    \\  --canary-count <n>             Wave 0 canary node count for `--rollout canary` (default: 1)
    \\  --slo-target <pct>             Google SRE SLO target success % (default: 99.0)
    \\  --slo-window <sec>             Rolling SLO window in seconds (default: 604800 = 7d)
    \\  --enforce-error-budget         Freeze non-reliability changes when error budget is exhausted
    \\  --reliability-only             Allow only drifted-node remediation during an error-budget freeze
    \\  --chaos-seed <u64>             Netflix Chaos Monkey deterministic PRNG seed
    \\  --chaos-rpc-fail-rate <0..100> Inject retryable transient RPC failures at given % rate
    \\  --chaos-crash-rate <0..100>    Inject simulated mid-apply post-WAL crashes at given % rate
    \\  --chaos-latency-ms <ms>        Inject up to <ms> random RPC latency jitter
    \\  --max-retries <n>              Exponential-backoff retry attempts on transient RPC faults (default: 3)
    \\  --lease-ttl <sec>              Subgraph lease TTL in seconds (default: 30)
    \\  --run-id <id>                  Explicit run ID for lease/WAL tracking
    \\  --once                         Run one observer sweep and exit
    \\  --daemon                       Run continuous observer loop
    \\  --interval <sec>               Observer poll interval in seconds (default: 30)
    \\  --sqs-queue-url <url>          SQS queue URL for Option B EventBridge CloudTrail events
    \\  --aws-profile <name>           AWS CLI profile for SQS polling (default: $AWS_PROFILE)
    \\  --wait-sec <0..20>             SQS long-poll wait time in seconds (default: 20)
    \\  --drifted-only                 Only refresh DRIFTED/RECONCILE_NEEDED nodes during observe sweep
    \\  --resources <r1,r2,...>        Comma-separated resource types for `schema export-pkl`
    \\  --core-import <path>           Import path to Core.pkl for `schema export-pkl` (default: ../substate/Core.pkl)
    \\  --out <path>                   Output file path for `schema export-pkl` (default: stdout)
    \\
;

const CliConfig = struct {
    db: []const u8 = "substate.db",
    db_shadow: ?[]const u8 = null,
    from_dsn: ?[]const u8 = null,
    to_dsn: ?[]const u8 = null,
    tfshim_bin: []const u8 = "zig-out/bin/tfshim",
    tfshim_socket: ?[]const u8 = null,
    provider_bin: ?[]const u8 = null,
    shadow_mode: bool = false,
    force_refresh: bool = false,
    max_age_sec: i64 = 0,
    account_id: []const u8 = "111122223333",
    region: []const u8 = "eu-north-1",
    prefix: []const u8 = "",
    max_accounts: usize = 0,
    max_mutations: usize = 0,
    max_deletes: ?usize = null,
    max_replaces: ?usize = null,
    max_delete_ratio_pct: ?u8 = null,
    plan_out: ?[]const u8 = null,
    plan_in: ?[]const u8 = null,
    idempotency_key: ?[]const u8 = null,
    idempotency_ttl: i64 = 86400,
    rollout_mode: substate.resilience.RolloutMode = .all,
    canary_count: usize = 1,
    slo_target: f64 = 99.0,
    slo_window: i64 = 7 * 24 * 3600,
    enforce_error_budget: bool = false,
    reliability_only: bool = false,
    chaos_seed: u64 = 0xC4A0_5111_BEEF_CAFE,
    chaos_rpc_fail_rate: u8 = 0,
    chaos_crash_rate: u8 = 0,
    chaos_latency_ms: u32 = 0,
    max_retries: u8 = 3,
    lease_ttl: i64 = 30,
    run_id: ?[]const u8 = null,
    once: bool = true,
    interval_sec: i64 = 30,
    sqs_queue_url: ?[]const u8 = null,
    aws_profile: ?[]const u8 = null,
    wait_sec: u8 = 20,
    drifted_only: bool = false,
    resources_csv: ?[]const u8 = null,
    core_import: []const u8 = "../substate/Core.pkl",
    out_path: ?[]const u8 = null,
    protected_types: std.ArrayList([]const u8) = .empty,
    allowed_prefixes: std.ArrayList([]const u8) = .empty,
    positionals: std.ArrayList([]const u8) = .empty,
};

pub fn main(init: std.process.Init) !void {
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
    if (init.environ_map.get("SUBSTATE_DB_SHADOW")) |v| {
        if (v.len > 0) cfg.db_shadow = v;
    }
    if (init.environ_map.get("SUBSTATE_SQS_QUEUE_URL")) |v| cfg.sqs_queue_url = v;
    if (init.environ_map.get("AWS_PROFILE")) |v| cfg.aws_profile = v;
    if (init.environ_map.get("AWS_REGION")) |v| cfg.region = v;

    const cmd = args[1];
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db") and i + 1 < args.len) {
            i += 1;
            cfg.db = args[i];
        } else if (std.mem.eql(u8, arg, "--db-shadow") and i + 1 < args.len) {
            i += 1;
            cfg.db_shadow = args[i];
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
        } else if (std.mem.eql(u8, arg, "--max-age") and i + 1 < args.len) {
            i += 1;
            cfg.max_age_sec = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--account") and i + 1 < args.len) {
            i += 1;
            cfg.account_id = args[i];
        } else if (std.mem.eql(u8, arg, "--region") and i + 1 < args.len) {
            i += 1;
            cfg.region = args[i];
        } else if (std.mem.eql(u8, arg, "--prefix") and i + 1 < args.len) {
            i += 1;
            cfg.prefix = args[i];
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
        } else if (std.mem.eql(u8, arg, "--slo-target") and i + 1 < args.len) {
            i += 1;
            cfg.slo_target = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, arg, "--slo-window") and i + 1 < args.len) {
            i += 1;
            cfg.slo_window = try std.fmt.parseInt(i64, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--enforce-error-budget")) {
            cfg.enforce_error_budget = true;
        } else if (std.mem.eql(u8, arg, "--reliability-only")) {
            cfg.reliability_only = true;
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
        } else if (std.mem.eql(u8, arg, "--run-id") and i + 1 < args.len) {
            i += 1;
            cfg.run_id = args[i];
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
            var ns: []const u8 = substate.opentofu.DEFAULT_AWS_NAMESPACE;
            var ptype: []const u8 = substate.opentofu.DEFAULT_AWS_TYPE;
            var ver: []const u8 = substate.opentofu.DEFAULT_AWS_VERSION;
            if (cfg.positionals.items.len >= 2) {
                const spec = cfg.positionals.items[1];
                if (std.mem.indexOfScalar(u8, spec, '/')) |sl| {
                    ns = spec[0..sl];
                    ptype = spec[sl + 1 ..];
                } else {
                    ptype = spec;
                }
            }
            if (cfg.positionals.items.len >= 3) ver = cfg.positionals.items[2];
            const bin_path = try substate.opentofu.fetchProviderBinary(alloc, io, ns, ptype, ver);
            try out.print("{s}\n", .{bin_path});
            return;
        }
        try out.writeAll("Usage: substate provider fetch [namespace/type] [version]\n");
        return;
    }

    // Discord-style zero-downtime live migration commands (backfill & SHA-256 parity verify).
    if (std.mem.eql(u8, cmd, "migrate")) {
        if (cfg.positionals.items.len < 1 or cfg.from_dsn == null or cfg.to_dsn == null) {
            try out.writeAll("Usage: substate migrate <backfill|verify> --from <src-dsn> --to <dst-dsn>\n");
            return error.MissingArgument;
        }
        const subcmd = cfg.positionals.items[0];
        const src_store = try openStore(alloc, io, cfg.from_dsn.?);
        defer src_store.deinit();
        const dst_store = try openStore(alloc, io, cfg.to_dsn.?);
        defer dst_store.deinit();

        if (std.mem.eql(u8, subcmd, "backfill")) {
            const rep = try substate.dual_write_store.backfillStore(alloc, src_store, dst_store);
            try out.print("Backfill complete: nodes={d} edges={d} history={d}\n", .{
                rep.nodes_copied,
                rep.edges_copied,
                rep.history_copied,
            });
            return;
        }
        if (std.mem.eql(u8, subcmd, "verify")) {
            const par = try substate.dual_write_store.verifyStoreParity(alloc, src_store, dst_store);
            try out.print(
                "Parity check ({s}): src_nodes={d} dst_nodes={d} src_edges={d} dst_edges={d} missing={d} extra={d} mismatched={d}\n  src_sha256={s}\n  dst_sha256={s}\n",
                .{
                    if (par.in_sync) "IN_SYNC" else "OUT_OF_SYNC",
                    par.src_nodes,
                    par.dst_nodes,
                    par.src_edges,
                    par.dst_edges,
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
        try out.writeAll("Usage: substate migrate <backfill|verify> --from <src-dsn> --to <dst-dsn>\n");
        return error.UnknownCommand;
    }

    // Open GraphStore (supports SQLite, Postgres, comma-separated ShardedGraphStore, and --db-shadow DualWriteGraphStore).
    const store = try openStoreWithShadow(alloc, io, cfg.db, cfg.db_shadow);
    defer store.deinit();

    // Google SRE rolling-window SLO & error budget status.
    if (std.mem.eql(u8, cmd, "slo")) {
        const now_sec = substate.executor.nowUnixSeconds(io);
        const hist = try store.listRunHistorySince(alloc, now_sec - cfg.slo_window);
        defer {
            for (hist) |*r| r.deinit(alloc);
            alloc.free(hist);
        }
        const rep = substate.resilience.evaluateErrorBudget(hist, .{
            .target_pct = cfg.slo_target,
            .window_sec = cfg.slo_window,
        });
        try out.print(
            "SLO Error Budget (window={d}s, target={d:.2}%): runs={d} ops={d} failed={d} drifted={d} success={d:.2}% remaining_budget={d:.2}% burn_rate={d:.2}x state={s}\n",
            .{
                cfg.slo_window,
                rep.slo_target_pct,
                rep.total_runs,
                rep.total_ops,
                rep.failed_ops,
                rep.drifted_ops,
                rep.observed_success_pct,
                rep.remaining_budget_pct,
                rep.burn_rate,
                if (rep.exhausted) "EXHAUSTED (FREEZE)" else "HEALTHY",
            },
        );
        return;
    }

    if (std.mem.eql(u8, cmd, "status")) {
        const nodes = try store.listNodes(alloc);
        try out.print("GraphStore ({s}): {d} nodes\n", .{ cfg.db, nodes.len });
        for (nodes) |n| {
            try out.print("  {s}  [{s}]  acct={s}  region={s}  type={s}  fence={d}  live={}\n", .{
                n.node_id,
                n.status.toString(),
                n.account_id,
                n.region,
                n.type_name,
                n.fencing_token,
                n.live_state_json != null,
            });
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

    if (std.mem.eql(u8, cmd, "ingest-event")) {
        if (cfg.positionals.items.len == 0) return error.MissingArgument;
        const ev_bytes = try Io.Dir.cwd().readFileAlloc(io, cfg.positionals.items[0], alloc, .limited(16 * 1024 * 1024));
        const marked = try substate.observer.ingestCloudTrailEvent(alloc, io, store, ev_bytes);
        try out.print("Marked {d} node(s) DRIFTED from event.\n", .{marked});
        return;
    }

    // Commands below interact with tfshim (warm Unix socket daemon if configured, else stdio child).
    const shim_client = try substate.shim.Client.initAuto(alloc, io, cfg.tfshim_bin, cfg.tfshim_socket);
    defer shim_client.deinit();

    var maybe_ir: ?substate.graph_ir.GraphIR = null;
    var raw_ir_bytes: []const u8 = "";
    if (cfg.positionals.items.len >= 1) {
        raw_ir_bytes = try Io.Dir.cwd().readFileAlloc(io, cfg.positionals.items[0], alloc, .limited(64 * 1024 * 1024));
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
        var last_full_sweep_sec: i64 = 0;
        while (true) {
            if (cfg.sqs_queue_url) |queue_url| {
                const sqs_res = try substate.observer.pollSqsQueueOnce(alloc, io, store, .{
                    .queue_url = queue_url,
                    .region = cfg.region,
                    .aws_profile = cfg.aws_profile,
                    .wait_time_sec = cfg.wait_sec,
                });
                try out.print("SQS poll: received={d} marked_drifted={d} deleted={d}\n", .{
                    sqs_res.messages_received,
                    sqs_res.nodes_marked_drifted,
                    sqs_res.messages_deleted,
                });
                try out.flush();
            }

            const now_sec = substate.executor.nowUnixSeconds(io);
            const run_drifted_only = cfg.drifted_only or
                (cfg.sqs_queue_url != null and !cfg.once and (now_sec - last_full_sweep_sec) < cfg.interval_sec);
            if (!run_drifted_only) last_full_sweep_sec = now_sec;

            const sweep = try substate.observer.runObserveSweep(alloc, io, store, &providers, .{
                .drifted_only = run_drifted_only,
            });
            try out.print("Observe sweep: polled={d} clean={d} drifted={d}\n", .{
                sweep.polled,
                sweep.clean,
                sweep.drifted,
            });
            try out.flush();
            if (cfg.once) break;
            if (cfg.sqs_queue_url == null) {
                Io.sleep(io, Io.Duration.fromSeconds(cfg.interval_sec), .awake) catch break;
            }
        }
        return;
    }

    if (maybe_ir == null) {
        try out.print("Error: command '{s}' requires a Graph IR JSON file.\n", .{cmd});
        return error.MissingArgument;
    }
    const graph_ir = &maybe_ir.?;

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
        var plan = try substate.planner.planGraph(alloc, io, store, &providers, graph_ir, .{
            .shadow_mode = cfg.shadow_mode,
            .force_refresh = cfg.force_refresh or std.mem.eql(u8, cmd, "refresh"),
            .max_age_sec = cfg.max_age_sec,
            .policy = policy,
        });
        defer plan.deinit();
        try printPlan(out, &plan, cfg.shadow_mode);
        try plan.enforcePolicy(policy);
        if (cfg.plan_out) |receipt_path| {
            const digest = try plan.writePlanReceipt(alloc, io, receipt_path);
            try out.print("Plan receipt written to {s} (sha256={s})\n", .{ receipt_path, digest });
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "apply") or std.mem.eql(u8, cmd, "destroy")) {
        const is_destroy = std.mem.eql(u8, cmd, "destroy");
        const reconciled_pre = try substate.executor.reconcileInFlight(alloc, io, store, &providers);

        var plan = try substate.planner.planGraph(alloc, io, store, &providers, graph_ir, .{
            .shadow_mode = cfg.shadow_mode,
            .force_refresh = cfg.force_refresh,
            .max_age_sec = cfg.max_age_sec,
            .destroy_all = is_destroy,
            .policy = policy,
        });
        defer plan.deinit();

        if (cfg.plan_in) |receipt_path| {
            try plan.verifyPlanReceipt(alloc, io, receipt_path);
        }

        const run_id = cfg.run_id orelse try std.fmt.allocPrint(alloc, "run-{d}", .{Io.Clock.real.now(io).nanoseconds});
        const chaos_kill = if (init.environ_map.get("SUBSTATE_CHAOS_KILL_AFTER_APPLY")) |v|
            std.mem.eql(u8, v, "1")
        else
            false;
        const idem_fp = substate.resilience.computeRequestFingerprint(cmd, raw_ir_bytes, cfg.rollout_mode.toString());
        const chaos_enabled = cfg.chaos_rpc_fail_rate > 0 or cfg.chaos_crash_rate > 0 or cfg.chaos_latency_ms > 0;
        const summary = try substate.executor.applyPlan(alloc, io, store, &providers, graph_ir, &plan, .{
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
            .slo = .{
                .target_pct = cfg.slo_target,
                .window_sec = cfg.slo_window,
                .enforce = cfg.enforce_error_budget,
                .reliability_only = cfg.reliability_only,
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
        });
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

fn openSingleStore(alloc: Allocator, io: Io, db: []const u8) !substate.graph_store.GraphStore {
    const trimmed = std.mem.trim(u8, db, " \t\r\n");
    if (std.mem.startsWith(u8, trimmed, "postgres://") or std.mem.startsWith(u8, trimmed, "postgresql://")) {
        const pg = try substate.postgres_store.PostgresStore.init(alloc, io, trimmed);
        return pg.graphStore();
    }
    const sqlite = try substate.sqlite_store.SqliteStore.open(alloc, io, trimmed);
    return sqlite.graphStore();
}

fn openStore(alloc: Allocator, io: Io, db: []const u8) !substate.graph_store.GraphStore {
    if (std.mem.indexOfScalar(u8, db, ',') != null) {
        var shards: std.ArrayList(substate.graph_store.GraphStore) = .empty;
        errdefer {
            for (shards.items) |s| s.deinit();
            shards.deinit(alloc);
        }
        var it = std.mem.splitScalar(u8, db, ',');
        while (it.next()) |part| {
            const trimmed = std.mem.trim(u8, part, " \t\r\n");
            if (trimmed.len == 0) continue;
            try shards.append(alloc, try openSingleStore(alloc, io, trimmed));
        }
        const sh = try substate.sharded_store.ShardedGraphStore.init(alloc, io, shards.items);
        shards.deinit(alloc);
        return sh.graphStore();
    }
    return try openSingleStore(alloc, io, db);
}

fn openStoreWithShadow(
    alloc: Allocator,
    io: Io,
    primary_dsn: []const u8,
    shadow_dsn: ?[]const u8,
) !substate.graph_store.GraphStore {
    const primary = try openStore(alloc, io, primary_dsn);
    errdefer primary.deinit();
    if (shadow_dsn) |s_dsn| {
        const shadow = try openStore(alloc, io, s_dsn);
        errdefer shadow.deinit();
        const dw = try substate.dual_write_store.DualWriteGraphStore.init(alloc, primary, shadow, true, true);
        return dw.graphStore();
    }
    return primary;
}

fn printPlan(out: anytype, plan: *const substate.planner.GraphPlan, shadow_mode: bool) !void {
    const eval_ms = @divTrunc(plan.local_eval_ns, 1_000_000);
    try out.print("Plan ({s}): {d} nodes, {d} mutations, {d} drifted, {d} refreshed ({d}ms)\n", .{
        if (shadow_mode) "shadow-readonly" else "standard",
        plan.items.len,
        plan.mutationCount(),
        plan.driftCount(),
        plan.refreshed_count,
        eval_ms,
    });
    for (plan.items) |item| {
        if (item.action == .NOOP and !item.drifted) continue;
        try out.print("  {s: <9} {s} ({s}, acct={s}, region={s}){s}\n", .{
            item.action.toString(),
            item.node_id,
            item.type_name,
            item.account_id,
            item.region,
            if (item.drifted) " [DRIFTED]" else "",
        });
    }
}
