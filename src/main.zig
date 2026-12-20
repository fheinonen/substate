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
    \\  status                         Print nodes and status summary from the GraphStore
    \\
    \\Global Options:
    \\  --db <path|url>                GraphStore path (SQLite) or postgres:// / postgresql:// URL (default: substate.db)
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
    \\  --protect <type>               Block DELETE/REPLACE for this resource type (repeatable)
    \\  --allow-prefix <str>           Restrict mutating nodes to ID prefix (repeatable; RBAC ownership boundary)
    \\  --plan-out <path>              Write deterministic SHA-256 plan receipt JSON on `plan`
    \\  --plan-in <path>               Verify SHA-256 plan receipt before mutating on `apply` / `destroy`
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
    plan_out: ?[]const u8 = null,
    plan_in: ?[]const u8 = null,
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

    // Open GraphStore (Postgres if DSN starts with postgres:// or postgresql://, else SQLite3).
    const store = try openStore(alloc, io, cfg.db);
    defer store.deinit();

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
    if (cfg.positionals.items.len >= 1) {
        const ir_bytes = try Io.Dir.cwd().readFileAlloc(io, cfg.positionals.items[0], alloc, .limited(64 * 1024 * 1024));
        maybe_ir = try substate.graph_ir.parseGraphIR(alloc, ir_bytes);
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
        const summary = try substate.executor.applyPlan(alloc, io, store, &providers, graph_ir, &plan, .{
            .run_id = run_id,
            .lease_ttl_sec = cfg.lease_ttl,
            .policy = policy,
            .chaos_kill_after_apply = chaos_kill,
        });
        try out.print("Apply complete (fence={d}): reconciled={d} created={d} updated={d} replaced={d} deleted={d} noop={d}\n", .{
            summary.fencing_token,
            reconciled_pre + summary.reconciled,
            summary.created,
            summary.updated,
            summary.replaced,
            summary.deleted,
            summary.noop,
        });
        return;
    }

    try out.print("Unknown command: {s}\n\n{s}", .{ cmd, usage_text });
    return error.UnknownCommand;
}

fn openStore(alloc: Allocator, io: Io, db: []const u8) !substate.graph_store.GraphStore {
    if (std.mem.startsWith(u8, db, "postgres://") or std.mem.startsWith(u8, db, "postgresql://")) {
        const pg = try substate.postgres_store.PostgresStore.init(alloc, io, db);
        return pg.graphStore();
    }
    const sqlite = try substate.sqlite_store.SqliteStore.open(alloc, io, db);
    return sqlite.graphStore();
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
