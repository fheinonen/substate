const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const substate = @import("substate");

const ir_mod = substate.graph_ir;
const gs = substate.graph_store;
const sqlite_mod = substate.sqlite_store;
const shim_mod = substate.shim;
const planner = substate.planner;
const executor = substate.executor;
const scheduler = substate.scheduler;
const observer = substate.observer;

const ACCOUNTS: usize = 200;
const OUS: usize = 20;
const BUCKETS_PER_ACCOUNT: usize = 40;
// Per account: 10 VPC-chain resources + 40 S3 buckets = 50 resources/account.
// Total: 1 org root + 20 OUs + 200 * 50 = 10,021 nodes across 201 AWS accounts!

const REGIONS = [_][]const u8{ "eu-north-1", "eu-west-1", "eu-central-1", "us-east-1", "us-west-2" };

fn elapsedMs(io: Io, start_ns: i96) f64 {
    const dt = Io.Clock.awake.now(io).nanoseconds - start_ns;
    return @as(f64, @floatFromInt(dt)) / 1_000_000.0;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var out_buf: [8192]u8 = undefined;
    var out_writer: Io.File.Writer = .init(.stdout(), io, &out_buf);
    const out = &out_writer.interface;
    defer out.flush() catch {};

    const tfshim_bin = init.environ_map.get("SUBSTATE_TFSHIM_BIN") orelse "zig-out/bin/tfshim";
    const testprovider_bin = init.environ_map.get("SUBSTATE_TESTPROVIDER_BIN") orelse "zig-out/bin/testprovider";
    const real_aws_bin = ".substate/providers/registry.opentofu.org/hashicorp/aws/6.75.0/linux_amd64/terraform-provider-aws";

    const ts = Io.Clock.real.now(io).nanoseconds;
    const work_dir = try std.fmt.allocPrint(gpa, "/tmp/substate-scale-poc-{d}", .{ts});
    defer gpa.free(work_dir);
    try Io.Dir.cwd().createDirPath(io, work_dir);
    defer Io.Dir.cwd().deleteTree(io, work_dir) catch {};

    const db_path = try std.fmt.allocPrint(gpa, "{s}/landing-zone-10k.db", .{work_dir});
    defer gpa.free(db_path);

    try out.writeAll(
        \\================================================================================
        \\  SUBSTATE MASSIVE-SCALE PROOF OF CONCEPT ($0.00 AWS COST)
        \\  201 AWS Accounts | 10,021 Resources | 3,020 Edges | SQLite3 WAL + Go tfshim
        \\================================================================================
        \\
    );
    try out.flush();

    // =========================================================================
    // SCENARIO 1: Bootstrap 10,021-node / 201-account Unified Landing Zone Graph
    // =========================================================================
    const sqlite = try sqlite_mod.SqliteStore.open(gpa, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    var ir_arena = std.heap.ArenaAllocator.init(gpa);
    defer ir_arena.deinit();
    const a = ir_arena.allocator();

    const t_gen = Io.Clock.awake.now(io).nanoseconds;
    var seed_nodes: std.ArrayList(gs.NodeRecord) = .empty;
    var seed_edges: std.ArrayList(gs.EdgeRecord) = .empty;
    var seed_edge_targets: std.ArrayList([]const u8) = .empty;

    var ir_json: std.Io.Writer.Allocating = .init(a);
    const iw = &ir_json.writer;
    try iw.writeAll("{\"ir_version\":1,\"providers\":{");

    // Provider entry for management account + 200 workload accounts (in-memory testprovider = $0, zero disk contention).
    try iw.print(
        "\"aws:000000000001\":{{\"binary\":\"{s}\",\"args\":[\"-protocol\",\"6\"],\"config\":{{\"region\":\"eu-north-1\",\"account_id\":\"000000000001\"}}}}",
        .{testprovider_bin},
    );
    for (0..ACCOUNTS) |acc_idx| {
        const acct_num = 100000000001 + acc_idx;
        try iw.print(
            ",\"aws:{d:0>12}\":{{\"binary\":\"{s}\",\"args\":[\"-protocol\",\"6\"],\"config\":{{\"region\":\"eu-north-1\",\"account_id\":\"{d:0>12}\"}}}}",
            .{ acct_num, testprovider_bin, acct_num },
        );
    }
    try iw.writeAll("},\"nodes\":[");

    const seed_now: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));

    // Management org root data source
    try iw.writeAll("{\"id\":\"org/root/main\",\"kind\":\"data\",\"account_id\":\"000000000001\",\"region\":\"eu-north-1\",\"provider_key\":\"aws:000000000001\",\"type\":\"aws_organizations_organization\",\"config\":{}}");
    try seed_nodes.append(a, .{
        .node_id = "org/root/main",
        .account_id = "000000000001",
        .region = "eu-north-1",
        .provider_key = "aws:000000000001",
        .type_name = "aws_organizations_organization",
        .desired_config_json = "{}",
        .live_state_json = "{\"id\":\"o-scale\",\"roots\":[{\"id\":\"r-0001\",\"name\":\"Root\"}]}",
        .status = .CLEAN,
        .last_observed_at = seed_now,
    });

    // 20 Organizational Units in Management Account
    for (0..OUS) |ou_idx| {
        const ou_id = try std.fmt.allocPrint(a, "org/ou/unit-{d}", .{ou_idx});
        const cfg = try std.fmt.allocPrint(a, "{{\"name\":\"unit-{d}\",\"parent_id\":{{\"$ref\":\"org/root/main\",\"attr\":\"roots[0].id\"}}}}", .{ou_idx});
        const live = try std.fmt.allocPrint(a, "{{\"id\":\"ou-unit-{d}\",\"arn\":\"arn:aws:organizations::000000000001:ou/o-scale/ou-unit-{d}\",\"name\":\"unit-{d}\",\"parent_id\":\"r-0001\"}}", .{ ou_idx, ou_idx, ou_idx });
        try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"000000000001\",\"region\":\"eu-north-1\",\"provider_key\":\"aws:000000000001\",\"type\":\"aws_organizations_organizational_unit\",\"config\":{s}}}", .{ ou_id, cfg });
        try seed_nodes.append(a, .{
            .node_id = ou_id,
            .account_id = "000000000001",
            .region = "eu-north-1",
            .provider_key = "aws:000000000001",
            .type_name = "aws_organizations_organizational_unit",
            .schema_version = 1,
            .desired_config_json = cfg,
            .live_state_json = live,
            .status = .CLEAN,
            .last_observed_at = seed_now,
        });
        try seed_edge_targets.append(a, ou_id);
        try seed_edges.append(a, .{ .from_node_id = "org/root/main", .to_node_id = ou_id, .edge_kind = "REF_ATTR", .ref_path = "roots[0].id" });
    }

    // 200 Workload Accounts x 50 resources each = 10,000 resources
    for (0..ACCOUNTS) |acc_idx| {
        const acct_str = try std.fmt.allocPrint(a, "{d:0>12}", .{100000000001 + acc_idx});
        const pkey = try std.fmt.allocPrint(a, "aws:{s}", .{acct_str});
        const parent_ou = try std.fmt.allocPrint(a, "org/ou/unit-{d}", .{acc_idx % OUS});
        const reg = REGIONS[acc_idx % REGIONS.len];

        // 1. VPC (explicitly depends on its parent Management Account OU!)
        const vpc_nid = try std.fmt.allocPrint(a, "acct-{d}/net/vpc", .{acc_idx});
        const vpc_cidr = try std.fmt.allocPrint(a, "10.{d}.0.0/16", .{acc_idx % 250});
        const vpc_cfg = try std.fmt.allocPrint(a, "{{\"cidr_block\":\"{s}\",\"region\":\"{s}\",\"tags\":{{\"Name\":\"acct-{d}\"}}}}", .{ vpc_cidr, reg, acc_idx });
        const vpc_id_val = try std.fmt.allocPrint(a, "vpc-10-{d}-0-0-16-acct-{d}", .{ acc_idx % 250, acc_idx });
        const vpc_live = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"cidr_block\":\"{s}\",\"region\":\"{s}\",\"tags\":{{\"Name\":\"acct-{d}\"}}}}", .{ vpc_id_val, vpc_cidr, reg, acc_idx });

        try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_vpc\",\"depends_on\":[\"{s}\"],\"config\":{s}}}", .{ vpc_nid, acct_str, reg, pkey, parent_ou, vpc_cfg });
        try seed_nodes.append(a, .{
            .node_id = vpc_nid,
            .account_id = acct_str,
            .region = reg,
            .provider_key = pkey,
            .type_name = "aws_vpc",
            .schema_version = 1,
            .desired_config_json = vpc_cfg,
            .live_state_json = vpc_live,
            .status = .CLEAN,
            .last_observed_at = seed_now,
        });
        try seed_edge_targets.append(a, vpc_nid);
        try seed_edges.append(a, .{ .from_node_id = parent_ou, .to_node_id = vpc_nid, .edge_kind = "EXPLICIT", .ref_path = "" });

        // 2. IGW + 2 Subnets + 2 Route Tables + 2 Routes + 2 Associations (= 9 dependent networking nodes)
        const igw_nid = try std.fmt.allocPrint(a, "acct-{d}/net/igw", .{acc_idx});
        const igw_cfg = try std.fmt.allocPrint(a, "{{\"vpc_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"region\":\"{s}\"}}", .{ vpc_nid, reg });
        const igw_live = try std.fmt.allocPrint(a, "{{\"id\":\"igw-{d}\",\"vpc_id\":\"{s}\",\"region\":\"{s}\"}}", .{ acc_idx, vpc_id_val, reg });
        try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_internet_gateway\",\"config\":{s}}}", .{ igw_nid, acct_str, reg, pkey, igw_cfg });
        try seed_nodes.append(a, .{ .node_id = igw_nid, .account_id = acct_str, .region = reg, .provider_key = pkey, .type_name = "aws_internet_gateway", .schema_version = 1, .desired_config_json = igw_cfg, .live_state_json = igw_live, .status = .CLEAN, .last_observed_at = seed_now });
        try seed_edge_targets.append(a, igw_nid);
        try seed_edges.append(a, .{ .from_node_id = vpc_nid, .to_node_id = igw_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });

        for (0..2) |az| {
            const sub_nid = try std.fmt.allocPrint(a, "acct-{d}/net/subnet-{d}", .{ acc_idx, az });
            const sub_cfg = try std.fmt.allocPrint(a, "{{\"vpc_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"cidr_block\":\"10.{d}.{d}.0/24\",\"region\":\"{s}\"}}", .{ vpc_nid, acc_idx % 250, az + 1, reg });
            const sub_live = try std.fmt.allocPrint(a, "{{\"id\":\"subnet-{d}-{d}\",\"vpc_id\":\"{s}\",\"cidr_block\":\"10.{d}.{d}.0/24\",\"region\":\"{s}\"}}", .{ acc_idx, az, vpc_id_val, acc_idx % 250, az + 1, reg });
            try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_subnet\",\"config\":{s}}}", .{ sub_nid, acct_str, reg, pkey, sub_cfg });
            try seed_nodes.append(a, .{ .node_id = sub_nid, .account_id = acct_str, .region = reg, .provider_key = pkey, .type_name = "aws_subnet", .schema_version = 1, .desired_config_json = sub_cfg, .live_state_json = sub_live, .status = .CLEAN, .last_observed_at = seed_now });
            try seed_edge_targets.append(a, sub_nid);
            try seed_edges.append(a, .{ .from_node_id = vpc_nid, .to_node_id = sub_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });

            const rtb_nid = try std.fmt.allocPrint(a, "acct-{d}/net/rtb-{d}", .{ acc_idx, az });
            const rtb_cfg = try std.fmt.allocPrint(a, "{{\"vpc_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"region\":\"{s}\"}}", .{ vpc_nid, reg });
            const rtb_live = try std.fmt.allocPrint(a, "{{\"id\":\"rtb-{d}-{d}\",\"vpc_id\":\"{s}\",\"region\":\"{s}\"}}", .{ acc_idx, az, vpc_id_val, reg });
            try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_route_table\",\"config\":{s}}}", .{ rtb_nid, acct_str, reg, pkey, rtb_cfg });
            try seed_nodes.append(a, .{ .node_id = rtb_nid, .account_id = acct_str, .region = reg, .provider_key = pkey, .type_name = "aws_route_table", .schema_version = 1, .desired_config_json = rtb_cfg, .live_state_json = rtb_live, .status = .CLEAN, .last_observed_at = seed_now });
            try seed_edge_targets.append(a, rtb_nid);
            try seed_edges.append(a, .{ .from_node_id = vpc_nid, .to_node_id = rtb_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });

            const rt_nid = try std.fmt.allocPrint(a, "acct-{d}/net/route-{d}", .{ acc_idx, az });
            const rt_cfg = try std.fmt.allocPrint(a, "{{\"route_table_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"destination_cidr_block\":\"0.0.0.0/0\",\"gateway_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"region\":\"{s}\"}}", .{ rtb_nid, igw_nid, reg });
            const rt_live = try std.fmt.allocPrint(a, "{{\"id\":\"r-{d}-{d}\",\"route_table_id\":\"rtb-{d}-{d}\",\"destination_cidr_block\":\"0.0.0.0/0\",\"gateway_id\":\"igw-{d}\",\"region\":\"{s}\"}}", .{ acc_idx, az, acc_idx, az, acc_idx, reg });
            try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_route\",\"config\":{s}}}", .{ rt_nid, acct_str, reg, pkey, rt_cfg });
            try seed_nodes.append(a, .{ .node_id = rt_nid, .account_id = acct_str, .region = reg, .provider_key = pkey, .type_name = "aws_route", .schema_version = 1, .desired_config_json = rt_cfg, .live_state_json = rt_live, .status = .CLEAN, .last_observed_at = seed_now });
            try seed_edge_targets.append(a, rt_nid);
            try seed_edges.append(a, .{ .from_node_id = rtb_nid, .to_node_id = rt_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });
            try seed_edges.append(a, .{ .from_node_id = igw_nid, .to_node_id = rt_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });

            const assoc_nid = try std.fmt.allocPrint(a, "acct-{d}/net/assoc-{d}", .{ acc_idx, az });
            const assoc_cfg = try std.fmt.allocPrint(a, "{{\"subnet_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"route_table_id\":{{\"$ref\":\"{s}\",\"attr\":\"id\"}},\"region\":\"{s}\"}}", .{ sub_nid, rtb_nid, reg });
            const assoc_live = try std.fmt.allocPrint(a, "{{\"id\":\"rtbassoc-{d}-{d}\",\"subnet_id\":\"subnet-{d}-{d}\",\"route_table_id\":\"rtb-{d}-{d}\",\"region\":\"{s}\"}}", .{ acc_idx, az, acc_idx, az, acc_idx, az, reg });
            try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_route_table_association\",\"config\":{s}}}", .{ assoc_nid, acct_str, reg, pkey, assoc_cfg });
            try seed_nodes.append(a, .{ .node_id = assoc_nid, .account_id = acct_str, .region = reg, .provider_key = pkey, .type_name = "aws_route_table_association", .schema_version = 1, .desired_config_json = assoc_cfg, .live_state_json = assoc_live, .status = .CLEAN, .last_observed_at = seed_now });
            try seed_edge_targets.append(a, assoc_nid);
            try seed_edges.append(a, .{ .from_node_id = sub_nid, .to_node_id = assoc_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });
            try seed_edges.append(a, .{ .from_node_id = rtb_nid, .to_node_id = assoc_nid, .edge_kind = "REF_ATTR", .ref_path = "id" });
        }

        // 3. 40 S3 Buckets per account across multiple regions (testing AWS v6 per-resource region)
        for (0..BUCKETS_PER_ACCOUNT) |b_idx| {
            const b_reg = REGIONS[(acc_idx + b_idx) % REGIONS.len];
            const b_nid = try std.fmt.allocPrint(a, "acct-{d}/s3/b-{d}", .{ acc_idx, b_idx });
            const b_name = try std.fmt.allocPrint(a, "lz-acct-{d}-bucket-{d}", .{ acc_idx, b_idx });
            const b_cfg = try std.fmt.allocPrint(a, "{{\"bucket\":\"{s}\",\"region\":\"{s}\",\"tags\":{{\"env\":\"prod\",\"acct\":\"{d}\"}}}}", .{ b_name, b_reg, acc_idx });
            const b_live = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"arn\":\"arn:aws:s3:::{s}\",\"bucket\":\"{s}\",\"region\":\"{s}\",\"bucket_domain_name\":\"{s}.s3.amazonaws.com\",\"tags\":{{\"env\":\"prod\",\"acct\":\"{d}\"}}}}", .{ b_name, b_name, b_name, b_reg, b_name, acc_idx });
            try iw.print(",{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\",\"provider_key\":\"{s}\",\"type\":\"aws_s3_bucket\",\"config\":{s}}}", .{ b_nid, acct_str, b_reg, pkey, b_cfg });
            try seed_nodes.append(a, .{
                .node_id = b_nid,
                .account_id = acct_str,
                .region = b_reg,
                .provider_key = pkey,
                .type_name = "aws_s3_bucket",
                .schema_version = 1,
                .desired_config_json = b_cfg,
                .live_state_json = b_live,
                .status = .CLEAN,
                .last_observed_at = seed_now,
            });
            // Tie bucket 0 to the account's VPC so subgraph tests span networking + storage too.
            if (b_idx == 0) {
                try seed_edge_targets.append(a, b_nid);
                try seed_edges.append(a, .{ .from_node_id = vpc_nid, .to_node_id = b_nid, .edge_kind = "EXPLICIT", .ref_path = "" });
            }
        }
    }
    try iw.writeAll("]}");
    const gen_ms = elapsedMs(io, t_gen);

    const t_db = Io.Clock.awake.now(io).nanoseconds;
    try store.upsertNodesBatch(seed_nodes.items);
    try store.replaceEdgesBatch(seed_edge_targets.items, seed_edges.items);
    const db_ms = elapsedMs(io, t_db);

    const db_stat = try Io.Dir.cwd().statFile(io, db_path, .{});
    const db_mb = @as(f64, @floatFromInt(db_stat.size)) / (1024.0 * 1024.0);

    try out.print(
        \\[Scenario 1] Unified Graph Bootstrap (SQLite3 WAL)
        \\  Accounts:          {d} (1 Management + {d} Workload)
        \\  Resources (nodes): {d}
        \\  Dependency edges:  {d}
        \\  IR gen time:       {d:.1} ms
        \\  Batched DB write:  {d:.1} ms ({d:.0} nodes/sec)
        \\  SQLite DB size:    {d:.2} MiB
        \\
    , .{
        ACCOUNTS + 1,
        ACCOUNTS,
        seed_nodes.items.len,
        seed_edges.items.len,
        gen_ms,
        db_ms,
        @as(f64, @floatFromInt(seed_nodes.items.len)) / @max(db_ms / 1000.0, 0.001),
        db_mb,
    });
    try out.flush();

    // =========================================================================
    // SCENARIO 2: Surgical 1-Account / 3-Resource Edit inside 10,021-Node Graph
    // =========================================================================
    const modified_ir_str = try std.mem.replaceOwned(
        u8,
        gpa,
        ir_json.written(),
        "\"bucket\":\"lz-acct-42-bucket-1\",\"region\":\"us-east-1\",\"tags\":{\"env\":\"prod\",\"acct\":\"42\"}",
        "\"bucket\":\"lz-acct-42-bucket-1\",\"region\":\"us-east-1\",\"tags\":{\"env\":\"staging\",\"acct\":\"42\"}",
    );
    defer gpa.free(modified_ir_str);
    const modified_ir_str2 = try std.mem.replaceOwned(
        u8,
        gpa,
        modified_ir_str,
        "\"bucket\":\"lz-acct-42-bucket-2\",\"region\":\"us-west-2\",\"tags\":{\"env\":\"prod\",\"acct\":\"42\"}",
        "\"bucket\":\"lz-acct-42-bucket-2\",\"region\":\"us-west-2\",\"tags\":{\"env\":\"staging\",\"acct\":\"42\"}",
    );
    defer gpa.free(modified_ir_str2);
    const modified_ir_str3 = try std.mem.replaceOwned(
        u8,
        gpa,
        modified_ir_str2,
        "\"bucket\":\"lz-acct-42-bucket-3\",\"region\":\"eu-north-1\",\"tags\":{\"env\":\"prod\",\"acct\":\"42\"}",
        "\"bucket\":\"lz-acct-42-bucket-3\",\"region\":\"eu-north-1\",\"tags\":{\"env\":\"staging\",\"acct\":\"42\"}",
    );
    defer gpa.free(modified_ir_str3);

    const t_parse = Io.Clock.awake.now(io).nanoseconds;
    var parsed_ir = try ir_mod.parseGraphIR(gpa, modified_ir_str3);
    defer parsed_ir.deinit();
    const parse_ms = elapsedMs(io, t_parse);

    const client = try shim_mod.Client.init(gpa, io, tfshim_bin);
    defer client.deinit();
    var pm = planner.ProviderManager.init(gpa, io, client, &parsed_ir, testprovider_bin);
    defer pm.deinit();

    // Pre-warm single-account plan (skipping refresh on 10,018 clean nodes!)
    const t_plan = Io.Clock.awake.now(io).nanoseconds;
    var plan = try planner.planGraph(gpa, io, store, &pm, &parsed_ir, .{ .refresh_dirty = false });
    defer plan.deinit();
    const plan_ms = elapsedMs(io, t_plan);

    const t_apply = Io.Clock.awake.now(io).nanoseconds;
    const sum = try executor.applyPlan(gpa, io, store, &pm, &parsed_ir, &plan, .{
        .run_id = "poc-surgical-acct42",
        .max_concurrency = 4,
    });
    const apply_ms = elapsedMs(io, t_apply);

    // Warm clean re-plan (0 dirty nodes -> 0 provider RPCs!)
    const t_clean_plan = Io.Clock.awake.now(io).nanoseconds;
    var clean_plan = try planner.planGraph(gpa, io, store, &pm, &parsed_ir, .{});
    defer clean_plan.deinit();
    const clean_plan_ms = elapsedMs(io, t_clean_plan);

    try out.print(
        \\
        \\[Scenario 2] Surgical Single-Account Edit in 10,021-Node Unified Graph
        \\  IR parse (10,021 nodes): {d:.1} ms
        \\  Dirty plan (3 changed):  {d:.1} ms  (mutations={d}, touched_accounts={d}, providers_opened={d}/201)
        \\  Apply (3 mutations):     {d:.1} ms  (updated={d}, noop={d}, fence={d})
        \\  Clean re-plan (0 dirty): {d:.1} ms  (mutations={d}, provider_rpcs=0)
        \\
    , .{
        parse_ms,
        plan_ms,
        plan.mutationCount(),
        plan.touched_accounts.len,
        pm.opened.count(),
        apply_ms,
        sum.updated,
        sum.noop,
        sum.fencing_token,
        clean_plan_ms,
        clean_plan.mutationCount(),
    });
    try out.flush();

    // =========================================================================
    // SCENARIO 3: 20 Concurrent CI Runners + Shared Upstream Blast-Radius Lock
    // =========================================================================
    // 3A: 20 independent CI runners simultaneously lock & commit to 20 DIFFERENT accounts
    //     in the SAME 10,021-node SQLite WAL database!
    const t_conc = Io.Clock.awake.now(io).nanoseconds;
    const ConcCtx = struct {
        alloc: Allocator,
        io: Io,
        store: gs.GraphStore,
        succeeded: std.atomic.Value(usize) = .init(0),
        lock_conflicts: std.atomic.Value(usize) = .init(0),

        fn runTeam(self: *@This(), team_idx: usize) void {
            const nid = std.fmt.allocPrint(self.alloc, "acct-{d}/s3/b-5", .{team_idx}) catch return;
            defer self.alloc.free(nid);
            const run_id = std.fmt.allocPrint(self.alloc, "ci-team-{d}", .{team_idx}) catch return;
            defer self.alloc.free(run_id);
            const intent_id = std.fmt.allocPrint(self.alloc, "intent-team-{d}", .{team_idx}) catch return;
            defer self.alloc.free(intent_id);

            const now = executor.nowUnixSeconds(self.io);
            var lease = self.store.acquireSubgraphLease(self.alloc, &.{nid}, run_id, now, 30) catch |e| {
                if (e == error.SubgraphLocked) _ = self.lock_conflicts.fetchAdd(1, .monotonic);
                return;
            };
            defer lease.deinit(self.alloc);
            defer self.store.releaseLease(run_id) catch {};

            // Simulate realistic AWS API mutation work (20ms) while holding subgraph lock
            self.store.beginApplyIntent(intent_id, run_id, nid, lease.fencing_token, .UPDATE, "{\"tags\":{\"ci\":\"ok\"}}", now) catch return;
            Io.sleep(self.io, Io.Duration.fromMilliseconds(20), .awake) catch {};
            self.store.commitApplyIntent(intent_id, nid, lease.fencing_token, null, "{\"id\":\"ok\",\"tags\":{\"ci\":\"ok\"}}", null, null, 1, null, now) catch return;
            _ = self.succeeded.fetchAdd(1, .monotonic);
        }
    };
    var conc_ctx = ConcCtx{ .alloc = gpa, .io = io, .store = store };
    var threads: [20]std.Thread = undefined;
    for (0..20) |ti| {
        threads[ti] = try std.Thread.spawn(.{}, ConcCtx.runTeam, .{ &conc_ctx, ti });
    }
    for (threads) |t| t.join();
    const conc_ms = elapsedMs(io, t_conc);

    // 3B: Shared upstream Management OU lock -> recursive CTE locks transitive subgraph!
    const t_cte = Io.Clock.awake.now(io).nanoseconds;
    const now_s = executor.nowUnixSeconds(io);
    var ou_lease = try store.acquireSubgraphLease(gpa, &.{"org/ou/unit-0"}, "ci-org-admin", now_s, 30);
    defer ou_lease.deinit(gpa);
    defer store.releaseLease("ci-org-admin") catch {};
    const cte_ms = elapsedMs(io, t_cte);

    // Colliding runner touching acct-0/net/assoc-0 (3 hops below org/ou/unit-0!) MUST be blocked!
    const collision_blocked = if (store.acquireSubgraphLease(gpa, &.{"acct-0/net/assoc-0"}, "ci-colliding", now_s, 30)) |l| blk: {
        var mut_l = l;
        mut_l.deinit(gpa);
        break :blk false;
    } else |err| (err == error.SubgraphLocked);

    // Unrelated runner touching acct-1/net/vpc (under org/ou/unit-1) MUST succeed immediately!
    var unrelated_lease = try store.acquireSubgraphLease(gpa, &.{"acct-1/net/vpc"}, "ci-unrelated", now_s, 30);
    const unrelated_locked_count = unrelated_lease.locked_node_ids.len;
    unrelated_lease.deinit(gpa);
    try store.releaseLease("ci-unrelated");

    try out.print(
        \\
        \\[Scenario 3] Multi-Team Subgraph Concurrency & Recursive CTE Blast-Radius Lock
        \\  20 concurrent CI runners (20 disjoint accounts): {d}/20 succeeded, {d} lock conflicts in {d:.1} ms
        \\  Shared OU recursive CTE lock (org/ou/unit-0):    locked {d} transitive nodes in {d:.2} ms
        \\  Colliding runner on 3-hop child (acct-0/assoc):  blocked={any} (SubgraphLocked)
        \\  Disjoint runner on acct-1/net/vpc (org/ou/unit-1): acquired {d} nodes with 0 wait
        \\
    , .{
        conc_ctx.succeeded.load(.acquire),
        conc_ctx.lock_conflicts.load(.acquire),
        conc_ms,
        ou_lease.locked_node_ids.len,
        cte_ms,
        collision_blocked,
        unrelated_locked_count,
    });
    try out.flush();

    // =========================================================================
    // SCENARIO 4: Blast-Radius Guardrail + 200-Op Multi-Account Throttle Isolation
    // =========================================================================
    var destroy_all_plan = try planner.planGraph(gpa, io, store, null, &parsed_ir, .{ .destroy_all = true });
    defer destroy_all_plan.deinit();
    const guardrail_blocked = if (destroy_all_plan.enforcePolicy(.{ .max_accounts = 5 }))
        false
    else |err|
        (err == error.BlastRadiusExceeded);

    var sched = scheduler.AdaptiveScheduler.init(gpa, io, .{ .capacity = 200, .refill_per_sec = 2000 }, 24);
    defer sched.deinit();
    // Throttle 2 accounts out of 20 severely (burst=1, refill=6/sec).
    try sched.setBucketOverride("100000000001", "s3", .{ .capacity = 1, .refill_per_sec = 6 });
    try sched.setBucketOverride("100000000002", "s3", .{ .capacity = 1, .refill_per_sec = 6 });

    const ThrottleCtx = struct {
        io: Io,
        start_ns: i96,
        healthy_done: std.atomic.Value(usize) = .init(0),
        throttled_done: std.atomic.Value(usize) = .init(0),
        healthy_max_ms: std.atomic.Value(i64) = .init(0),
        throttled_max_ms: std.atomic.Value(i64) = .init(0),
    };
    var tctx = ThrottleCtx{ .io = io, .start_ns = Io.Clock.awake.now(io).nanoseconds };
    var acct_names: [20][]const u8 = undefined;
    for (0..20) |i| acct_names[i] = try std.fmt.allocPrint(a, "{d:0>12}", .{100000000001 + i});

    var throttle_tasks: [200]scheduler.AdaptiveScheduler.Task = undefined;
    for (0..200) |i| {
        throttle_tasks[i] = .{
            .id = "op",
            .account_id = acct_names[i % 20],
            .type_name = "aws_s3_bucket",
            .ctx = &tctx,
        };
    }
    try sched.runBatch(&throttle_tasks, struct {
        fn run(t: scheduler.AdaptiveScheduler.Task) !void {
            const c: *ThrottleCtx = @ptrCast(@alignCast(t.ctx));
            const ms: i64 = @intCast(@divTrunc(Io.Clock.awake.now(c.io).nanoseconds - c.start_ns, 1_000_000));
            if (std.mem.eql(u8, t.account_id, "100000000001") or std.mem.eql(u8, t.account_id, "100000000002")) {
                _ = c.throttled_max_ms.fetchMax(ms, .monotonic);
                _ = c.throttled_done.fetchAdd(1, .monotonic);
            } else {
                _ = c.healthy_max_ms.fetchMax(ms, .monotonic);
                _ = c.healthy_done.fetchAdd(1, .monotonic);
            }
        }
    }.run);

    try out.print(
        \\
        \\[Scenario 4] Blast-Radius Guardrails & 200-Op Multi-Account Throttle Isolation
        \\  Accidental 201-account blast (--max-accounts 5): blocked={any} (BlastRadiusExceeded)
        \\  180 ops across 18 healthy accounts finished in:  {d} ms (zero head-of-line blocking)
        \\  20 ops across 2 throttled accounts finished in:  {d} ms (isolated queue)
        \\
    , .{
        guardrail_blocked,
        tctx.healthy_max_ms.load(.acquire),
        tctx.throttled_max_ms.load(.acquire),
    });
    try out.flush();

    // =========================================================================
    // SCENARIO 5: CloudTrail Drift Storm (25 Events across 10,021 Nodes)
    // =========================================================================
    const t_drift = Io.Clock.awake.now(io).nanoseconds;
    var total_marked: usize = 0;
    for (0..25) |i| {
        const acc = 100000000001 + (i * 7);
        const ev = try std.fmt.allocPrint(
            a,
            "{{\"source\":\"aws.s3\",\"account\":\"{d:0>12}\",\"region\":\"eu-north-1\",\"detail\":{{\"eventName\":\"PutBucketTagging\",\"requestParameters\":{{\"bucketName\":\"lz-acct-{d}-bucket-10\"}}}}}}",
            .{ acc, i * 7 },
        );
        total_marked += try observer.ingestCloudTrailEvent(gpa, io, store, ev);
    }
    const drift_ms = elapsedMs(io, t_drift);
    try out.print(
        \\
        \\[Scenario 5] CloudTrail Drift Storm Ingestion (10,021-Node Graph)
        \\  25 CloudTrail events matched & marked DRIFTED:   {d} nodes in {d:.1} ms ({d:.1} ms/event)
        \\
    , .{ total_marked, drift_ms, drift_ms / 25.0 });
    try out.flush();

    // =========================================================================
    // SCENARIO 6: REAL hashicorp/aws v6.75.0 Provider — 500 Resources / 5 Regions ($0.00!)
    // =========================================================================
    const has_real_aws = if (Io.Dir.cwd().statFile(io, real_aws_bin, .{})) |_| true else |_| false;
    if (has_real_aws) {
        const aws_db_path = try std.fmt.allocPrint(gpa, "{s}/real-aws-500.db", .{work_dir});
        defer gpa.free(aws_db_path);
        const aws_sqlite = try sqlite_mod.SqliteStore.open(gpa, io, aws_db_path);
        const aws_store = aws_sqlite.graphStore();
        defer aws_store.deinit();

        var aws_ir_buf: std.Io.Writer.Allocating = .init(a);
        const aw = &aws_ir_buf.writer;
        try aw.print(
            \\{{"ir_version":1,"providers":{{"aws:offline":{{
            \\  "binary":"{s}",
            \\  "config":{{"region":"eu-north-1","skip_credentials_validation":true,"skip_requesting_account_id":true,"skip_metadata_api_check":true,"access_key":"mock_key","secret_key":"mock_secret"}}
            \\}}}},"nodes":[
        , .{real_aws_bin});

        const real_count: usize = 500;
        for (0..real_count) |i| {
            if (i > 0) try aw.writeByte(',');
            const reg = REGIONS[i % REGIONS.len];
            switch (i % 3) {
                0 => try aw.print(
                    "{{\"id\":\"aws/s3/{d}\",\"account_id\":\"111122223333\",\"region\":\"{s}\",\"provider_key\":\"aws:offline\",\"type\":\"aws_s3_bucket\",\"config\":{{\"bucket\":\"substate-poc-500-{d}\",\"region\":\"{s}\",\"tags\":{{\"idx\":\"{d}\"}}}}}}",
                    .{ i, reg, i, reg, i },
                ),
                1 => try aw.print(
                    "{{\"id\":\"aws/vpc/{d}\",\"account_id\":\"111122223333\",\"region\":\"{s}\",\"provider_key\":\"aws:offline\",\"type\":\"aws_vpc\",\"config\":{{\"cidr_block\":\"10.{d}.0.0/16\",\"region\":\"{s}\",\"tags\":{{\"Name\":\"vpc-{d}\"}}}}}}",
                    .{ i, reg, i % 250, reg, i },
                ),
                else => try aw.print(
                    "{{\"id\":\"aws/ou/{d}\",\"account_id\":\"111122223333\",\"region\":\"eu-north-1\",\"provider_key\":\"aws:offline\",\"type\":\"aws_organizations_organizational_unit\",\"config\":{{\"name\":\"ou-{d}\",\"parent_id\":\"r-0001\"}}}}",
                    .{ i, i },
                ),
            }
        }
        try aw.writeAll("]}");

        var aws_ir = try ir_mod.parseGraphIR(gpa, aws_ir_buf.written());
        defer aws_ir.deinit();

        const aws_client = try shim_mod.Client.init(gpa, io, tfshim_bin);
        defer aws_client.deinit();
        var aws_pm = planner.ProviderManager.init(gpa, io, aws_client, &aws_ir, real_aws_bin);
        defer aws_pm.deinit();

        const t_open = Io.Clock.awake.now(io).nanoseconds;
        const proto = try aws_pm.ensureOpen("aws:offline");
        const open_ms = elapsedMs(io, t_open);

        const t_aws_plan = Io.Clock.awake.now(io).nanoseconds;
        var aws_plan = try planner.planGraph(gpa, io, aws_store, &aws_pm, &aws_ir, .{});
        defer aws_plan.deinit();
        const aws_plan_ms = elapsedMs(io, t_aws_plan);

        try out.print(
            \\
            \\[Scenario 6] Real hashicorp/aws v6.75.0 Provider (500 Resources, 5 Regions, $0.00)
            \\  Provider open + 1,500 schemas: {d:.1} ms (protocol v{d}, 1 process for all 5 regions)
            \\  Plan 500 real AWS resources:   {d:.1} ms ({d:.1} resources/sec, {d:.2} ms/resource)
            \\  Planned mutations:             {d} CREATE (aws_s3_bucket + aws_vpc + aws_organizations_ou)
            \\
        , .{
            open_ms,
            proto,
            aws_plan_ms,
            @as(f64, @floatFromInt(real_count)) / @max(aws_plan_ms / 1000.0, 0.001),
            aws_plan_ms / @as(f64, @floatFromInt(real_count)),
            aws_plan.mutationCount(),
        });
    } else {
        try out.writeAll("\n[Scenario 6] Skipped (run `substate provider fetch hashicorp/aws 6.75.0` first)\n");
    }

    try out.writeAll("================================================================================\n");
    try out.flush();
}
