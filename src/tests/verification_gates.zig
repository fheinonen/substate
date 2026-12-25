const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const ir_mod = @import("../ir/graph_ir.zig");
const shim_mod = @import("../shim/client.zig");
const gs = @import("../store/graph_store.zig");
const sqlite_mod = @import("../store/sqlite.zig");
const migrate_mod = @import("../store/migrate.zig");
const dag = @import("../engine/dag.zig");
const planner = @import("../engine/planner.zig");
const executor = @import("../engine/executor.zig");
const scheduler = @import("../engine/scheduler.zig");
const resilience = @import("../engine/resilience.zig");
const observer = @import("../engine/observer.zig");
const reconciler = @import("../engine/reconciler.zig");
const health = @import("../engine/health.zig");
const tfstate = @import("../importer/tfstate.zig");

fn envOrDefault(comptime default_val: []const u8) []const u8 {
    return default_val;
}

fn tfshimBin() []const u8 {
    return envOrDefault("zig-out/bin/tfshim");
}

fn testproviderBin() []const u8 {
    return envOrDefault("zig-out/bin/testprovider");
}

fn substateBin() []const u8 {
    return envOrDefault("zig-out/bin/substate");
}

fn makeTempDir(alloc: Allocator, io: Io, tag: []const u8) ![]u8 {
    const ts = Io.Clock.real.now(io).nanoseconds;
    const path = try std.fmt.allocPrint(alloc, "/tmp/substate-test-{s}-{d}", .{ tag, ts });
    try Io.Dir.cwd().createDirPath(io, path);
    return path;
}

fn countCloudResources(alloc: Allocator, io: Io, cloud_file: []const u8) !usize {
    const raw = Io.Dir.cwd().readFileAlloc(io, cloud_file, alloc, .limited(16 * 1024 * 1024)) catch return 0;
    defer alloc.free(raw);
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const parsed = try std.json.parseFromSlice(std.json.Value, arena.allocator(), raw, .{});
    return switch (parsed.value) {
        .object => |o| o.count(),
        else => 0,
    };
}

// ============================================================================
// Phase 1 Exit Gate: Multi-account vertical slice (S3 bucket + AWS Org OU)
// Creates, updates, refreshes, and destroys across 2 accounts with zero TF CLI
// ============================================================================
test "Phase 1 Exit Gate: vertical slice create, update, refresh, destroy across 2 accounts" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tmp = try makeTempDir(alloc, io, "phase1");
    defer alloc.free(tmp);
    const db_path = try std.fmt.allocPrint(alloc, "{s}/state.db", .{tmp});
    defer alloc.free(db_path);
    const cloud_path = try std.fmt.allocPrint(alloc, "{s}/cloud.json", .{tmp});
    defer alloc.free(cloud_path);

    const ir_v1 = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "6"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }},
        \\    "aws:222233334444": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "6"],
        \\      "config": {{ "region": "eu-west-1", "account_id": "222233334444", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{
        \\      "id": "org/root/main",
        \\      "kind": "data",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "type": "aws_organizations_organization",
        \\      "config": {{}}
        \\    }},
        \\    {{
        \\      "id": "org/ou/prod-workloads",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "type": "aws_organizations_organizational_unit",
        \\      "config": {{
        \\        "name": "prod-workloads",
        \\        "parent_id": {{ "$ref": "org/root/main", "attr": "roots[0].id" }},
        \\        "tags": {{ "env": "prod" }}
        \\      }}
        \\    }},
        \\    {{
        \\      "id": "workload/s3/artifacts",
        \\      "account_id": "222233334444",
        \\      "region": "eu-west-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{
        \\        "bucket": "substate-artifacts-2222",
        \\        "region": "eu-west-1",
        \\        "tags": {{ "owner": "platform" }}
        \\      }}
        \\    }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path, testproviderBin(), cloud_path });
    defer alloc.free(ir_v1);

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const client = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer client.deinit();

    var ir = try ir_mod.parseGraphIR(alloc, ir_v1);
    defer ir.deinit();

    var pm = planner.ProviderManager.init(alloc, io, client, &ir, testproviderBin());
    defer pm.deinit();

    // 1. Plan & Apply (CREATE across 2 accounts)
    var plan1 = try planner.planGraph(alloc, io, store, &pm, &ir, .{});
    defer plan1.deinit();
    try std.testing.expectEqual(@as(usize, 2), plan1.mutationCount());
    try std.testing.expectEqual(@as(usize, 2), plan1.touched_accounts.len);

    const sum1 = try executor.applyPlan(alloc, io, store, &pm, &ir, &plan1, .{ .run_id = "p1-create" });
    try std.testing.expectEqual(@as(usize, 2), sum1.created);
    try std.testing.expectEqual(@as(usize, 2), try countCloudResources(alloc, io, cloud_path));

    // Verify Private bytes & Identity persisted!
    var bnode = (try store.getNode(alloc, "workload/s3/artifacts")).?;
    defer bnode.deinit(alloc);
    try std.testing.expect(bnode.private_state_blob != null);
    try std.testing.expect(bnode.identity_json != null);

    // 2. Refresh -> zero diff!
    var plan_ref = try planner.planGraph(alloc, io, store, &pm, &ir, .{ .force_refresh = true });
    defer plan_ref.deinit();
    try std.testing.expectEqual(@as(usize, 0), plan_ref.mutationCount());

    // 3. Update tag on bucket
    const ir_v2 = try std.mem.replaceOwned(u8, alloc, ir_v1, "\"owner\": \"platform\"", "\"owner\": \"infra-core\"");
    defer alloc.free(ir_v2);
    var ir2 = try ir_mod.parseGraphIR(alloc, ir_v2);
    defer ir2.deinit();
    var pm2 = planner.ProviderManager.init(alloc, io, client, &ir2, testproviderBin());
    defer pm2.deinit();

    var plan_upd = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
    defer plan_upd.deinit();
    try std.testing.expectEqual(@as(usize, 1), plan_upd.mutationCount());
    const sum_upd = try executor.applyPlan(alloc, io, store, &pm2, &ir2, &plan_upd, .{ .run_id = "p1-update" });
    try std.testing.expectEqual(@as(usize, 1), sum_upd.updated);

    // 4. Destroy all
    var plan_del = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{ .destroy_all = true });
    defer plan_del.deinit();
    try std.testing.expectEqual(@as(usize, 2), plan_del.mutationCount());
    const sum_del = try executor.applyPlan(alloc, io, store, &pm2, &ir2, &plan_del, .{ .run_id = "p1-destroy" });
    try std.testing.expectEqual(@as(usize, 2), sum_del.deleted);
    try std.testing.expectEqual(@as(usize, 0), try countCloudResources(alloc, io, cloud_path));
}

// ============================================================================
// Verification Gate 1: Chaos Kill Test (10-resource VPC Chain + Mid-Apply Kills)
// Kills tfshim mid-apply AND SIGKILLs the real `substate` binary mid-apply,
// verifying clean reconciliation & convergence with ZERO duplicate resources!
// ============================================================================
test "Verification Gate 1: Chaos Kill Test on 10-resource VPC chain (zero duplicate resources)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tmp = try makeTempDir(alloc, io, "chaos");
    defer alloc.free(tmp);
    const db_path = try std.fmt.allocPrint(alloc, "{s}/chaos.db", .{tmp});
    defer alloc.free(db_path);
    const cloud_path = try std.fmt.allocPrint(alloc, "{s}/cloud.json", .{tmp});
    defer alloc.free(cloud_path);
    const ir_path = try std.fmt.allocPrint(alloc, "{s}/vpc10.json", .{tmp});
    defer alloc.free(ir_path);

    // 10-resource VPC -> 2 Subnets + IGW + 2 Route Tables -> 2 Routes + 2 Associations
    const vpc_ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "6"],
        \\      "env": {{ "TESTPROVIDER_APPLY_DELAY_MS": "30" }},
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "net/vpc", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_vpc",
        \\       "config": {{ "cidr_block": "10.0.0.0/16", "tags": {{ "Name": "main" }} }} }},
        \\    {{ "id": "net/igw", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_internet_gateway",
        \\       "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "tags": {{ "Name": "main" }} }} }},
        \\    {{ "id": "net/subnet-a", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_subnet",
        \\       "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.0.1.0/24", "availability_zone": "eu-north-1a", "tags": {{ "Name": "a" }} }} }},
        \\    {{ "id": "net/subnet-b", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_subnet",
        \\       "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.0.2.0/24", "availability_zone": "eu-north-1b", "tags": {{ "Name": "b" }} }} }},
        \\    {{ "id": "net/rtb-a", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_route_table",
        \\       "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "tags": {{ "Name": "rtb-a" }} }} }},
        \\    {{ "id": "net/rtb-b", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_route_table",
        \\       "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "tags": {{ "Name": "rtb-b" }} }} }},
        \\    {{ "id": "net/route-a", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_route",
        \\       "config": {{ "route_table_id": {{ "$ref": "net/rtb-a", "attr": "id" }}, "destination_cidr_block": "0.0.0.0/0", "gateway_id": {{ "$ref": "net/igw", "attr": "id" }} }} }},
        \\    {{ "id": "net/route-b", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_route",
        \\       "config": {{ "route_table_id": {{ "$ref": "net/rtb-b", "attr": "id" }}, "destination_cidr_block": "0.0.0.0/0", "gateway_id": {{ "$ref": "net/igw", "attr": "id" }} }} }},
        \\    {{ "id": "net/assoc-a", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_route_table_association",
        \\       "config": {{ "subnet_id": {{ "$ref": "net/subnet-a", "attr": "id" }}, "route_table_id": {{ "$ref": "net/rtb-a", "attr": "id" }} }} }},
        \\    {{ "id": "net/assoc-b", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_route_table_association",
        \\       "config": {{ "subnet_id": {{ "$ref": "net/subnet-b", "attr": "id" }}, "route_table_id": {{ "$ref": "net/rtb-b", "attr": "id" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(vpc_ir_json);

    try Io.Dir.cwd().writeFile(io, .{ .sub_path = ir_path, .data = vpc_ir_json });

    // Part A: Spawn real `substate apply` subprocess and SIGKILL it mid-apply!
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{ substateBin(), "apply", ir_path, "--db", db_path, "--tfshim", tfshimBin(), "--lease-ttl", "1", "--run-id", "chaos-kill-1" },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        // Let it start applying wave 0 / wave 1 (~120ms), then send real SIGKILL!
        Io.sleep(io, Io.Duration.fromMilliseconds(120), .awake) catch {};
        if (child.id) |pid| {
            if (@import("builtin").os.tag != .windows) {
                _ = std.posix.system.kill(pid, .KILL);
            }
        }
        child.kill(io);
    }

    // Wait >1s so the killed process's 1s lease expires.
    Io.sleep(io, Io.Duration.fromMilliseconds(1200), .awake) catch {};

    // Part B: Kill tfshim child mid-apply right AFTER remote cloud write and BEFORE DB commit!
    {
        const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
        const store = sqlite.graphStore();
        defer store.deinit();

        const client = try shim_mod.Client.init(alloc, io, tfshimBin());
        defer client.deinit();

        var ir = try ir_mod.parseGraphIR(alloc, vpc_ir_json);
        defer ir.deinit();
        var pm = planner.ProviderManager.init(alloc, io, client, &ir, testproviderBin());
        defer pm.deinit();

        // First reconcile whatever the SIGKILL left IN_FLIGHT.
        _ = try executor.reconcileInFlight(alloc, io, store, &pm);

        var plan = try planner.planGraph(alloc, io, store, &pm, &ir, .{});
        defer plan.deinit();

        const KillCtx = struct {
            client: *shim_mod.Client,
            killed: std.atomic.Value(bool) = .init(false),
        };
        var kctx = KillCtx{ .client = client };

        // Simulate crash AFTER cloud mutation succeeded, BEFORE DB commit!
        const res = executor.applyPlan(alloc, io, store, &pm, &ir, &plan, .{
            .run_id = "chaos-kill-2",
            .lease_ttl_sec = 1,
            .max_concurrency = 1,
            .on_before_commit = struct {
                fn hook(_: []const u8, _: i64, ctx: ?*anyopaque) !void {
                    const kc: *KillCtx = @ptrCast(@alignCast(ctx.?));
                    if (!kc.killed.swap(true, .acq_rel)) {
                        kc.client.killChild();
                        return error.SimulatedCrashBeforeCommit;
                    }
                }
            }.hook,
            .hook_ctx = &kctx,
        });
        try std.testing.expectError(error.SimulatedCrashBeforeCommit, res);
    }

    // Wait for lease TTL to expire so recovery reconciles the uncommitted IN_FLIGHT node!
    Io.sleep(io, Io.Duration.fromMilliseconds(1200), .awake) catch {};

    // Part C: Re-run clean apply -> MUST reconcile IN_FLIGHT node via resource.read and converge to EXACTLY 10 resources!
    {
        const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
        const store = sqlite.graphStore();
        defer store.deinit();

        const client = try shim_mod.Client.init(alloc, io, tfshimBin());
        defer client.deinit();

        var ir = try ir_mod.parseGraphIR(alloc, vpc_ir_json);
        defer ir.deinit();
        var pm = planner.ProviderManager.init(alloc, io, client, &ir, testproviderBin());
        defer pm.deinit();

        const reconciled = try executor.reconcileInFlight(alloc, io, store, &pm);
        try std.testing.expect(reconciled >= 1);

        var plan = try planner.planGraph(alloc, io, store, &pm, &ir, .{});
        defer plan.deinit();
        _ = try executor.applyPlan(alloc, io, store, &pm, &ir, &plan, .{ .run_id = "chaos-converge" });

        // Verify ZERO diff after convergence & EXACTLY 10 cloud resources (no duplicates, no orphans)!
        var verify_plan = try planner.planGraph(alloc, io, store, &pm, &ir, .{ .force_refresh = true });
        defer verify_plan.deinit();
        try std.testing.expectEqual(@as(usize, 0), verify_plan.mutationCount());
        try std.testing.expectEqual(@as(usize, 10), try countCloudResources(alloc, io, cloud_path));
    }
}

// ============================================================================
// Verification Gate 2: Zombie Writer Test
// Pause Runner A mid-apply until its lease expires, let Runner B acquire & commit,
// resume Runner A and assert Runner A's stale commit is rejected by fencing token!
// ============================================================================
test "Verification Gate 2: Zombie Writer rejected by monotonic fencing token" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tmp = try makeTempDir(alloc, io, "zombie");
    defer alloc.free(tmp);
    const db_path = try std.fmt.allocPrint(alloc, "{s}/zombie.db", .{tmp});
    defer alloc.free(db_path);

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/shared",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .desired_config_json = "{\"bucket\":\"shared\"}",
        .status = .CLEAN,
    });

    // Runner A acquires 30s lease at t=1000 (fencing_token = 1) and starts IN_FLIGHT apply.
    var lease_a = try store.acquireSubgraphLease(alloc, &.{"s3/shared"}, "runner-A", 1000, 30);
    defer lease_a.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 1), lease_a.fencing_token);

    try store.beginApplyIntent("intent-A", "runner-A", "s3/shared", lease_a.fencing_token, .CREATE, "{\"bucket\":\"shared\"}", 1001);

    // Runner A pauses until t=1031 (lease expired!).
    // Runner B acquires the subgraph at t=1031 -> gets fencing_token = 2.
    var lease_b = try store.acquireSubgraphLease(alloc, &.{"s3/shared"}, "runner-B", 1031, 30);
    defer lease_b.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 2), lease_b.fencing_token);

    // Runner B writes and commits authoritative new state cleanly!
    try store.beginApplyIntent("intent-B", "runner-B", "s3/shared", lease_b.fencing_token, .UPDATE, "{\"bucket\":\"shared\",\"tags\":{\"winner\":\"B\"}}", 1032);
    try store.commitApplyIntent("intent-B", "s3/shared", lease_b.fencing_token, "{\"bucket\":\"shared\",\"tags\":{\"winner\":\"B\"}}", "{\"id\":\"shared\",\"bucket\":\"shared\",\"tags\":{\"winner\":\"B\"}}", null, null, 1, null, 1033);

    // Runner A wakes up as a ZOMBIE WRITER and tries to commit with stale fencing_token = 1!
    try std.testing.expectError(
        error.FencingTokenMismatch,
        store.commitApplyIntent("intent-A", "s3/shared", lease_a.fencing_token, "{\"bucket\":\"shared\"}", "{\"id\":\"shared\",\"bucket\":\"shared\",\"tags\":{\"winner\":\"ZOMBIE_A\"}}", null, null, 1, null, 1034),
    );

    // Confirm Runner B's state was completely preserved!
    var final_node = (try store.getNode(alloc, "s3/shared")).?;
    defer final_node.deinit(alloc);
    try std.testing.expect(std.mem.indexOf(u8, final_node.live_state_json.?, "\"winner\":\"B\"") != null);
    try std.testing.expectEqual(@as(i64, 2), final_node.fencing_token);
}

// ============================================================================
// Verification Gate 3: Zero-Diff Parity Test (200+ resources across v5 & v6 + Console Drift)
// ============================================================================
test "Verification Gate 3: Zero-Diff Parity on 204 imported .tfstate resources (v5 + v6) and Console drift detection" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tmp = try makeTempDir(alloc, io, "parity");
    defer alloc.free(tmp);
    const db_path = try std.fmt.allocPrint(alloc, "{s}/parity.db", .{tmp});
    defer alloc.free(db_path);
    const cloud_path = try std.fmt.allocPrint(alloc, "{s}/cloud.json", .{tmp});
    defer alloc.free(cloud_path);

    // Build 2 fragmented .tfstate files (102 v5 buckets + 102 v6 OUs = 204 live resources)
    // AND seed the simulated cloud store with exact matching live resources.
    var cloud_buf: std.Io.Writer.Allocating = .init(alloc);
    defer cloud_buf.deinit();
    try cloud_buf.writer.writeByte('{');

    var tfstate_v5_buf: std.Io.Writer.Allocating = .init(alloc);
    defer tfstate_v5_buf.deinit();
    try tfstate_v5_buf.writer.writeAll("{\"version\":4,\"resources\":[");

    var tfstate_v6_buf: std.Io.Writer.Allocating = .init(alloc);
    defer tfstate_v6_buf.deinit();
    try tfstate_v6_buf.writer.writeAll("{\"version\":4,\"resources\":[");

    var ir_buf: std.Io.Writer.Allocating = .init(alloc);
    defer ir_buf.deinit();
    try ir_buf.writer.print(
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:v5": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }},
        \\    "aws:v6": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "6"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "222233334444", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
    , .{ testproviderBin(), cloud_path, testproviderBin(), cloud_path });

    const per_proto: usize = 102;
    for (0..per_proto) |i| {
        if (i > 0) {
            try cloud_buf.writer.writeByte(',');
            try tfstate_v5_buf.writer.writeByte(',');
            try tfstate_v6_buf.writer.writeByte(',');
            try ir_buf.writer.writeByte(',');
        }
        // v5 S3 bucket
        try cloud_buf.writer.print(
            "\"111122223333:aws_s3_bucket:lz-bucket-{d}\":{{\"id\":\"lz-bucket-{d}\",\"arn\":\"arn:aws:s3:::lz-bucket-{d}\",\"bucket\":\"lz-bucket-{d}\",\"region\":\"eu-north-1\",\"bucket_domain_name\":\"lz-bucket-{d}.s3.amazonaws.com\",\"tags\":{{\"env\":\"staging\"}}}},",
            .{ i, i, i, i, i },
        );
        try tfstate_v5_buf.writer.print(
            "{{\"mode\":\"managed\",\"type\":\"aws_s3_bucket\",\"name\":\"b_{d}\",\"instances\":[{{\"schema_version\":1,\"attributes\":{{\"id\":\"lz-bucket-{d}\",\"arn\":\"arn:aws:s3:::lz-bucket-{d}\",\"bucket\":\"lz-bucket-{d}\",\"region\":\"eu-north-1\",\"bucket_domain_name\":\"lz-bucket-{d}.s3.amazonaws.com\",\"tags\":{{\"env\":\"staging\"}}}},\"private\":\"e30=\"}}]}}",
            .{ i, i, i, i, i },
        );
        try ir_buf.writer.print(
            "{{\"id\":\"aws_s3_bucket.b_{d}\",\"account_id\":\"111122223333\",\"region\":\"eu-north-1\",\"provider_key\":\"aws:v5\",\"type\":\"aws_s3_bucket\",\"config\":{{\"bucket\":\"lz-bucket-{d}\",\"region\":\"eu-north-1\",\"tags\":{{\"env\":\"staging\"}}}}}},",
            .{ i, i },
        );

        // v6 Organizations OU
        try cloud_buf.writer.print(
            "\"222233334444:aws_organizations_organizational_unit:ou-team-{d}\":{{\"id\":\"ou-team-{d}\",\"arn\":\"arn:aws:organizations::111122223333:ou/o-example/ou-team-{d}\",\"name\":\"team-{d}\",\"parent_id\":\"r-0001\",\"tags\":{{\"tier\":\"lz\"}}}}",
            .{ i, i, i, i },
        );
        try tfstate_v6_buf.writer.print(
            "{{\"mode\":\"managed\",\"type\":\"aws_organizations_organizational_unit\",\"name\":\"ou_{d}\",\"instances\":[{{\"schema_version\":1,\"attributes\":{{\"id\":\"ou-team-{d}\",\"arn\":\"arn:aws:organizations::111122223333:ou/o-example/ou-team-{d}\",\"name\":\"team-{d}\",\"parent_id\":\"r-0001\",\"tags\":{{\"tier\":\"lz\"}}}},\"private\":\"e30=\"}}]}}",
            .{ i, i, i, i },
        );
        try ir_buf.writer.print(
            "{{\"id\":\"aws_organizations_organizational_unit.ou_{d}\",\"account_id\":\"222233334444\",\"region\":\"eu-north-1\",\"provider_key\":\"aws:v6\",\"type\":\"aws_organizations_organizational_unit\",\"config\":{{\"name\":\"team-{d}\",\"parent_id\":\"r-0001\",\"tags\":{{\"tier\":\"lz\"}}}}}}",
            .{ i, i },
        );
    }
    try cloud_buf.writer.writeByte('}');
    try tfstate_v5_buf.writer.writeAll("]}");
    try tfstate_v6_buf.writer.writeAll("]}");
    try ir_buf.writer.writeAll("]}");

    try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_path, .data = cloud_buf.written() });

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    // Import both fragmented .tfstate files into the single unified graph DB.
    const imp_v5 = try tfstate.importTfStates(alloc, store, &.{tfstate_v5_buf.written()}, .{
        .account_id = "111122223333",
        .provider_key = "aws:v5",
        .now_sec = 5000,
    });
    const imp_v6 = try tfstate.importTfStates(alloc, store, &.{tfstate_v6_buf.written()}, .{
        .account_id = "222233334444",
        .provider_key = "aws:v6",
        .now_sec = 5000,
    });
    try std.testing.expectEqual(@as(usize, 204), imp_v5.resources_imported + imp_v6.resources_imported);

    const client = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer client.deinit();

    var ir = try ir_mod.parseGraphIR(alloc, ir_buf.written());
    defer ir.deinit();
    var pm = planner.ProviderManager.init(alloc, io, client, &ir, testproviderBin());
    defer pm.deinit();

    // 1. Strict read-only shadow-mode plan -> MUST report ZERO unintended diffs across all 204 v5+v6 resources!
    var shadow_plan = try planner.planGraph(alloc, io, store, &pm, &ir, .{ .shadow_mode = true });
    defer shadow_plan.deinit();
    try std.testing.expectEqual(@as(usize, 204), shadow_plan.items.len);
    try std.testing.expectEqual(@as(usize, 0), shadow_plan.mutationCount());
    try std.testing.expectEqual(@as(usize, 0), shadow_plan.driftCount());

    // 2. Simulate intentional AWS Console tag change on `lz-bucket-7`!
    const drifted_cloud = try std.mem.replaceOwned(
        u8,
        alloc,
        cloud_buf.written(),
        "\"bucket\":\"lz-bucket-7\",\"region\":\"eu-north-1\",\"bucket_domain_name\":\"lz-bucket-7.s3.amazonaws.com\",\"tags\":{\"env\":\"staging\"}",
        "\"bucket\":\"lz-bucket-7\",\"region\":\"eu-north-1\",\"bucket_domain_name\":\"lz-bucket-7.s3.amazonaws.com\",\"tags\":{\"env\":\"console-edited\"}",
    );
    defer alloc.free(drifted_cloud);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_path, .data = drifted_cloud });

    // Re-run shadow-mode plan -> MUST catch the exact 1 console tag drift!
    var drift_plan = try planner.planGraph(alloc, io, store, &pm, &ir, .{ .shadow_mode = true });
    defer drift_plan.deinit();
    try std.testing.expectEqual(@as(usize, 1), drift_plan.driftCount());
    try std.testing.expectEqual(@as(usize, 1), drift_plan.mutationCount());
}

// ============================================================================
// Verification Gate 4: Throttle Resilience Test
// 50 concurrent operations across 10 accounts with account-0 throttled;
// confirms unrelated accounts 1..9 do NOT stall on account-0's saturated queue!
// ============================================================================
test "Verification Gate 4: Throttle Resilience (50 ops across 10 accounts, saturated bucket isolated)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var sched = scheduler.AdaptiveScheduler.init(alloc, io, .{ .capacity = 100, .refill_per_sec = 1000 }, 16);
    defer sched.deinit();

    // Saturate ONLY (account-0, s3): burst=1, refill=8/sec (~125ms per op -> 5 ops take >= 500ms).
    try sched.setBucketOverride("acct-0", "s3", .{ .capacity = 1, .refill_per_sec = 8 });

    const Ctx = struct {
        io: Io,
        start_ns: i96,
        unrelated_done: std.atomic.Value(usize) = .init(0),
        throttled_done: std.atomic.Value(usize) = .init(0),
        unrelated_max_ms: std.atomic.Value(i64) = .init(0),
        throttled_max_ms: std.atomic.Value(i64) = .init(0),
    };
    var ctx = Ctx{ .io = io, .start_ns = Io.Clock.awake.now(io).nanoseconds };

    const accounts = [_][]const u8{
        "acct-0", "acct-1", "acct-2", "acct-3", "acct-4",
        "acct-5", "acct-6", "acct-7", "acct-8", "acct-9",
    };

    var tasks: [50]scheduler.AdaptiveScheduler.Task = undefined;
    for (0..50) |i| {
        tasks[i] = .{
            .id = "op",
            .account_id = accounts[i % 10],
            .type_name = "aws_s3_bucket",
            .ctx = &ctx,
        };
    }

    try sched.runBatch(&tasks, struct {
        fn run(t: scheduler.AdaptiveScheduler.Task) !void {
            const c: *Ctx = @ptrCast(@alignCast(t.ctx));
            const elapsed_ms: i64 = @intCast(@divTrunc(Io.Clock.awake.now(c.io).nanoseconds - c.start_ns, 1_000_000));
            if (std.mem.eql(u8, t.account_id, "acct-0")) {
                _ = c.throttled_max_ms.fetchMax(elapsed_ms, .monotonic);
                _ = c.throttled_done.fetchAdd(1, .monotonic);
            } else {
                _ = c.unrelated_max_ms.fetchMax(elapsed_ms, .monotonic);
                _ = c.unrelated_done.fetchAdd(1, .monotonic);
            }
        }
    }.run);

    try std.testing.expectEqual(@as(usize, 45), ctx.unrelated_done.load(.acquire));
    try std.testing.expectEqual(@as(usize, 5), ctx.throttled_done.load(.acquire));
    // All 45 ops across accounts 1..9 must finish far faster than account 0's throttled queue!
    try std.testing.expect(ctx.unrelated_max_ms.load(.acquire) < 200);
    try std.testing.expect(ctx.throttled_max_ms.load(.acquire) >= 350);
}

// ============================================================================
// Phase 4 Guardrails + Phase 5 Exit Gate: 1,050-node graph local plan < 2s
// ============================================================================
test "Phase 4 Guardrails & Phase 5 Scale Gate: 1,050-node plan < 2s refreshing only 1 dirty node" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    var ir_buf: std.Io.Writer.Allocating = .init(alloc);
    defer ir_buf.deinit();
    try ir_buf.writer.writeAll("{\"ir_version\":1,\"nodes\":[");

    const total_nodes: usize = 1050;
    for (0..total_nodes) |i| {
        if (i > 0) try ir_buf.writer.writeByte(',');
        const nid = try std.fmt.allocPrint(alloc, "acct-{d}/bucket-{d}", .{ i % 10, i });
        defer alloc.free(nid);
        const acct = try std.fmt.allocPrint(alloc, "10000000000{d}", .{i % 10});
        defer alloc.free(acct);
        const cfg_clean = try std.fmt.allocPrint(alloc, "{{\"bucket\":\"b-{d}\"}}", .{i});
        defer alloc.free(cfg_clean);
        const live = try std.fmt.allocPrint(alloc, "{{\"id\":\"b-{d}\",\"bucket\":\"b-{d}\"}}", .{ i, i });
        defer alloc.free(live);

        try store.upsertNode(.{
            .node_id = nid,
            .account_id = acct,
            .region = "eu-north-1",
            .provider_key = "aws:mock",
            .type_name = "aws_s3_bucket",
            .desired_config_json = cfg_clean,
            .live_state_json = live,
            .status = .CLEAN,
            .last_observed_at = executor.nowUnixSeconds(io),
        });

        // Modify ONLY node 500 in the desired IR!
        if (i == 500) {
            try ir_buf.writer.print(
                "{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"eu-north-1\",\"type\":\"aws_s3_bucket\",\"config\":{{\"bucket\":\"b-500\",\"tags\":{{\"dirty\":\"yes\"}}}}}}",
                .{ nid, acct },
            );
        } else {
            try ir_buf.writer.print(
                "{{\"id\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"eu-north-1\",\"type\":\"aws_s3_bucket\",\"config\":{s}}}",
                .{ nid, acct, cfg_clean },
            );
        }
    }
    try ir_buf.writer.writeAll("]}");

    var ir = try ir_mod.parseGraphIR(alloc, ir_buf.written());
    defer ir.deinit();

    var plan = try planner.planGraph(alloc, io, store, null, &ir, .{});
    defer plan.deinit();

    // Must complete in < 2 seconds and detect ONLY the 1 dirty node!
    try std.testing.expectEqual(@as(usize, total_nodes), plan.items.len);
    try std.testing.expectEqual(@as(usize, 1), plan.mutationCount());
    try std.testing.expect(plan.local_eval_ns < 2_000_000_000);

    // Blast-radius guardrail: max_accounts = 1 passes for 1 touched account, but protected_types blocks DELETE.
    try plan.enforcePolicy(.{ .max_accounts = 1 });

    var destroy_plan = try planner.planGraph(alloc, io, store, null, &ir, .{ .destroy_all = true });
    defer destroy_plan.deinit();
    try std.testing.expectError(
        error.BlastRadiusExceeded,
        destroy_plan.enforcePolicy(.{ .max_accounts = 2 }),
    );
    try std.testing.expectError(
        error.ProtectedResourceBlocked,
        destroy_plan.enforcePolicy(.{ .protected_types = &.{"aws_s3_bucket"} }),
    );
}

// ============================================================================
// Verification Gate 5: Complex Drift (Out-of-Band Deletion) + Cascading REPLACE
// + Surgical IR Removal in a single apply
// ============================================================================
test "Verification Gate 5: Out-of-band deletion recreation, cascading ForceNew REPLACE, and surgical DELETE" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(tmp_path);

    const db_path = try std.fmt.allocPrint(alloc, "{s}/gate5.db", .{tmp_path});
    defer alloc.free(db_path);
    const cloud_file = try std.fmt.allocPrint(alloc, "{s}/cloud.json", .{tmp_path});
    defer alloc.free(cloud_file);

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    const ir_v1_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{
        \\      "id": "net/vpc", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_vpc", "config": {{ "cidr_block": "10.55.0.0/16" }}
        \\    }},
        \\    {{
        \\      "id": "net/subnet", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_subnet",
        \\      "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.55.1.0/24" }}
        \\    }},
        \\    {{
        \\      "id": "net/rt", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_route_table",
        \\      "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }} }}
        \\    }},
        \\    {{
        \\      "id": "net/rta", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_route_table_association",
        \\      "config": {{
        \\        "subnet_id": {{ "$ref": "net/subnet", "attr": "id" }},
        \\        "route_table_id": {{ "$ref": "net/rt", "attr": "id" }}
        \\      }}
        \\    }},
        \\    {{
        \\      "id": "app/bucket/drift", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{ "bucket": "gate5-deleted-oob", "tags": {{ "env": "v1" }} }}
        \\    }},
        \\    {{
        \\      "id": "app/bucket/remove", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{ "bucket": "gate5-removed-in-v2", "tags": {{ "env": "v1" }} }}
        \\    }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(ir_v1_json);

    var ir_v1 = try ir_mod.parseGraphIR(alloc, ir_v1_json);
    defer ir_v1.deinit();

    var pm1 = planner.ProviderManager.init(alloc, io, shim, &ir_v1, null);
    defer pm1.deinit();

    var p1 = try planner.planGraph(alloc, io, store, &pm1, &ir_v1, .{});
    defer p1.deinit();
    const s1 = try executor.applyPlan(alloc, io, store, &pm1, &ir_v1, &p1, .{ .run_id = "gate5-v1" });
    try std.testing.expectEqual(@as(usize, 6), s1.created);

    // 1. Out-of-band cloud deletion: delete "gate5-deleted-oob" directly from cloud_file!
    {
        const raw = try Io.Dir.cwd().readFileAlloc(io, cloud_file, alloc, .limited(8 * 1024 * 1024));
        defer alloc.free(raw);
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw, .{});
        defer parsed.deinit();
        var root_obj = &parsed.value.object;
        var key_to_rm: ?[]const u8 = null;
        var it = root_obj.iterator();
        while (it.next()) |e| {
            if (std.mem.indexOf(u8, e.key_ptr.*, "gate5-deleted-oob") != null) {
                key_to_rm = e.key_ptr.*;
                break;
            }
        }
        try std.testing.expect(key_to_rm != null);
        _ = root_obj.orderedRemove(key_to_rm.?);
        const updated = try ir_mod.stringifyValue(alloc, parsed.value);
        defer alloc.free(updated);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_file, .data = updated });
    }

    // Observer must detect out-of-band deletion (live_state_json -> null, status -> DRIFTED).
    const obs_res = try observer.runObserveSweep(alloc, io, store, &pm1, .{});
    try std.testing.expectEqual(@as(usize, 1), obs_res.drifted);

    var p_oob = try planner.planGraph(alloc, io, store, &pm1, &ir_v1, .{});
    defer p_oob.deinit();
    try std.testing.expectEqual(@as(usize, 1), p_oob.mutationCount());
    try std.testing.expectEqual(@as(usize, 1), p_oob.driftCount());
    const s_oob = try executor.applyPlan(alloc, io, store, &pm1, &ir_v1, &p_oob, .{ .run_id = "gate5-oob" });
    try std.testing.expectEqual(@as(usize, 1), s_oob.created);

    // 2. Multi-version IR evolution (v1 -> v2):
    //    - net/subnet CIDR changed -> ForceNew REPLACE cascading to net/rta (REPLACE x2)
    //    - app/bucket/drift tags updated in-place (UPDATE x1)
    //    - app/bucket/remove omitted from IR -> surgical DELETE (DELETE x1)
    const ir_v2_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{
        \\      "id": "net/vpc", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_vpc", "config": {{ "cidr_block": "10.55.0.0/16" }}
        \\    }},
        \\    {{
        \\      "id": "net/subnet", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_subnet",
        \\      "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.55.2.0/24" }}
        \\    }},
        \\    {{
        \\      "id": "net/rt", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_route_table",
        \\      "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }} }}
        \\    }},
        \\    {{
        \\      "id": "net/rta", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_route_table_association",
        \\      "config": {{
        \\        "subnet_id": {{ "$ref": "net/subnet", "attr": "id" }},
        \\        "route_table_id": {{ "$ref": "net/rt", "attr": "id" }}
        \\      }}
        \\    }},
        \\    {{
        \\      "id": "app/bucket/drift", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{ "bucket": "gate5-deleted-oob", "tags": {{ "env": "v2" }} }}
        \\    }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(ir_v2_json);

    var ir_v2 = try ir_mod.parseGraphIR(alloc, ir_v2_json);
    defer ir_v2.deinit();

    var pm2 = planner.ProviderManager.init(alloc, io, shim, &ir_v2, null);
    defer pm2.deinit();

    var p2 = try planner.planGraph(alloc, io, store, &pm2, &ir_v2, .{});
    defer p2.deinit();
    const s2 = try executor.applyPlan(alloc, io, store, &pm2, &ir_v2, &p2, .{ .run_id = "gate5-v2" });
    try std.testing.expectEqual(@as(usize, 2), s2.replaced);
    try std.testing.expectEqual(@as(usize, 1), s2.updated);
    try std.testing.expectEqual(@as(usize, 1), s2.deleted);

    // Final full refresh must be zero-diff!
    var p_clean = try planner.planGraph(alloc, io, store, &pm2, &ir_v2, .{ .force_refresh = true });
    defer p_clean.deinit();
    try std.testing.expectEqual(@as(usize, 0), p_clean.mutationCount());
    try std.testing.expectEqual(@as(usize, 0), p_clean.driftCount());
}

// ============================================================================
// Verification Gate 6: Production Hardening Pack & Warm tfshim Unix Daemon
// - Pillar 1A: --max-age staleness fail-safe auto-refreshes stale clean nodes
// - Pillar 1B: max_mutations / max_deletes / max_replaces / allowed_prefixes
// - Pillar 1C: SHA-256 plan receipt write + verify + TOCTOU tamper rejection
// - Pillar 2 : Warm `tfshim --listen` Unix socket reused across 2 clients
// ============================================================================
test "Verification Gate 6: Production Hardening (--max-age, RBAC, receipts) + Warm Unix Daemon" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate6-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate6-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_file);
    defer Io.Dir.cwd().deleteFile(io, cloud_file) catch {};

    const receipt_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate6-plan-{d}.json", .{tag});
    defer alloc.free(receipt_file);
    defer Io.Dir.cwd().deleteFile(io, receipt_file) catch {};

    const sock_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate6-{d}.sock", .{tag});
    defer alloc.free(sock_path);
    defer Io.Dir.cwd().deleteFile(io, sock_path) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    // Launch a real warm `tfshim --listen <sock>` daemon process.
    var daemon = try std.process.spawn(io, .{
        .argv = &.{ tfshimBin(), "--listen", sock_path },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer daemon.kill(io);

    // Wait briefly for the Unix socket file to appear.
    var waited_ms: usize = 0;
    while (waited_ms < 5000) : (waited_ms += 25) {
        if (Io.Dir.cwd().statFile(io, sock_path, .{})) |_| break else |_| {}
        Io.sleep(io, Io.Duration.fromMilliseconds(25), .awake) catch break;
    }

    const ir_v1_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{
        \\      "id": "team-a/bucket/one", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{ "bucket": "gate6-b1", "tags": {{ "env": "prod" }} }}
        \\    }},
        \\    {{
        \\      "id": "team-b/bucket/two", "account_id": "111122223333", "region": "eu-north-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{ "bucket": "gate6-b2", "tags": {{ "env": "prod" }} }}
        \\    }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(ir_v1_json);

    var ir_v1 = try ir_mod.parseGraphIR(alloc, ir_v1_json);
    defer ir_v1.deinit();

    // --- Client Session #1 over Unix socket: plan, enforce RBAC/guardrails, write receipt, apply ---
    {
        const client1 = try shim_mod.Client.initUnix(alloc, io, sock_path);
        defer client1.deinit();

        var pm1 = planner.ProviderManager.init(alloc, io, client1, &ir_v1, null);
        defer pm1.deinit();

        var p1 = try planner.planGraph(alloc, io, store, &pm1, &ir_v1, .{});
        defer p1.deinit();
        try std.testing.expectEqual(@as(usize, 2), p1.mutationCount());

        // Pillar 1B: Guardrails & RBAC ownership prefix checks
        try std.testing.expectError(error.MaxMutationsExceeded, p1.enforcePolicy(.{ .max_mutations = 1 }));
        try std.testing.expectError(error.PrefixNotAllowed, p1.enforcePolicy(.{ .allowed_prefixes = &.{"team-a/"} }));
        try p1.enforcePolicy(.{
            .max_mutations = 2,
            .max_deletes = 0,
            .max_replaces = 0,
            .allowed_prefixes = &.{ "team-a/", "team-b/" },
        });

        // Pillar 1C: Write deterministic SHA-256 plan receipt and verify it passes
        _ = try p1.writePlanReceipt(alloc, io, receipt_file);
        try p1.verifyPlanReceipt(alloc, io, receipt_file);

        const s1 = try executor.applyPlan(alloc, io, store, &pm1, &ir_v1, &p1, .{ .run_id = "gate6-s1" });
        try std.testing.expectEqual(@as(usize, 2), s1.created);
    }

    // --- Client Session #2 over SAME warm Unix socket daemon (zero provider restart!) ---
    {
        const client2 = try shim_mod.Client.initUnix(alloc, io, sock_path);
        defer client2.deinit();

        var pm2 = planner.ProviderManager.init(alloc, io, client2, &ir_v1, null);
        defer pm2.deinit();

        // Simulate silent out-of-band cloud drift on team-a/bucket/one WITHOUT running observer!
        {
            const raw_cloud = try Io.Dir.cwd().readFileAlloc(io, cloud_file, alloc, .limited(8 * 1024 * 1024));
            defer alloc.free(raw_cloud);
            var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw_cloud, .{});
            defer parsed.deinit();
            var mutated = false;
            var it = parsed.value.object.iterator();
            while (it.next()) |e| {
                if (std.mem.indexOf(u8, e.key_ptr.*, "gate6-b1") != null) {
                    if (e.value_ptr.*.object.getPtr("tags")) |tags_val| {
                        if (tags_val.*.object.getPtr("env")) |env_val| {
                            env_val.* = .{ .string = "console-tampered" };
                            mutated = true;
                            break;
                        }
                    }
                }
            }
            try std.testing.expect(mutated);
            const drifted_cloud = try ir_mod.stringifyValue(alloc, parsed.value);
            defer alloc.free(drifted_cloud);
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_file, .data = drifted_cloud });
        }

        // Safe default (no active `substate observe` heartbeat): plan MUST fail safe to full live
        // refresh and immediately catch the out-of-band cloud drift on team-a/bucket/one!
        {
            var p_no_obs = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{});
            defer p_no_obs.deinit();
            try std.testing.expect(!p_no_obs.observer_active);
            try std.testing.expect(!p_no_obs.fast_path_enabled);
            try std.testing.expectEqual(@as(usize, 2), p_no_obs.refreshed_count);
            try std.testing.expectEqual(@as(usize, 1), p_no_obs.driftCount());
            try std.testing.expectEqual(@as(usize, 1), p_no_obs.mutationCount());
        }

        // Register an active `substate observe` heartbeat -> fast-path automatically enables!
        const obs_now = executor.nowUnixSeconds(io);
        try store.recordObserverHeartbeat("test-observer", "poll", true, obs_now, obs_now, 300);

        // With active observer + large max_age (3600s), nodes are fresh -> fast-path 0 refreshed!
        var p_fresh = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{ .max_age_sec = 3600 });
        defer p_fresh.deinit();
        try std.testing.expect(p_fresh.observer_active);
        try std.testing.expect(p_fresh.fast_path_enabled);
        try std.testing.expectEqual(@as(usize, 0), p_fresh.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_fresh.mutationCount());

        // Backdate team-b/bucket/two (undrifted) to >1h ago -> default PlanOptions{} (1h max-age)
        // MUST auto-refresh it even with active observer, confirm zero drift, and bump last_observed_at!
        var node_b = (try store.getNode(alloc, "team-b/bucket/two")).?;
        defer node_b.deinit(alloc);
        const very_old_ts = executor.nowUnixSeconds(io) - (planner.DEFAULT_MAX_AGE_SEC + 60);
        try store.updateObservedState(
            "team-b/bucket/two",
            node_b.live_state_json,
            node_b.private_state_blob,
            node_b.identity_json,
            .CLEAN,
            very_old_ts,
        );
        var p_default_stale = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{});
        defer p_default_stale.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_default_stale.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_default_stale.mutationCount());
        var p_default_fresh = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{});
        defer p_default_fresh.deinit();
        try std.testing.expectEqual(@as(usize, 0), p_default_fresh.refreshed_count);

        // Backdate team-a/bucket/one's last_observed_at to 1000s ago -> max_age_sec=600 MUST refresh it!
        var node_a = (try store.getNode(alloc, "team-a/bucket/one")).?;
        defer node_a.deinit(alloc);
        const old_ts = executor.nowUnixSeconds(io) - 1000;
        try store.updateObservedState(
            "team-a/bucket/one",
            node_a.live_state_json,
            node_a.private_state_blob,
            node_a.identity_json,
            .CLEAN,
            old_ts,
        );

        var p_stale = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{ .max_age_sec = 600 });
        defer p_stale.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_stale.refreshed_count);
        try std.testing.expectEqual(@as(usize, 1), p_stale.driftCount());
        try std.testing.expectEqual(@as(usize, 1), p_stale.mutationCount());

        // Expire the observer heartbeat (simulating a crashed/dead observe daemon) -> default plan
        // MUST immediately fail safe back to full live refresh without waiting 24h!
        try store.recordObserverHeartbeat("test-observer", "poll", true, obs_now - 600, obs_now - 600, 60);
        {
            var p_dead_obs = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{});
            defer p_dead_obs.deinit();
            try std.testing.expect(!p_dead_obs.observer_active);
            try std.testing.expect(!p_dead_obs.fast_path_enabled);
            try std.testing.expectEqual(@as(usize, 2), p_dead_obs.refreshed_count);
            try std.testing.expectEqual(@as(usize, 1), p_dead_obs.driftCount());
        }

        // Pillar 1C: Old receipt from creation MUST be rejected with PlanDigestMismatch!
        try std.testing.expectError(error.PlanDigestMismatch, p_stale.verifyPlanReceipt(alloc, io, receipt_file));

        // Pillar 1B: Destroy plan must trigger MaxDeletesExceeded when max_deletes=0!
        var p_del = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{ .destroy_all = true });
        defer p_del.deinit();
        try std.testing.expectEqual(@as(usize, 2), p_del.deleteCount());
        try std.testing.expectError(error.MaxDeletesExceeded, p_del.enforcePolicy(.{ .max_deletes = 0 }));
    }
}

// ============================================================================
// Verification Gate 7: Stripe Idempotency Keys + Cloudflare Canary Circuit
// Breaker & Catastrophic Shrinking-Graph Delete-Ratio Guardrail
// ============================================================================
test "Verification Gate 7: Stripe Idempotency + Cloudflare Canary Circuit Breaker & Shrinking-Graph Guardrail" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate7-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate7-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_file);
    defer Io.Dir.cwd().deleteFile(io, cloud_file) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    const ir_v1_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "dev/b1", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "g7-dev-1", "tags": {{ "v": "1" }} }} }},
        \\    {{ "id": "staging/b2", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "g7-stg-2", "tags": {{ "v": "1" }} }} }},
        \\    {{ "id": "prod/b3", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "g7-prd-3", "tags": {{ "v": "1" }} }} }},
        \\    {{ "id": "prod/b4", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "g7-prd-4", "tags": {{ "v": "1" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(ir_v1_json);

    var ir_v1 = try ir_mod.parseGraphIR(alloc, ir_v1_json);
    defer ir_v1.deinit();
    var pm = planner.ProviderManager.init(alloc, io, shim, &ir_v1, null);
    defer pm.deinit();

    // 1. Staged by-env rollout (dev -> staging -> prod = 3 waves) with Stripe idempotency key!
    var p1 = try planner.planGraph(alloc, io, store, &pm, &ir_v1, .{});
    defer p1.deinit();
    const fp1 = resilience.computeRequestFingerprint("apply", ir_v1_json, "by-env");
    const s1 = try executor.applyPlan(alloc, io, store, &pm, &ir_v1, &p1, .{
        .run_id = "g7-run-1",
        .idempotency_key = "idem-gate7-v1",
        .idempotency_fingerprint = &fp1,
        .rollout = .{ .mode = .by_env },
    });
    try std.testing.expect(!s1.replayed);
    try std.testing.expectEqual(@as(usize, 4), s1.created);
    try std.testing.expectEqual(@as(usize, 3), s1.waves_total);
    try std.testing.expectEqual(@as(usize, 3), s1.waves_completed);

    // 2. Stripe Idempotency Exact Replay -> returns cached summary immediately with replayed=true!
    const s1_replay = try executor.applyPlan(alloc, io, store, &pm, &ir_v1, &p1, .{
        .run_id = "g7-run-1-retry",
        .idempotency_key = "idem-gate7-v1",
        .idempotency_fingerprint = &fp1,
        .rollout = .{ .mode = .by_env },
    });
    try std.testing.expect(s1_replay.replayed);
    try std.testing.expectEqual(@as(usize, 4), s1_replay.created);

    // 3. Stripe Idempotency Conflict -> reusing SAME key with DIFFERENT fingerprint MUST fail!
    const fp_other = resilience.computeRequestFingerprint("apply", "{\"different\":true}", "by-env");
    try std.testing.expectError(
        error.IdempotencyKeyConflict,
        executor.applyPlan(alloc, io, store, &pm, &ir_v1, &p1, .{
            .run_id = "g7-run-conflict",
            .idempotency_key = "idem-gate7-v1",
            .idempotency_fingerprint = &fp_other,
        }),
    );

    // 4. Cloudflare Catastrophic Shrinking-Graph Guardrail (0-row IR generator bug!):
    const empty_ir_json = try std.fmt.allocPrint(alloc,
        \\{{"ir_version":1,"providers":{{"aws:111122223333":{{"binary":"{s}","args":["-protocol","5"],"config":{{"region":"eu-north-1","account_id":"111122223333","state_file":"{s}"}}}}}},"nodes":[]}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(empty_ir_json);
    var empty_ir = try ir_mod.parseGraphIR(alloc, empty_ir_json);
    defer empty_ir.deinit();
    var p_empty = try planner.planGraph(alloc, io, store, &pm, &empty_ir, .{});
    defer p_empty.deinit();
    try std.testing.expectEqual(@as(usize, 4), p_empty.deleteCount());
    try std.testing.expectError(
        error.CatastrophicDeleteRatioExceeded,
        p_empty.enforcePolicy(.{ .max_delete_ratio_pct = 20 }),
    );

    // 5. Cloudflare Canary Circuit Breaker:
    //    Mutate all 4 nodes to v=2 with --rollout by_env (dev -> staging -> prod),
    //    inject a failure on Wave 0 (dev/b1) -> MUST trip CircuitBreakerTripped and NEVER touch prod!
    const ir_v2_json = try std.mem.replaceOwned(u8, alloc, ir_v1_json, "\"v\": \"1\"", "\"v\": \"2\"");
    defer alloc.free(ir_v2_json);
    var ir_v2 = try ir_mod.parseGraphIR(alloc, ir_v2_json);
    defer ir_v2.deinit();
    var p2 = try planner.planGraph(alloc, io, store, &pm, &ir_v2, .{});
    defer p2.deinit();
    try std.testing.expectEqual(@as(usize, 4), p2.mutationCount());

    const BreakerCtx = struct {
        prod_touched: std.atomic.Value(bool) = .init(false),
        fn failDev(node_id: []const u8, _: i64, ctx: ?*anyopaque) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.startsWith(u8, node_id, "prod/")) {
                self.prod_touched.store(true, .release);
            }
            if (std.mem.eql(u8, node_id, "dev/b1")) {
                return error.InjectedCanaryFailure;
            }
        }
    };
    var bctx = BreakerCtx{};
    try std.testing.expectError(
        error.CircuitBreakerTripped,
        executor.applyPlan(alloc, io, store, &pm, &ir_v2, &p2, .{
            .run_id = "g7-canary-trip",
            .rollout = .{ .mode = .by_env, .halt_on_failure = true },
            .on_before_apply = BreakerCtx.failDev,
            .hook_ctx = &bctx,
        }),
    );
    // Prod MUST remain 100% untouched after dev canary tripped the circuit breaker!
    try std.testing.expect(!bctx.prod_touched.load(.acquire));
}

// ============================================================================
// Verification Gate 8: Netflix Chaos Monkey Multi-Seed Fault Injection &
// Exponential-Backoff Self-Healing + Idempotent Crash Recovery
// ============================================================================
test "Verification Gate 8: Netflix Chaos Monkey (Transient RPC Retries + Crash Self-Healing)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate9-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate9-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_file);
    defer Io.Dir.cwd().deleteFile(io, cloud_file) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    const ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "net/vpc", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_vpc", "config": {{ "cidr_block": "10.99.0.0/16" }} }},
        \\    {{ "id": "net/sub1", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_subnet", "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.99.1.0/24" }} }},
        \\    {{ "id": "net/sub2", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_subnet", "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.99.2.0/24" }} }},
        \\    {{ "id": "app/b1", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "g9-chaos-b1", "tags": {{ "v": "1" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(ir_json);

    var ir = try ir_mod.parseGraphIR(alloc, ir_json);
    defer ir.deinit();
    var pm = planner.ProviderManager.init(alloc, io, shim, &ir, null);
    defer pm.deinit();

    // 1. Inject 60% transient RPC failure rate with deterministic seed -> backoff retry MUST converge 100%!
    var p1 = try planner.planGraph(alloc, io, store, &pm, &ir, .{});
    defer p1.deinit();
    const s1 = try executor.applyPlan(alloc, io, store, &pm, &ir, &p1, .{
        .run_id = "g9-rpc-chaos",
        .chaos = .{
            .enabled = true,
            .seed = 424242,
            .rpc_fail_rate_pct = 60,
            .max_latency_ms = 5,
            .max_retries = 12,
            .base_backoff_ms = 2,
        },
    });
    try std.testing.expectEqual(@as(usize, 4), s1.created);
    try std.testing.expect(s1.chaos.injected_rpc_failures > 0);
    try std.testing.expect(s1.chaos.retries_performed >= s1.chaos.injected_rpc_failures);

    // 2. Inject a fatal post-apply crash under a Stripe idempotency key -> leaves node IN_FLIGHT;
    //    retrying with the SAME idempotency key heals IN_FLIGHT via WAL reconciliation and converges cleanly!
    const ir_v2_json = try std.mem.replaceOwned(u8, alloc, ir_json, "\"v\": \"1\"", "\"v\": \"2\"");
    defer alloc.free(ir_v2_json);
    var ir_v2 = try ir_mod.parseGraphIR(alloc, ir_v2_json);
    defer ir_v2.deinit();
    var p2 = try planner.planGraph(alloc, io, store, &pm, &ir_v2, .{});
    defer p2.deinit();
    const fp2 = resilience.computeRequestFingerprint("apply", ir_v2_json, "all");

    try std.testing.expectError(
        error.ChaosInjectedCrash,
        executor.applyPlan(alloc, io, store, &pm, &ir_v2, &p2, .{
            .run_id = "g9-crash-1",
            .idempotency_key = "idem-gate9-heal",
            .idempotency_fingerprint = &fp2,
            .chaos = .{ .enabled = true, .seed = 999, .crash_rate_pct = 100 },
        }),
    );

    // Re-plan & re-apply with SAME idempotency key after crash -> heals IN_FLIGHT & completes!
    const healed = try executor.reconcileInFlight(alloc, io, store, &pm);
    try std.testing.expectEqual(@as(usize, 1), healed);

    var p2_retry = try planner.planGraph(alloc, io, store, &pm, &ir_v2, .{});
    defer p2_retry.deinit();
    const s2 = try executor.applyPlan(alloc, io, store, &pm, &ir_v2, &p2_retry, .{
        .run_id = "g9-crash-2",
        .idempotency_key = "idem-gate9-heal",
        .idempotency_fingerprint = &fp2,
    });
    try std.testing.expect(!s2.replayed);

    // Final refresh must be 100% zero-diff!
    var p_final = try planner.planGraph(alloc, io, store, &pm, &ir_v2, .{ .force_refresh = true });
    defer p_final.deinit();
    try std.testing.expectEqual(@as(usize, 0), p_final.mutationCount());
}

// ============================================================================
// Verification Gate 9: Resilience Hardening Regression Suite (Findings 1–12)
// ============================================================================
test "Verification Gate 9: Resilience Hardening Regression Suite (Findings 1-12)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate10-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate10-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_file);
    defer Io.Dir.cwd().deleteFile(io, cloud_file) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    // ------------------------------------------------------------------------
    // Finding 1: Fenced reconcileNodeState & observer guards vs active leases/IN_FLIGHT
    // ------------------------------------------------------------------------
    try store.upsertNode(.{
        .node_id = "f1/node",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:1",
        .type_name = "aws_s3_bucket",
    });
    const t0 = executor.nowUnixSeconds(io);
    var lease1 = try store.acquireSubgraphLease(alloc, &.{"f1/node"}, "run-active", t0, 30);
    defer lease1.deinit(alloc);
    try store.beginApplyIntent("f1-int-1", "run-active", "f1/node", lease1.fencing_token, .CREATE, "{}", t0 + 1);

    // Unfenced reconcile while lease is active MUST return SubgraphLocked!
    try std.testing.expectError(
        error.SubgraphLocked,
        store.reconcileNodeState("f1/node", null, null, "{\"id\":\"evil\"}", null, null, .CLEAN, t0 + 2),
    );
    // Background observer writes MUST NOT overwrite IN_FLIGHT or actively leased nodes!
    try store.updateObservedState("f1/node", "{\"id\":\"observer\"}", null, null, .DRIFTED, t0 + 2);
    try store.markNodeStatus("f1/node", .DRIFTED, t0 + 2);
    {
        var n = (try store.getNode(alloc, "f1/node")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.IN_FLIGHT, n.status);
        try std.testing.expect(n.live_state_json == null);
    }

    // ------------------------------------------------------------------------
    // Finding 2: HeartbeatCtx sets lease_lost on renewLease failure (fail-closed)
    // ------------------------------------------------------------------------
    try store.releaseLease("run-active");
    var hb = executor.HeartbeatCtx{
        .io = io,
        .store = store,
        .run_id = "run-active",
        .fencing_token = lease1.fencing_token,
        .ttl_sec = 3, // interval_sec = 1s
    };
    const hb_thread = try std.Thread.spawn(.{}, executor.HeartbeatCtx.run, .{&hb});
    hb_thread.join();
    try std.testing.expect(hb.lease_lost.load(.acquire));

    // Reconcile f1/node cleanly after lease release so we can proceed.
    try store.reconcileNodeState("f1/node", "f1-int-1", null, null, null, null, .CLEAN, t0 + 40);

    // ------------------------------------------------------------------------
    // Findings 3 & 11: Short IN_PROGRESS idempotency TTL (no 24h SIGKILL lockout)
    //                  & completeIdempotencyKey honors short retention TTL
    // ------------------------------------------------------------------------
    {
        var b1 = try store.beginIdempotencyKey(alloc, "f3-key", "fp-a", "run-1", 5000, 30);
        defer b1.deinit(alloc);
        try std.testing.expect(b1 == .acquired);
        // Active renewal extends IN_PROGRESS lease to 5050
        try store.renewIdempotencyKey("f3-key", "run-1", 5020, 30);
        try std.testing.expectError(error.IdempotencyKeyInProgress, store.beginIdempotencyKey(alloc, "f3-key", "fp-a", "run-2", 5045, 30));
        // After simulated SIGKILL (no renewal), key unlocks at t=5055 instead of 24h later!
        var b2 = try store.beginIdempotencyKey(alloc, "f3-key", "fp-a", "run-2", 5055, 30);
        defer b2.deinit(alloc);
        try std.testing.expect(b2 == .acquired);
        // Completing with short retention_ttl_sec = 60 replays at 5100 and expires at 5120 (NOT 86400s!).
        try store.completeIdempotencyKey("f3-key", "run-2", "COMPLETED", "COMPLETED", "{\"created\":1}", 5056, 60);
        var b3 = try store.beginIdempotencyKey(alloc, "f3-key", "fp-a", "run-3", 5100, 30);
        defer b3.deinit(alloc);
        try std.testing.expect(b3 == .replayed);
        var b4 = try store.beginIdempotencyKey(alloc, "f3-key", "fp-a", "run-4", 5120, 30);
        defer b4.deinit(alloc);
        try std.testing.expect(b4 == .acquired);
    }

    // ------------------------------------------------------------------------
    // Finding 5: Partial apply error preserves new_state_json with RECONCILE_NEEDED
    //            + expanded naturalIdAttrForType & arn fallback
    // ------------------------------------------------------------------------
    {
        const probe_lambda = try executor.buildReconcileProbeState(
            alloc,
            "aws_lambda_function",
            "{\"id\":{\"$unknown\":true},\"function_name\":\"my-fn\"}",
        );
        defer alloc.free(probe_lambda);
        try std.testing.expect(std.mem.indexOf(u8, probe_lambda, "\"id\":\"my-fn\"") != null);

        const probe_arn = try executor.buildReconcileProbeState(
            alloc,
            "aws_custom_resource",
            "{\"id\":null,\"arn\":\"arn:aws:svc:eu-north-1:111122223333:res/x\"}",
        );
        defer alloc.free(probe_arn);
        try std.testing.expect(std.mem.indexOf(u8, probe_arn, "\"id\":\"arn:aws:svc:eu-north-1:111122223333:res/x\"") != null);

        const partial_db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-partial-{d}.db", .{tag});
        defer alloc.free(partial_db_path);
        defer Io.Dir.cwd().deleteFile(io, partial_db_path) catch {};

        const partial_sq = try sqlite_mod.SqliteStore.open(alloc, io, partial_db_path);
        const partial_store = partial_sq.graphStore();
        defer partial_store.deinit();

        const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
        defer shim.deinit();

        const partial_ir_json = try std.fmt.allocPrint(alloc,
            \\{{
            \\  "ir_version": 1,
            \\  "providers": {{
            \\    "aws:111122223333": {{
            \\      "binary": "{s}",
            \\      "args": ["-protocol", "5"],
            \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
            \\    }}
            \\  }},
            \\  "nodes": [
            \\    {{
            \\      "id": "partial/bucket",
            \\      "account_id": "111122223333",
            \\      "region": "eu-north-1",
            \\      "type": "aws_s3_bucket",
            \\      "config": {{ "bucket": "partial-err-bucket", "tags": {{ "__test_partial_error": "true" }} }}
            \\    }}
            \\  ]
            \\}}
        , .{ testproviderBin(), cloud_file });
        defer alloc.free(partial_ir_json);

        var partial_ir = try ir_mod.parseGraphIR(alloc, partial_ir_json);
        defer partial_ir.deinit();
        var pm = planner.ProviderManager.init(alloc, io, shim, &partial_ir, null);
        defer pm.deinit();

        var p_part = try planner.planGraph(alloc, io, partial_store, &pm, &partial_ir, .{});
        defer p_part.deinit();
        try std.testing.expectError(
            error.ProviderDiagnosticError,
            executor.applyPlan(alloc, io, partial_store, &pm, &partial_ir, &p_part, .{ .run_id = "partial-run-1" }),
        );
        // Partial state MUST have been persisted with status = RECONCILE_NEEDED (not dropped!).
        var pnode = (try partial_store.getNode(alloc, "partial/bucket")).?;
        defer pnode.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.RECONCILE_NEEDED, pnode.status);
        try std.testing.expect(pnode.live_state_json != null);
        try std.testing.expect(std.mem.indexOf(u8, pnode.live_state_json.?, "partial-err-bucket") != null);

        // Startup reconcileInFlight recovers RECONCILE_NEEDED -> CLEAN!
        const rec_cnt = try executor.reconcileInFlight(alloc, io, partial_store, &pm);
        try std.testing.expectEqual(@as(usize, 1), rec_cnt);
        var pnode2 = (try partial_store.getNode(alloc, "partial/bucket")).?;
        defer pnode2.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, pnode2.status);

        // Finding 12: Graceful shutdown_requested stops apply cleanly with error.Interrupted!
        executor.shutdown_requested.store(true, .release);
        defer executor.shutdown_requested.store(false, .release);
        try std.testing.expectError(
            error.Interrupted,
            executor.applyPlan(alloc, io, partial_store, &pm, &partial_ir, &p_part, .{ .run_id = "sigint-run" }),
        );
    }

    // ------------------------------------------------------------------------
    // Finding 7: DAG-aware buildRolloutWaves across cross-wave $ref & DELETE edges
    // ------------------------------------------------------------------------
    {
        var items = try alloc.alloc(planner.PlannedNode, 2);
        items[0] = .{
            .node_id = try alloc.dupe(u8, "dev/subnet"),
            .account_id = try alloc.dupe(u8, "111122223333"),
            .region = try alloc.dupe(u8, "eu-north-1"),
            .provider_key = try alloc.dupe(u8, "aws:1"),
            .type_name = try alloc.dupe(u8, "aws_subnet"),
            .kind = .resource,
            .action = .CREATE,
        };
        items[1] = .{
            .node_id = try alloc.dupe(u8, "prod/vpc"),
            .account_id = try alloc.dupe(u8, "111122223333"),
            .region = try alloc.dupe(u8, "eu-north-1"),
            .provider_key = try alloc.dupe(u8, "aws:1"),
            .type_name = try alloc.dupe(u8, "aws_vpc"),
            .kind = .resource,
            .action = .CREATE,
        };
        var mock_plan = planner.GraphPlan{
            .alloc = alloc,
            .items = items,
            .dirty_node_ids = try alloc.alloc([]const u8, 0),
            .touched_accounts = try alloc.alloc([]const u8, 0),
            .refreshed_count = 0,
            .local_eval_ns = 0,
        };
        defer mock_plan.deinit();

        const fwd = [_]dag.Edge{.{ .from = "prod/vpc", .to = "dev/subnet" }};
        // Even though dev/subnet is env:dev (wave 0) and prod/vpc is env:prod (wave 1),
        // cross-wave DAG relaxation MUST keep prod/vpc's wave <= dev/subnet's wave!
        const by_env_waves = try resilience.buildRolloutWaves(alloc, &mock_plan, &fwd, &.{}, .{ .mode = .by_env });
        defer {
            for (by_env_waves) |*w| w.deinit(alloc);
            alloc.free(by_env_waves);
        }
        var vpc_w: usize = 99;
        var sub_w: usize = 99;
        for (by_env_waves, 0..) |w, wi| {
            for (w.node_ids) |nid| {
                if (std.mem.eql(u8, nid, "prod/vpc")) vpc_w = wi;
                if (std.mem.eql(u8, nid, "dev/subnet")) sub_w = wi;
            }
        }
        try std.testing.expect(vpc_w <= sub_w);

        // Under canary (count=1), even though dev/subnet appeared first in plan.items,
        // topological canary selection MUST put upstream prod/vpc in Wave 0 and dev/subnet in Wave 1!
        const canary_waves = try resilience.buildRolloutWaves(alloc, &mock_plan, &fwd, &.{}, .{ .mode = .canary, .canary_count = 1 });
        defer {
            for (canary_waves) |*w| w.deinit(alloc);
            alloc.free(canary_waves);
        }
        try std.testing.expectEqual(@as(usize, 2), canary_waves.len);
        try std.testing.expectEqualStrings("prod/vpc", canary_waves[0].node_ids[0]);
        try std.testing.expectEqualStrings("dev/subnet", canary_waves[1].node_ids[0]);
    }

    // ------------------------------------------------------------------------
    // Finding 8: Bounded Client.callRaw RPC timeout returns error.RpcTimeout
    // ------------------------------------------------------------------------
    {
        const sock_path = try std.fmt.allocPrint(alloc, "/tmp/substate-hung-rpc-{d}.sock", .{tag});
        defer alloc.free(sock_path);
        defer Io.Dir.cwd().deleteFile(io, sock_path) catch {};

        const ua = try Io.net.UnixAddress.init(sock_path);
        var server = try ua.listen(io, .{});
        defer server.deinit(io);

        const AcceptCtx = struct {
            io: Io,
            srv: *Io.net.Server,
            done: std.atomic.Value(bool) = .init(false),
            fn run(ctx: *@This()) void {
                var conn = ctx.srv.accept(ctx.io) catch return;
                defer conn.close(ctx.io);
                // Intentionally hold connection open silently without replying until test exits.
                while (!ctx.done.load(.acquire)) {
                    Io.sleep(ctx.io, Io.Duration.fromMilliseconds(20), .awake) catch break;
                }
            }
        };
        var actx = AcceptCtx{ .io = io, .srv = &server };
        const athread = try std.Thread.spawn(.{}, AcceptCtx.run, .{&actx});
        defer {
            actx.done.store(true, .release);
            athread.join();
        }

        const hung_client = try shim_mod.Client.initUnix(alloc, io, sock_path);
        defer hung_client.deinit();
        hung_client.setRpcTimeoutSec(1);

        try std.testing.expectError(error.RpcTimeout, hung_client.callRaw("resource.read", "{}"));
    }

    // ------------------------------------------------------------------------
    // Finding 9: migrateStore safety guards & full-field verifyStoreParity
    // ------------------------------------------------------------------------
    {
        const src_sq = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
        const src = src_sq.graphStore();
        defer src.deinit();
        const dst_sq = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
        const dst = dst_sq.graphStore();
        defer dst.deinit();

        try src.upsertNode(.{
            .node_id = "m/n1",
            .account_id = "111122223333",
            .region = "eu-north-1",
            .provider_key = "aws:1",
            .type_name = "aws_s3_bucket",
            .schema_version = 3,
            .desired_config_json = "{\"bucket\":\"b\"}",
            .live_state_json = "{\"id\":\"b\"}",
            .private_state_blob = "cHJpdjE=",
            .identity_json = "{\"id\":\"b\"}",
            .fencing_token = 9,
        });

        // Active lease on src MUST block migration with ActiveOperationsInProgress!
        var mlease = try src.acquireSubgraphLease(alloc, &.{"m/n1"}, "mig-active", executor.nowUnixSeconds(io), 60);
        defer mlease.deinit(alloc);
        try std.testing.expectError(error.ActiveOperationsInProgress, migrate_mod.migrateStore(alloc, io, src, dst));
        try src.releaseLease("mig-active");

        // Now migrate cleanly -> parity in_sync == true
        const mrep = try migrate_mod.migrateStore(alloc, io, src, dst);
        try std.testing.expect(mrep.parity.in_sync);

        // Mutate private_state_blob on dst -> verifyStoreParity MUST catch the mismatch!
        try dst.upsertNode(.{
            .node_id = "m/n1",
            .account_id = "111122223333",
            .region = "eu-north-1",
            .provider_key = "aws:1",
            .type_name = "aws_s3_bucket",
            .schema_version = 3,
            .desired_config_json = "{\"bucket\":\"b\"}",
            .live_state_json = "{\"id\":\"b\"}",
            .private_state_blob = "RElGRkVSRU5U",
            .identity_json = "{\"id\":\"b\"}",
            .fencing_token = 9,
        });
        const par_bad = try migrate_mod.verifyStoreParity(alloc, src, dst);
        try std.testing.expect(!par_bad.in_sync);
        try std.testing.expectEqual(@as(usize, 1), par_bad.mismatched_nodes);
    }
}

// ============================================================================
// Verification Gate 8 (R-08 & Bug 2/3 Regressions):
// 1. Real OS SIGKILL subprocess with IN_PROGRESS idempotency key -> expires after
//    short lease TTL (NOT 24h), recovers cleanly with zero duplicates, then replays!
// 2. Warm Unix-socket `tfshim --listen` daemon crash/SIGKILL & restart recovery,
//    plus `--metrics-out` JSONL & Prometheus SLI export verification!
// 3. Bug 2 regression: REPLACE parent + DELETE/REPLACE child cross-wave ordering.
// 4. Bug 3 regression: max_wave_failures > 0 tolerates bounded wave failures before
//    tripping CircuitBreakerTripped.
// ============================================================================
test "Verification Gate 8 (R-08): Real OS SIGKILL idempotency recovery, warm daemon restart, and Bug 2/3 regressions" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tmp = try makeTempDir(alloc, io, "r08");
    defer alloc.free(tmp);

    // ------------------------------------------------------------------------
    // Part A: Real OS SIGKILL subprocess with IN_PROGRESS idempotency key
    // ------------------------------------------------------------------------
    {
        const db_path = try std.fmt.allocPrint(alloc, "{s}/sigkill-idem.db", .{tmp});
        defer alloc.free(db_path);
        const cloud_path = try std.fmt.allocPrint(alloc, "{s}/sigkill-cloud.json", .{tmp});
        defer alloc.free(cloud_path);
        const ir_path = try std.fmt.allocPrint(alloc, "{s}/sigkill-ir.json", .{tmp});
        defer alloc.free(ir_path);
        const jsonl_path = try std.fmt.allocPrint(alloc, "{s}/sli.jsonl", .{tmp});
        defer alloc.free(jsonl_path);

        const ir_json = try std.fmt.allocPrint(alloc,
            \\{{
            \\  "ir_version": 1,
            \\  "providers": {{
            \\    "aws:111122223333": {{
            \\      "binary": "{s}",
            \\      "args": ["-protocol", "6"],
            \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
            \\    }}
            \\  }},
            \\  "nodes": [
            \\    {{
            \\      "id": "r08/s3-1",
            \\      "account_id": "111122223333",
            \\      "region": "eu-north-1",
            \\      "type": "aws_s3_bucket",
            \\      "config": {{ "bucket": "r08-sigkill-b1", "region": "eu-north-1" }}
            \\    }},
            \\    {{
            \\      "id": "r08/s3-2",
            \\      "account_id": "111122223333",
            \\      "region": "eu-north-1",
            \\      "type": "aws_s3_bucket",
            \\      "config": {{ "bucket": "r08-sigkill-b2", "region": "eu-north-1" }}
            \\    }}
            \\  ]
            \\}}
        , .{ testproviderBin(), cloud_path });
        defer alloc.free(ir_json);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = ir_path, .data = ir_json });

        // 1. Spawn real `substate apply` with SUBSTATE_CHAOS_KILL_AFTER_APPLY=1 and an idempotency key.
        //    It will SIGKILL itself mid-apply after writing IN_FLIGHT WAL + IN_PROGRESS idempotency lock!
        {
            var child = try std.process.spawn(io, .{
                .argv = &.{
                    "/usr/bin/env",
                    "SUBSTATE_CHAOS_KILL_AFTER_APPLY=1",
                    substateBin(),
                    "apply",
                    ir_path,
                    "--db",
                    db_path,
                    "--tfshim",
                    tfshimBin(),
                    "--idempotency-key",
                    "r08-sigkill-key",
                    "--lease-ttl",
                    "2",
                    "--run-id",
                    "r08-kill-1",
                },
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .ignore,
            });
            const term = try child.wait(io);
            switch (term) {
                .signal => {},
                else => return error.TestUnexpectedResult,
            }
        }

        // 2. Immediately attempting the same idempotency key while lease is still active MUST fail
        //    (IdempotencyKeyInProgress -> non-zero exit).
        {
            var child = try std.process.spawn(io, .{
                .argv = &.{
                    substateBin(),
                    "apply",
                    ir_path,
                    "--db",
                    db_path,
                    "--tfshim",
                    tfshimBin(),
                    "--idempotency-key",
                    "r08-sigkill-key",
                    "--lease-ttl",
                    "2",
                    "--run-id",
                    "r08-kill-too-early",
                },
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .ignore,
            });
            const term = try child.wait(io);
            switch (term) {
                .exited => |code| try std.testing.expect(code != 0),
                else => {},
            }
        }

        // 3. Wait ~2.5s for the short IN_PROGRESS TTL (~2s, NOT 24h!) to expire, then retry with the
        //    EXACT same idempotency key and `--metrics-out` -> must reconcile cleanly with 0 duplicates!
        Io.sleep(io, Io.Duration.fromMilliseconds(2600), .awake) catch {};
        {
            var child = try std.process.spawn(io, .{
                .argv = &.{
                    substateBin(),
                    "apply",
                    ir_path,
                    "--db",
                    db_path,
                    "--tfshim",
                    tfshimBin(),
                    "--idempotency-key",
                    "r08-sigkill-key",
                    "--lease-ttl",
                    "2",
                    "--run-id",
                    "r08-recover-2",
                    "--metrics-out",
                    jsonl_path,
                },
                .stdin = .ignore,
                .stdout = .pipe,
                .stderr = .ignore,
            });
            var out_buf: std.ArrayList(u8) = .empty;
            defer out_buf.deinit(alloc);
            if (child.stdout) |sf| {
                var tmp_b: [4096]u8 = undefined;
                while (true) {
                    var sl = [_][]u8{&tmp_b};
                    const n = sf.readStreaming(io, &sl) catch break;
                    if (n == 0) break;
                    try out_buf.appendSlice(alloc, tmp_b[0..n]);
                }
                sf.close(io);
                child.stdout = null;
            }
            const term = try child.wait(io);
            switch (term) {
                .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expect(std.mem.indexOf(u8, out_buf.items, "Apply complete") != null);
        }
        try std.testing.expectEqual(@as(usize, 2), try countCloudResources(alloc, io, cloud_path));

        // 4. Third run with the same key MUST return `[IDEMPOTENT REPLAY]` and append a 2nd JSONL SLI line.
        {
            var child = try std.process.spawn(io, .{
                .argv = &.{
                    substateBin(),
                    "apply",
                    ir_path,
                    "--db",
                    db_path,
                    "--tfshim",
                    tfshimBin(),
                    "--idempotency-key",
                    "r08-sigkill-key",
                    "--lease-ttl",
                    "2",
                    "--run-id",
                    "r08-replay-3",
                    "--metrics-out",
                    jsonl_path,
                },
                .stdin = .ignore,
                .stdout = .pipe,
                .stderr = .ignore,
            });
            var out_buf: std.ArrayList(u8) = .empty;
            defer out_buf.deinit(alloc);
            if (child.stdout) |sf| {
                var tmp_b: [4096]u8 = undefined;
                while (true) {
                    var sl = [_][]u8{&tmp_b};
                    const n = sf.readStreaming(io, &sl) catch break;
                    if (n == 0) break;
                    try out_buf.appendSlice(alloc, tmp_b[0..n]);
                }
                sf.close(io);
                child.stdout = null;
            }
            const term = try child.wait(io);
            switch (term) {
                .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expect(std.mem.indexOf(u8, out_buf.items, "[IDEMPOTENT REPLAY]") != null);
        }

        const sli_bytes = try Io.Dir.cwd().readFileAlloc(io, jsonl_path, alloc, .limited(1024 * 1024));
        defer alloc.free(sli_bytes);
        try std.testing.expect(std.mem.indexOf(u8, sli_bytes, "\"replayed\":false") != null);
        try std.testing.expect(std.mem.indexOf(u8, sli_bytes, "\"replayed\":true") != null);
    }

    // ------------------------------------------------------------------------
    // Part B: Warm Unix-socket `tfshim --listen` daemon crash/restart recovery + .prom metrics
    // ------------------------------------------------------------------------
    {
        const sock_path = try std.fmt.allocPrint(alloc, "{s}/warm.sock", .{tmp});
        defer alloc.free(sock_path);
        defer Io.Dir.cwd().deleteFile(io, sock_path) catch {};
        const db_path = try std.fmt.allocPrint(alloc, "{s}/warm.db", .{tmp});
        defer alloc.free(db_path);
        const cloud_path = try std.fmt.allocPrint(alloc, "{s}/warm-cloud.json", .{tmp});
        defer alloc.free(cloud_path);
        const ir_path = try std.fmt.allocPrint(alloc, "{s}/warm-ir.json", .{tmp});
        defer alloc.free(ir_path);
        const prom_path = try std.fmt.allocPrint(alloc, "{s}/warm.prom", .{tmp});
        defer alloc.free(prom_path);

        const ir_json = try std.fmt.allocPrint(alloc,
            \\{{
            \\  "ir_version": 1,
            \\  "providers": {{
            \\    "aws:111122223333": {{
            \\      "binary": "{s}",
            \\      "args": ["-protocol", "6"],
            \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
            \\    }}
            \\  }},
            \\  "nodes": [
            \\    {{
            \\      "id": "warm/s3",
            \\      "account_id": "111122223333",
            \\      "region": "eu-north-1",
            \\      "type": "aws_s3_bucket",
            \\      "config": {{ "bucket": "r08-warm-bucket", "region": "eu-north-1" }}
            \\    }}
            \\  ]
            \\}}
        , .{ testproviderBin(), cloud_path });
        defer alloc.free(ir_json);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = ir_path, .data = ir_json });

        // Start warm daemon #1.
        var daemon1 = try std.process.spawn(io, .{
            .argv = &.{ tfshimBin(), "--listen", sock_path },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        var daemon1_alive = true;
        defer if (daemon1_alive) daemon1.kill(io);

        // Wait for Unix socket to appear.
        var waited: usize = 0;
        while (waited < 50) : (waited += 1) {
            if (Io.Dir.cwd().statFile(io, sock_path, .{})) |_| break else |_| {}
            Io.sleep(io, Io.Duration.fromMilliseconds(40), .awake) catch {};
        }

        // Run `substate plan` against warm daemon #1 with `--metrics-out warm.prom`.
        {
            var c = try std.process.spawn(io, .{
                .argv = &.{ substateBin(), "plan", ir_path, "--db", db_path, "--tfshim-socket", sock_path, "--metrics-out", prom_path },
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .ignore,
            });
            const term = try c.wait(io);
            switch (term) {
                .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
                else => return error.TestUnexpectedResult,
            }
        }
        const prom_bytes = try Io.Dir.cwd().readFileAlloc(io, prom_path, alloc, .limited(256 * 1024));
        defer alloc.free(prom_bytes);
        try std.testing.expect(std.mem.indexOf(u8, prom_bytes, "substate_run_success{command=\"plan\",outcome=\"success\"} 1\n") != null);

        // Hard-SIGKILL warm daemon #1 to simulate daemon crash!
        if (daemon1.id) |pid| {
            if (@import("builtin").os.tag != .windows) {
                _ = std.posix.system.kill(pid, .KILL);
            }
        }
        _ = daemon1.wait(io) catch {};
        daemon1_alive = false;

        // Restart fresh warm daemon #2 on the exact same socket path (must unlink stale socket & bind).
        var daemon2 = try std.process.spawn(io, .{
            .argv = &.{ tfshimBin(), "--listen", sock_path },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        defer daemon2.kill(io);

        // Give daemon #2 a moment to remove stale socket and bind fresh listener.
        Io.sleep(io, Io.Duration.fromMilliseconds(200), .awake) catch {};

        // Run `substate apply` against restarted warm daemon #2 -> must succeed!
        {
            var c = try std.process.spawn(io, .{
                .argv = &.{ substateBin(), "apply", ir_path, "--db", db_path, "--tfshim-socket", sock_path, "--run-id", "warm-apply-2" },
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .ignore,
            });
            const term = try c.wait(io);
            switch (term) {
                .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expectEqual(@as(usize, 1), try countCloudResources(alloc, io, cloud_path));
    }

    // ------------------------------------------------------------------------
    // Part C: Bug 2 regression — REPLACE parent + DELETE/REPLACE child wave ordering
    // ------------------------------------------------------------------------
    {
        const rep_ir_json =
            \\{
            \\  "ir_version": 1,
            \\  "nodes": [
            \\    { "id": "a/parent", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_vpc", "config": {} },
            \\    { "id": "z/child", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_subnet", "config": { "vpc_id": { "$ref": "a/parent", "attr": "id" } } }
            \\  ]
            \\}
        ;
        var rep_ir = try ir_mod.parseGraphIR(alloc, rep_ir_json);
        defer rep_ir.deinit();

        var p_items = [_]planner.PlannedNode{
            .{
                .node_id = "a/parent",
                .account_id = "111122223333",
                .region = "eu-north-1",
                .provider_key = "aws:111122223333",
                .type_name = "aws_vpc",
                .kind = .resource,
                .action = .REPLACE,
                .prior_state_json = "{\"id\":\"vpc-old\"}",
                .planned_state_json = "{\"id\":\"vpc-new\"}",
                .schema_version = 1,
            },
            .{
                .node_id = "z/child",
                .account_id = "111122223333",
                .region = "eu-north-1",
                .provider_key = "aws:111122223333",
                .type_name = "aws_subnet",
                .kind = .resource,
                .action = .DELETE,
                .prior_state_json = "{\"id\":\"sub-old\"}",
                .schema_version = 1,
            },
        };
        const mock_plan = planner.GraphPlan{
            .alloc = alloc,
            .items = &p_items,
            .dirty_node_ids = &.{},
            .touched_accounts = &.{},
            .refreshed_count = 0,
            .local_eval_ns = 0,
        };
        const rev_edges = [_]dag.Edge{
            .{ .from = "z/child", .to = "a/parent" },
        };
        const waves = try resilience.buildRolloutWaves(alloc, &mock_plan, &.{}, &rev_edges, .{ .mode = .canary, .canary_count = 1 });
        defer {
            for (waves) |*w| w.deinit(alloc);
            alloc.free(waves);
        }

        var parent_wave: usize = 999;
        var child_wave: usize = 999;
        for (waves, 0..) |w, wi| {
            for (w.node_ids) |nid| {
                if (std.mem.eql(u8, nid, "a/parent")) parent_wave = wi;
                if (std.mem.eql(u8, nid, "z/child")) child_wave = wi;
            }
        }
        // Child DELETE must NOT occur in a later wave than its REPLACE parent!
        try std.testing.expect(child_wave <= parent_wave);
    }

    // ------------------------------------------------------------------------
    // Part D: Bug 3 regression — max_wave_failures > 0 tolerates bounded failures
    // ------------------------------------------------------------------------
    {
        const b3_db = try std.fmt.allocPrint(alloc, "{s}/bug3.db", .{tmp});
        defer alloc.free(b3_db);
        const b3_cloud = try std.fmt.allocPrint(alloc, "{s}/bug3-cloud.json", .{tmp});
        defer alloc.free(b3_cloud);

        const b3_ir_json = try std.fmt.allocPrint(alloc,
            \\{{
            \\  "ir_version": 1,
            \\  "providers": {{
            \\    "aws:111122223333": {{
            \\      "binary": "{s}",
            \\      "args": ["-protocol", "6"],
            \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
            \\    }}
            \\  }},
            \\  "nodes": [
            \\    {{
            \\      "id": "w0/fail-node",
            \\      "account_id": "111122223333",
            \\      "region": "eu-north-1",
            \\      "type": "aws_s3_bucket",
            \\      "config": {{ "bucket": "fail-apply-partial-b3", "region": "eu-north-1", "tags": {{ "__test_partial_error": "true" }} }}
            \\    }},
            \\    {{
            \\      "id": "w1/good-node",
            \\      "account_id": "111122223333",
            \\      "region": "eu-west-1",
            \\      "type": "aws_s3_bucket",
            \\      "config": {{ "bucket": "good-b3-bucket", "region": "eu-west-1" }}
            \\    }}
            \\  ]
            \\}}
        , .{ testproviderBin(), b3_cloud });
        defer alloc.free(b3_ir_json);

        const sq = try sqlite_mod.SqliteStore.open(alloc, io, b3_db);
        const st = sq.graphStore();
        defer st.deinit();

        const cli = try shim_mod.Client.init(alloc, io, tfshimBin());
        defer cli.deinit();

        var b3_ir = try ir_mod.parseGraphIR(alloc, b3_ir_json);
        defer b3_ir.deinit();

        var b3_pm = planner.ProviderManager.init(alloc, io, cli, &b3_ir, testproviderBin());
        defer b3_pm.deinit();

        var b3_plan = try planner.planGraph(alloc, io, st, &b3_pm, &b3_ir, .{});
        defer b3_plan.deinit();

        // First: with `max_wave_failures = 0`, 1 failure in Wave 0 MUST trip CircuitBreakerTripped
        // and leave Wave 1 untouched!
        try std.testing.expectError(
            error.CircuitBreakerTripped,
            executor.applyPlan(alloc, io, st, &b3_pm, &b3_ir, &b3_plan, .{
                .run_id = "bug3-trip-0",
                .rollout = .{
                    .mode = .by_region,
                    .max_wave_failures = 0,
                },
            }),
        );
        if (try st.getNode(alloc, "w1/good-node")) |w1_before| {
            var n = w1_before;
            defer n.deinit(alloc);
            try std.testing.expect(n.live_state_json == null);
        }

        // Second: on a fresh store with `max_wave_failures = 1`, Wave 0 (eu-north-1) has 1 failure,
        // so the breaker MUST NOT trip — Wave 1 (eu-west-1) MUST execute and succeed!
        const sq2 = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
        const st2 = sq2.graphStore();
        defer st2.deinit();

        var b3_plan2 = try planner.planGraph(alloc, io, st2, &b3_pm, &b3_ir, .{});
        defer b3_plan2.deinit();
        try std.testing.expectError(
            error.ProviderDiagnosticError,
            executor.applyPlan(alloc, io, st2, &b3_pm, &b3_ir, &b3_plan2, .{
                .run_id = "bug3-tolerate-1",
                .rollout = .{
                    .mode = .by_region,
                    .max_wave_failures = 1,
                },
            }),
        );
        // Verify Wave 1's good node WAS actually created (breaker did NOT trip after 1 wave failure)!
        var good_node = (try st2.getNode(alloc, "w1/good-node")).?;
        defer good_node.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, good_node.status);
        try std.testing.expect(good_node.live_state_json != null);
    }
}

test "CLI native HCL2 compilation runs plan, apply, replay, and destroy directly on .tf directory" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tmp = try makeTempDir(alloc, io, "native-hcl");
    defer alloc.free(tmp);
    const hcl_dir = try std.fmt.allocPrint(alloc, "{s}/infra", .{tmp});
    defer alloc.free(hcl_dir);
    const mod_dir = try std.fmt.allocPrint(alloc, "{s}/modules/net", .{hcl_dir});
    defer alloc.free(mod_dir);
    try Io.Dir.cwd().createDirPath(io, mod_dir);

    const mod_tf_path = try std.fmt.allocPrint(alloc, "{s}/main.tf", .{mod_dir});
    defer alloc.free(mod_tf_path);
    try Io.Dir.cwd().writeFile(io, .{
        .sub_path = mod_tf_path,
        .data =
        \\variable "region" { type = string }
        \\variable "cidr"   { type = string }
        \\
        \\resource "aws_vpc" "this" {
        \\  cidr_block = var.cidr
        \\  tags       = { Name = "native-hcl-vpc" }
        \\}
        \\
        \\resource "aws_subnet" "app" {
        \\  vpc_id            = aws_vpc.this.id
        \\  cidr_block        = cidrsubnet(var.cidr, 8, 1)
        \\  availability_zone = "${var.region}a"
        \\  tags              = { Name = "native-hcl-sub" }
        \\}
        \\
        \\output "vpc_id" { value = aws_vpc.this.id }
        \\
        ,
    });

    const root_tf_path = try std.fmt.allocPrint(alloc, "{s}/main.tf", .{hcl_dir});
    defer alloc.free(root_tf_path);
    try Io.Dir.cwd().writeFile(io, .{
        .sub_path = root_tf_path,
        .data =
        \\variable "bucket_suffix" { default = "v1" }
        \\
        \\module "net" {
        \\  source = "./modules/net"
        \\  region = "eu-north-1"
        \\  cidr   = "10.42.0.0/16"
        \\}
        \\
        \\resource "aws_s3_bucket" "logs" {
        \\  bucket = "native-hcl-bucket-${var.bucket_suffix}"
        \\  region = "eu-north-1"
        \\  tags   = { Env = "dev" }
        \\}
        \\
        ,
    });

    const db_path = try std.fmt.allocPrint(alloc, "{s}/state.db", .{tmp});
    defer alloc.free(db_path);
    const cloud_path = try std.fmt.allocPrint(alloc, "{s}/cloud.json", .{tmp});
    defer alloc.free(cloud_path);
    const cloud_env = try std.fmt.allocPrint(alloc, "TESTPROVIDER_STATE_FILE={s}", .{cloud_path});
    defer alloc.free(cloud_env);

    // 1. `substate plan <hcl_dir>` natively compiles HCL2 via tfshim --compile-hcl (zero tofu/Python!).
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "/usr/bin/env",
                cloud_env,
                substateBin(),
                "plan",
                hcl_dir,
                "--db",
                db_path,
                "--tfshim",
                tfshimBin(),
                "--provider",
                testproviderBin(),
                "--account",
                "111122223333",
                "--region",
                "eu-north-1",
                "--var",
                "bucket_suffix=custom",
            },
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(alloc);
        if (child.stdout) |sf| {
            var tmp_b: [4096]u8 = undefined;
            while (true) {
                var sl = [_][]u8{&tmp_b};
                const n = sf.readStreaming(io, &sl) catch break;
                if (n == 0) break;
                try out_buf.appendSlice(alloc, tmp_b[0..n]);
            }
            sf.close(io);
            child.stdout = null;
        }
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(std.mem.indexOf(u8, out_buf.items, "3 mutations") != null);
    }

    // 2. `substate apply <hcl_dir>` creates VPC -> Subnet ($ref) + S3 bucket cleanly!
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "/usr/bin/env",
                cloud_env,
                substateBin(),
                "apply",
                hcl_dir,
                "--db",
                db_path,
                "--tfshim",
                tfshimBin(),
                "--provider",
                testproviderBin(),
                "--account",
                "111122223333",
                "--region",
                "eu-north-1",
                "--var",
                "bucket_suffix=custom",
                "--idempotency-key",
                "native-hcl-apply-1",
            },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(@as(usize, 3), try countCloudResources(alloc, io, cloud_path));

    // 3. Re-running `substate apply <hcl_dir>/main.tf` with same key hits `[IDEMPOTENT REPLAY]`.
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "/usr/bin/env",
                cloud_env,
                substateBin(),
                "apply",
                root_tf_path,
                "--db",
                db_path,
                "--tfshim",
                tfshimBin(),
                "--provider",
                testproviderBin(),
                "--account",
                "111122223333",
                "--region",
                "eu-north-1",
                "--var",
                "bucket_suffix=custom",
                "--idempotency-key",
                "native-hcl-apply-1",
            },
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(alloc);
        if (child.stdout) |sf| {
            var tmp_b: [4096]u8 = undefined;
            while (true) {
                var sl = [_][]u8{&tmp_b};
                const n = sf.readStreaming(io, &sl) catch break;
                if (n == 0) break;
                try out_buf.appendSlice(alloc, tmp_b[0..n]);
            }
            sf.close(io);
            child.stdout = null;
        }
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(std.mem.indexOf(u8, out_buf.items, "[IDEMPOTENT REPLAY]") != null);
    }

    // 4. `substate destroy <hcl_dir>` tears down all 3 resources cleanly in reverse DAG order.
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "/usr/bin/env",
                cloud_env,
                substateBin(),
                "destroy",
                hcl_dir,
                "--db",
                db_path,
                "--tfshim",
                tfshimBin(),
                "--provider",
                testproviderBin(),
                "--account",
                "111122223333",
                "--region",
                "eu-north-1",
                "--var",
                "bucket_suffix=custom",
            },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(@as(usize, 0), try countCloudResources(alloc, io, cloud_path));
}

test "Data source deferred read on $unknown, cached fast-path, config invalidation, and destroy skip" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const cloud_path = try std.fmt.allocPrint(alloc, "/tmp/substate-data-cloud-{d}.json", .{Io.Clock.awake.now(io).nanoseconds});
    defer alloc.free(cloud_path);
    defer Io.Dir.cwd().deleteFile(io, cloud_path) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    // v1: aws_vpc.base (uncreated) -> data.external_echo.lookup (depends on base.id, deferred!) -> aws_s3_bucket.out
    const ir_v1_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["--protocol=6"],
        \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{
        \\      "id": "aws_vpc.base",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "provider_key": "aws:111122223333",
        \\      "type": "aws_vpc",
        \\      "config": {{ "cidr_block": "10.77.0.0/16" }}
        \\    }},
        \\    {{
        \\      "id": "data.external_echo.lookup",
        \\      "kind": "data",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "provider_key": "aws:111122223333",
        \\      "type": "external_echo",
        \\      "config": {{ "input": {{ "$ref": "aws_vpc.base", "attr": "id" }} }}
        \\    }},
        \\    {{
        \\      "id": "aws_s3_bucket.out",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "provider_key": "aws:111122223333",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{
        \\        "bucket": "data-deferred-demo",
        \\        "tags": {{ "Echo": {{ "$ref": "data.external_echo.lookup", "attr": "output" }} }}
        \\      }}
        \\    }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(ir_v1_json);

    var ir1 = try ir_mod.parseGraphIR(alloc, ir_v1_json);
    defer ir1.deinit();

    var pm1 = planner.ProviderManager.init(alloc, io, shim, &ir1, null);
    defer pm1.deinit();

    // 1. Plan v1: data.external_echo.lookup MUST be deferred (not read with $unknown during plan!).
    var plan1 = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{});
    defer plan1.deinit();
    try std.testing.expectEqual(@as(usize, 2), plan1.mutationCount());
    var saw_deferred = false;
    for (plan1.items) |item| {
        if (std.mem.eql(u8, item.node_id, "data.external_echo.lookup")) {
            try std.testing.expect(item.deferred_data);
            try std.testing.expect(item.planned_state_json == null);
            saw_deferred = true;
        }
    }
    try std.testing.expect(saw_deferred);

    // 2. Apply v1: executes aws_vpc.base -> deferred data.external_echo.lookup -> aws_s3_bucket.out!
    const sum1 = try executor.applyPlan(alloc, io, store, &pm1, &ir1, &plan1, .{ .run_id = "data-v1" });
    try std.testing.expectEqual(@as(usize, 2), sum1.created);

    var bucket1 = (try store.getNode(alloc, "aws_s3_bucket.out")).?;
    defer bucket1.deinit(alloc);
    try std.testing.expect(std.mem.indexOf(u8, bucket1.live_state_json.?, "echo:vpc-") != null);

    // Register active observer heartbeat so managed resources take the fast-path while impure
    // `external_echo` STILL re-evaluates on every plan under default `.impure` policy!
    const obs_now = executor.nowUnixSeconds(io);
    try store.recordObserverHeartbeat("data-test-observer", "poll", false, obs_now, obs_now, 300);

    // 3a. Second plan under default `.impure` policy re-evaluates impure `external_echo` (so script
    //     changes are never hidden), confirms output unchanged, and performs 0 managed resource mutations.
    var plan1_impure = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{});
    defer plan1_impure.deinit();
    try std.testing.expect(plan1_impure.observer_active);
    try std.testing.expectEqual(@as(usize, 0), plan1_impure.mutationCount());
    try std.testing.expectEqual(@as(usize, 1), plan1_impure.refreshed_count);
    for (plan1_impure.items) |item| {
        if (std.mem.eql(u8, item.node_id, "data.external_echo.lookup")) {
            try std.testing.expectEqual(planner.DataReadStatus.unchanged, item.data_status);
        }
    }

    // 3b. Opt-in `--data-refresh=cached` skips re-reading the impure data source (0 refreshed).
    var plan1_cached = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .data_refresh = .cached });
    defer plan1_cached.deinit();
    try std.testing.expectEqual(@as(usize, 0), plan1_cached.mutationCount());
    try std.testing.expectEqual(@as(usize, 0), plan1_cached.refreshed_count);
    for (plan1_cached.items) |item| {
        if (std.mem.eql(u8, item.node_id, "data.external_echo.lookup")) {
            try std.testing.expectEqual(planner.DataReadStatus.cached, item.data_status);
        }
    }

    const receipt_path = try std.fmt.allocPrint(alloc, "/tmp/substate-data-receipt-{d}.json", .{Io.Clock.awake.now(io).nanoseconds});
    defer alloc.free(receipt_path);
    defer Io.Dir.cwd().deleteFile(io, receipt_path) catch {};
    _ = try plan1_impure.writePlanReceipt(alloc, io, receipt_path);

    // 4. v2: Change data.external_echo.lookup config input -> triggers re-read (.changed),
    //    rejects stale plan receipt (PlanDigestMismatch), marks dirty_upstream, and downstream
    //    CLEAN aws_s3_bucket.out automatically plans UPDATE!
    const ir_v2_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["--protocol=6"],
        \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{
        \\      "id": "aws_vpc.base",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "provider_key": "aws:111122223333",
        \\      "type": "aws_vpc",
        \\      "config": {{ "cidr_block": "10.77.0.0/16" }}
        \\    }},
        \\    {{
        \\      "id": "data.external_echo.lookup",
        \\      "kind": "data",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "provider_key": "aws:111122223333",
        \\      "type": "external_echo",
        \\      "config": {{ "input": "manual-v2" }}
        \\    }},
        \\    {{
        \\      "id": "aws_s3_bucket.out",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "provider_key": "aws:111122223333",
        \\      "type": "aws_s3_bucket",
        \\      "config": {{
        \\        "bucket": "data-deferred-demo",
        \\        "tags": {{ "Echo": {{ "$ref": "data.external_echo.lookup", "attr": "output" }} }}
        \\      }}
        \\    }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(ir_v2_json);

    var ir2 = try ir_mod.parseGraphIR(alloc, ir_v2_json);
    defer ir2.deinit();

    var pm2 = planner.ProviderManager.init(alloc, io, shim, &ir2, null);
    defer pm2.deinit();

    var plan2 = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
    defer plan2.deinit();
    try std.testing.expectEqual(@as(usize, 1), plan2.refreshed_count);
    try std.testing.expectEqual(@as(usize, 1), plan2.mutationCount());
    for (plan2.items) |item| {
        if (std.mem.eql(u8, item.node_id, "data.external_echo.lookup")) {
            try std.testing.expectEqual(planner.DataReadStatus.changed, item.data_status);
        }
    }
    try std.testing.expectError(error.PlanDigestMismatch, plan2.verifyPlanReceipt(alloc, io, receipt_path));

    const sum2 = try executor.applyPlan(alloc, io, store, &pm2, &ir2, &plan2, .{ .run_id = "data-v2" });
    try std.testing.expectEqual(@as(usize, 1), sum2.updated);

    var bucket2 = (try store.getNode(alloc, "aws_s3_bucket.out")).?;
    defer bucket2.deinit(alloc);
    try std.testing.expect(std.mem.indexOf(u8, bucket2.live_state_json.?, "echo:manual-v2") != null);

    // 5. Destroy skips persisted read-only data node and deletes only the 2 managed resources!
    var dplan = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{ .destroy_all = true });
    defer dplan.deinit();
    try std.testing.expectEqual(@as(usize, 2), dplan.deleteCount());
    const dsum = try executor.applyPlan(alloc, io, store, &pm2, &ir2, &dplan, .{ .run_id = "data-destroy" });
    try std.testing.expectEqual(@as(usize, 2), dsum.deleted);
}

test "Observer health immediately flips unhealthy when runObserveSweep cannot observe resources" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const db = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const store = db.graphStore();
    defer store.deinit();

    const now = executor.nowUnixSeconds(io);
    // 1. Seed a live node whose provider_key cannot be opened (e.g. broken provider / creds).
    try store.upsertNode(.{
        .node_id = "aws_s3_bucket.unobservable",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:missing-provider",
        .type_name = "aws_s3_bucket",
        .desired_config_json = "{\"bucket\":\"demo\"}",
        .live_state_json = "{\"id\":\"demo\",\"bucket\":\"demo\"}",
        .status = .CLEAN,
        .last_observed_at = now,
    });

    // 2. Pretend the observer was previously healthy and active in the DB.
    try store.recordObserverHeartbeat("fargate-obs-1", "poll", true, now, now, 180);
    try std.testing.expect(try store.hasActiveObserver(now));
    {
        var hc = try health.checkStoreHealth(alloc, store, "fargate-obs-1", now);
        defer hc.deinit(alloc);
        try std.testing.expect(hc.healthy);
    }

    // 3. Run an observe sweep where provider open fails -> sweep.errors == 1 AND heartbeat
    //    must be immediately invalidated so `observe-health` and `substate plan` see unhealthy!
    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();
    var pm = planner.ProviderManager.init(alloc, io, shim, null, null);
    defer pm.deinit();

    const sweep = try observer.runObserveSweep(alloc, io, store, &pm, .{
        .observer_id = "fargate-obs-1",
        .heartbeat_ttl_sec = 180,
        .sqs_enabled = true,
    });
    try std.testing.expectEqual(@as(usize, 1), sweep.errors);
    try std.testing.expectEqual(@as(usize, 0), sweep.polled);

    const after = executor.nowUnixSeconds(io);
    try std.testing.expect(!(try store.hasActiveObserver(after)));
    {
        var hc = try health.checkStoreHealth(alloc, store, "fargate-obs-1", after);
        defer hc.deinit(alloc);
        try std.testing.expect(!hc.healthy);
        try std.testing.expect(std.mem.indexOf(u8, hc.json, "\"observe_cycle_failed\"") != null);
    }
}

test "Post-lease TOCTOU guard rejects stale plans on concurrent apply, observer drift, and upstream mutation" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-toctou-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_path = try std.fmt.allocPrint(alloc, "/tmp/substate-toctou-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_path);
    defer Io.Dir.cwd().deleteFile(io, cloud_path) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    // Seed baseline: shared bucket (v1), unrelated bucket (v1), and base VPC.
    const ir_base_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "shared/bucket", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "toctou-shared", "tags": {{ "v": "1" }} }} }},
        \\    {{ "id": "other/bucket", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "toctou-other", "tags": {{ "v": "1" }} }} }},
        \\    {{ "id": "net/vpc", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_vpc", "config": {{ "cidr_block": "10.50.0.0/16", "tags": {{ "v": "1" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(ir_base_json);

    var ir_base = try ir_mod.parseGraphIR(alloc, ir_base_json);
    defer ir_base.deinit();
    var pm_base = planner.ProviderManager.init(alloc, io, shim, &ir_base, null);
    defer pm_base.deinit();

    var p_init = try planner.planGraph(alloc, io, store, &pm_base, &ir_base, .{});
    defer p_init.deinit();
    const s_init = try executor.applyPlan(alloc, io, store, &pm_base, &ir_base, &p_init, .{ .run_id = "toctou-init" });
    try std.testing.expectEqual(@as(usize, 3), s_init.created);

    // 1. Concurrent overlapping runners on `shared/bucket`:
    //    Runner A plans v1->v2 and Runner B plans v1->v3 BEFORE either acquires the lease.
    const ir_a_json = try std.mem.replaceOwned(u8, alloc, ir_base_json, "\"toctou-shared\", \"tags\": { \"v\": \"1\" }", "\"toctou-shared\", \"tags\": { \"v\": \"2-runner-a\" }");
    defer alloc.free(ir_a_json);
    const ir_b_json = try std.mem.replaceOwned(u8, alloc, ir_base_json, "\"toctou-shared\", \"tags\": { \"v\": \"1\" }", "\"toctou-shared\", \"tags\": { \"v\": \"3-runner-b\" }");
    defer alloc.free(ir_b_json);

    var ir_a = try ir_mod.parseGraphIR(alloc, ir_a_json);
    defer ir_a.deinit();
    var ir_b = try ir_mod.parseGraphIR(alloc, ir_b_json);
    defer ir_b.deinit();

    var pm_a = planner.ProviderManager.init(alloc, io, shim, &ir_a, null);
    defer pm_a.deinit();
    var pm_b = planner.ProviderManager.init(alloc, io, shim, &ir_b, null);
    defer pm_b.deinit();

    var plan_a = try planner.planGraph(alloc, io, store, &pm_a, &ir_a, .{});
    defer plan_a.deinit();
    var plan_b = try planner.planGraph(alloc, io, store, &pm_b, &ir_b, .{});
    defer plan_b.deinit();

    // Runner A wins the lease and commits v2-runner-a.
    const sum_a = try executor.applyPlan(alloc, io, store, &pm_a, &ir_a, &plan_a, .{ .run_id = "toctou-runner-a" });
    try std.testing.expectEqual(@as(usize, 1), sum_a.updated);

    // Runner B tries to apply its stale v1->v3 plan -> MUST abort with error.StalePlanConflict
    // and release its lease cleanly without overwriting Runner A's state!
    try std.testing.expectError(
        error.StalePlanConflict,
        executor.applyPlan(alloc, io, store, &pm_b, &ir_b, &plan_b, .{ .run_id = "toctou-runner-b" }),
    );
    try std.testing.expect(!(try store.hasActiveLeases(executor.nowUnixSeconds(io))));
    {
        var shared = (try store.getNode(alloc, "shared/bucket")).?;
        defer shared.deinit(alloc);
        try std.testing.expect(std.mem.indexOf(u8, shared.live_state_json.?, "2-runner-a") != null);
    }

    // 2. Observer drift race: plan succeeds on clean v2-runner-a, then observer marks node DRIFTED
    //    before applyPlan acquires the lease -> MUST reject with error.StalePlanConflict!
    var plan_b2 = try planner.planGraph(alloc, io, store, &pm_b, &ir_b, .{});
    defer plan_b2.deinit();
    try store.markNodeStatus("shared/bucket", .DRIFTED, executor.nowUnixSeconds(io));
    try std.testing.expectError(
        error.StalePlanConflict,
        executor.applyPlan(alloc, io, store, &pm_b, &ir_b, &plan_b2, .{ .run_id = "toctou-drift-race" }),
    );
    try store.markNodeStatus("shared/bucket", .CLEAN, executor.nowUnixSeconds(io));

    // 3. Disjoint runner non-interference: Runner C plans an update on `other/bucket` while
    //    Runner B commits an update on `shared/bucket` -> Runner C MUST still succeed!
    const ir_c_json = try std.mem.replaceOwned(u8, alloc, ir_a_json, "\"toctou-other\", \"tags\": { \"v\": \"1\" }", "\"toctou-other\", \"tags\": { \"v\": \"2-runner-c\" }");
    defer alloc.free(ir_c_json);
    var ir_c = try ir_mod.parseGraphIR(alloc, ir_c_json);
    defer ir_c.deinit();
    var pm_c = planner.ProviderManager.init(alloc, io, shim, &ir_c, null);
    defer pm_c.deinit();

    var plan_c = try planner.planGraph(alloc, io, store, &pm_c, &ir_c, .{ .refresh_mode = .cached });
    defer plan_c.deinit();
    try std.testing.expectEqual(@as(usize, 1), plan_c.mutationCount());

    // Mutate `shared/bucket` concurrently (unrelated to `other/bucket`).
    var plan_b3 = try planner.planGraph(alloc, io, store, &pm_b, &ir_b, .{});
    defer plan_b3.deinit();
    const sum_b3 = try executor.applyPlan(alloc, io, store, &pm_b, &ir_b, &plan_b3, .{ .run_id = "toctou-shared-b3" });
    try std.testing.expectEqual(@as(usize, 1), sum_b3.updated);

    // Disjoint Runner C applies cleanly!
    const sum_c = try executor.applyPlan(alloc, io, store, &pm_c, &ir_c, &plan_c, .{ .run_id = "toctou-disjoint-c" });
    try std.testing.expectEqual(@as(usize, 1), sum_c.updated);

    // 4. Upstream $ref dependency race: `net/subnet` is CREATE referencing `net/vpc.id` (NOOP).
    //    Another runner updates `net/vpc` before `net/subnet`'s apply acquires the lease ->
    //    MUST reject with error.StalePlanConflict!
    const ir_sub_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "shared/bucket", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "toctou-shared", "tags": {{ "v": "3-runner-b" }} }} }},
        \\    {{ "id": "other/bucket", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "toctou-other", "tags": {{ "v": "2-runner-c" }} }} }},
        \\    {{ "id": "net/vpc", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_vpc", "config": {{ "cidr_block": "10.50.0.0/16", "tags": {{ "v": "1" }} }} }},
        \\    {{ "id": "net/subnet", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_subnet", "config": {{ "vpc_id": {{ "$ref": "net/vpc", "attr": "id" }}, "cidr_block": "10.50.1.0/24" }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(ir_sub_json);
    var ir_sub = try ir_mod.parseGraphIR(alloc, ir_sub_json);
    defer ir_sub.deinit();
    var pm_sub = planner.ProviderManager.init(alloc, io, shim, &ir_sub, null);
    defer pm_sub.deinit();

    var plan_sub = try planner.planGraph(alloc, io, store, &pm_sub, &ir_sub, .{ .refresh_mode = .cached });
    defer plan_sub.deinit();
    try std.testing.expectEqual(@as(usize, 1), plan_sub.mutationCount());

    // Upstream `net/vpc` changes in DB before `plan_sub` acquires the lease.
    try store.markNodeStatus("net/vpc", .DRIFTED, executor.nowUnixSeconds(io));
    try std.testing.expectError(
        error.StalePlanConflict,
        executor.applyPlan(alloc, io, store, &pm_sub, &ir_sub, &plan_sub, .{ .run_id = "toctou-upstream-race" }),
    );
}

test "Mode 1 observer auto-reconcile self-heals drift while enforcing leases, break-glass pause, UPDATE-only default, and anti-flap quarantine" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-mode1-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_path = try std.fmt.allocPrint(alloc, "/tmp/substate-mode1-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_path);
    defer Io.Dir.cwd().deleteFile(io, cloud_path) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    const ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "sec/bucket", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "mode1-sec-bkt", "tags": {{ "env": "prod-sec" }} }} }},
        \\    {{ "id": "app/bucket", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "mode1-app-bkt", "tags": {{ "env": "prod-app" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(ir_json);

    var ir = try ir_mod.parseGraphIR(alloc, ir_json);
    defer ir.deinit();
    var pm = planner.ProviderManager.init(alloc, io, shim, &ir, null);
    defer pm.deinit();

    // 1. Initial apply provisions both buckets and stores `desired_config_json`.
    var p0 = try planner.planGraph(alloc, io, store, &pm, &ir, .{});
    defer p0.deinit();
    const s0 = try executor.applyPlan(alloc, io, store, &pm, &ir, &p0, .{ .run_id = "mode1-init" });
    try std.testing.expectEqual(@as(usize, 2), s0.created);

    var tracker = reconciler.FlapTracker.init(alloc, io);
    defer tracker.deinit();

    // 2. Inject out-of-band tag drift on `sec/bucket` directly in cloud state.
    {
        const raw = try Io.Dir.cwd().readFileAlloc(io, cloud_path, alloc, .limited(1024 * 1024));
        defer alloc.free(raw);
        const hacked = try std.mem.replaceOwned(u8, alloc, raw, "\"prod-sec\"", "\"hacked\"");
        defer alloc.free(hacked);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_path, .data = hacked });
    }
    const sw1 = try observer.runObserveSweep(alloc, io, store, &pm, .{ .observer_id = "m1-obs" });
    try std.testing.expectEqual(@as(usize, 1), sw1.drifted);

    // 2a. Active CI lease on `sec/bucket` -> reconciler MUST skip (`locked_skipped=1`) and NOT fight CI!
    {
        const seeds = [_][]const u8{"sec/bucket"};
        var ci_lease = try store.acquireSubgraphLease(alloc, &seeds, "ci-deploy-active", executor.nowUnixSeconds(io), 60);
        defer ci_lease.deinit(alloc);
        defer store.releaseLease("ci-deploy-active") catch {};

        const rec_locked = try reconciler.reconcileDriftedNodes(alloc, io, store, &pm, &tracker, .{
            .cooldown_sec = 0,
            .observer_id = "m1-obs",
        });
        try std.testing.expectEqual(@as(usize, 1), rec_locked.locked_skipped);
        try std.testing.expectEqual(@as(usize, 0), rec_locked.remediated);
    }

    // 2b. Break-glass pause on `sec/` -> reconciler MUST skip (`paused_skipped=1`)!
    try store.setReconcilePause("sec/", "INC-3AM", executor.nowUnixSeconds(io), 3600);
    {
        const rec_paused = try reconciler.reconcileDriftedNodes(alloc, io, store, &pm, &tracker, .{
            .cooldown_sec = 0,
            .observer_id = "m1-obs",
        });
        try std.testing.expectEqual(@as(usize, 1), rec_paused.paused_skipped);
        try std.testing.expectEqual(@as(usize, 0), rec_paused.remediated);
    }
    try store.clearReconcilePause("sec/");

    // 2c. Resume -> reconciler auto-heals `sec/bucket` back to env=prod-sec (`updated=1`)!
    const rec_heal = try reconciler.reconcileDriftedNodes(alloc, io, store, &pm, &tracker, .{
        .cooldown_sec = 0,
        .max_attempts_per_window = 2,
        .observer_id = "m1-obs",
    });
    try std.testing.expectEqual(@as(usize, 1), rec_heal.remediated);
    try std.testing.expectEqual(@as(usize, 1), rec_heal.updated);
    {
        var n = (try store.getNode(alloc, "sec/bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, n.status);
        try std.testing.expect(std.mem.indexOf(u8, n.live_state_json.?, "prod-sec") != null);
    }

    // 3. Anti-flapping circuit breaker: 2nd drift heals (hits max_attempts=2 -> quarantined!),
    //    3rd drift is quarantined (`quarantined=1, remediated=0`)!
    for (0..2) |round| {
        const raw = try Io.Dir.cwd().readFileAlloc(io, cloud_path, alloc, .limited(1024 * 1024));
        defer alloc.free(raw);
        const hacked = try std.mem.replaceOwned(u8, alloc, raw, "\"prod-sec\"", "\"flap\"");
        defer alloc.free(hacked);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_path, .data = hacked });

        _ = try observer.runObserveSweep(alloc, io, store, &pm, .{ .observer_id = "m1-obs" });
        const rec = try reconciler.reconcileDriftedNodes(alloc, io, store, &pm, &tracker, .{
            .cooldown_sec = 0,
            .max_attempts_per_window = 2,
            .observer_id = "m1-obs",
        });
        if (round == 0) {
            try std.testing.expectEqual(@as(usize, 1), rec.remediated);
        } else {
            try std.testing.expectEqual(@as(usize, 0), rec.remediated);
            try std.testing.expectEqual(@as(usize, 1), rec.quarantined);
        }
    }

    // 4. Out-of-band DELETE -> blocked by default (`allow_create=false`), recreated when opted in!
    {
        const raw = try Io.Dir.cwd().readFileAlloc(io, cloud_path, alloc, .limited(1024 * 1024));
        defer alloc.free(raw);
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw, .{});
        defer parsed.deinit();
        var root_obj = &parsed.value.object;
        var key_to_rm: ?[]const u8 = null;
        var it = root_obj.iterator();
        while (it.next()) |e| {
            if (std.mem.indexOf(u8, e.key_ptr.*, "mode1-app-bkt") != null) {
                key_to_rm = e.key_ptr.*;
                break;
            }
        }
        try std.testing.expect(key_to_rm != null);
        _ = root_obj.orderedRemove(key_to_rm.?);
        const stripped = try ir_mod.stringifyValue(alloc, parsed.value);
        defer alloc.free(stripped);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_path, .data = stripped });
    }
    _ = try observer.runObserveSweep(alloc, io, store, &pm, .{ .observer_id = "m1-obs" });

    // Default UPDATE-only blocks CREATE!
    const rec_blk = try reconciler.reconcileDriftedNodes(alloc, io, store, &pm, &tracker, .{
        .allow_create = false,
        .cooldown_sec = 0,
        .observer_id = "m1-obs",
    });
    try std.testing.expectEqual(@as(usize, 1), rec_blk.blocked_unsafe);
    try std.testing.expectEqual(@as(usize, 0), rec_blk.remediated);

    // Explicit `allow_create = true` recreates `app/bucket`!
    const rec_crt = try reconciler.reconcileDriftedNodes(alloc, io, store, &pm, &tracker, .{
        .allow_create = true,
        .cooldown_sec = 0,
        .observer_id = "m1-obs",
    });
    try std.testing.expectEqual(@as(usize, 1), rec_crt.remediated);
    try std.testing.expectEqual(@as(usize, 1), rec_crt.created);
    try std.testing.expectEqual(@as(usize, 2), try countCloudResources(alloc, io, cloud_path));
}

test "Per-node provider_version tracking invalidates fast-path on provider upgrade and re-seals on apply" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-provver-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_path = try std.fmt.allocPrint(alloc, "/tmp/substate-provver-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_path);
    defer Io.Dir.cwd().deleteFile(io, cloud_path) catch {};

    const sqlite = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sqlite.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    const ir_v1_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "version": "6.75.0",
        \\      "args": ["-protocol", "5"],
        \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333", "state_file": "{s}" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "b1", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "pv-bkt-1" }} }},
        \\    {{ "id": "b2", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "pv-bkt-2" }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_path });
    defer alloc.free(ir_v1_json);

    var ir_v1 = try ir_mod.parseGraphIR(alloc, ir_v1_json);
    defer ir_v1.deinit();
    var pm1 = planner.ProviderManager.init(alloc, io, shim, &ir_v1, null);
    defer pm1.deinit();

    // 1. Initial apply with provider 6.75.0 stamps `provider_version = "6.75.0"` on every node.
    var p1 = try planner.planGraph(alloc, io, store, &pm1, &ir_v1, .{});
    defer p1.deinit();
    const s1 = try executor.applyPlan(alloc, io, store, &pm1, &ir_v1, &p1, .{ .run_id = "pv-apply-1" });
    try std.testing.expectEqual(@as(usize, 2), s1.created);

    {
        var n1 = (try store.getNode(alloc, "b1")).?;
        defer n1.deinit(alloc);
        try std.testing.expectEqualStrings("6.75.0", n1.provider_version.?);
    }

    // 2. Active observer + same provider version 6.75.0 -> hits 0 ms local fast-path (0 refreshed)!
    const now = executor.nowUnixSeconds(io);
    try store.recordObserverHeartbeat("pv-obs", "poll", true, now, now, 300);
    {
        var p_fast = try planner.planGraph(alloc, io, store, &pm1, &ir_v1, .{});
        defer p_fast.deinit();
        try std.testing.expect(p_fast.fast_path_enabled);
        try std.testing.expectEqual(@as(usize, 0), p_fast.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_fast.mutationCount());
    }

    // 3. Upgrade provider version 6.75.0 -> 6.80.0 (zero HCL resource edits!) ->
    //    MUST automatically invalidate fast-path and re-plan all 2 nodes with the new provider!
    const ir_v2_json = try std.mem.replaceOwned(u8, alloc, ir_v1_json, "\"6.75.0\"", "\"6.80.0\"");
    defer alloc.free(ir_v2_json);
    var ir_v2 = try ir_mod.parseGraphIR(alloc, ir_v2_json);
    defer ir_v2.deinit();
    var pm2 = planner.ProviderManager.init(alloc, io, shim, &ir_v2, null);
    defer pm2.deinit();

    var p_upg = try planner.planGraph(alloc, io, store, &pm2, &ir_v2, .{});
    defer p_upg.deinit();
    try std.testing.expectEqual(@as(usize, 2), p_upg.refreshed_count);
    try std.testing.expectEqual(@as(usize, 0), p_upg.mutationCount());

    // 4. Running apply seals `provider_version = "6.80.0"` on verified NOOP nodes ->
    //    subsequent plan returns cleanly to 0 ms fast-path (0 refreshed)!
    const s_seal = try executor.applyPlan(alloc, io, store, &pm2, &ir_v2, &p_upg, .{ .run_id = "pv-seal-2" });
    try std.testing.expectEqual(@as(usize, 2), s_seal.noop);
    {
        var n1 = (try store.getNode(alloc, "b1")).?;
        defer n1.deinit(alloc);
        try std.testing.expectEqualStrings("6.80.0", n1.provider_version.?);
    }
    {
        var p_after = try planner.planGraph(alloc, io, store, &pm2, &ir_v2, .{});
        defer p_after.deinit();
        try std.testing.expectEqual(@as(usize, 0), p_after.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_after.mutationCount());
    }
}

test "HCL Parity Tier 1: moved, import, removed(destroy=false), lifecycle, preconditions, and checks" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/tier1.db", .{tmp.sub_path});
    defer alloc.free(db_path);
    const cloud_db = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/cloud.json", .{tmp.sub_path});
    defer alloc.free(cloud_db);

    const sq = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sq.graphStore();
    defer store.deinit();

    const shim = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer shim.deinit();

    // 1. Apply baseline stack: `old`, `keep`, `trigger`, `follower`.
    const base_ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "version": "6.75.0",
        \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
        \\      "config": {{ "region": "eu-north-1" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "aws_s3_bucket.old", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-old", "tags": {{ "Owner": "orig" }} }} }},
        \\    {{ "id": "aws_s3_bucket.keep", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-keep", "tags": {{ "Env": "dev" }} }} }},
        \\    {{ "id": "aws_s3_bucket.trigger", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-trig", "tags": {{ "Rev": "1" }} }} }},
        \\    {{ "id": "aws_s3_bucket.follower", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-follow", "tags": {{ "Role": "follow" }} }}, "depends_on": ["aws_s3_bucket.trigger"], "lifecycle": {{ "create_before_destroy": true, "replace_triggered_by": ["aws_s3_bucket.trigger"] }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_db });
    defer alloc.free(base_ir_json);

    var ir1 = try ir_mod.parseGraphIR(alloc, base_ir_json);
    defer ir1.deinit();
    var pm1 = planner.ProviderManager.init(alloc, io, shim, &ir1, null);
    defer pm1.deinit();

    var p1 = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .refresh_mode = .cached });
    defer p1.deinit();
    const s1 = try executor.applyPlan(alloc, io, store, &pm1, &ir1, &p1, .{ .run_id = "t1-base" });
    try std.testing.expectEqual(@as(usize, 4), s1.created);

    // 2. Test `moved` (`old` -> `renamed`), `ignore_changes = ["tags"]`, `removed(destroy=false)` on `keep`,
    //    `replace_triggered_by` + `create_before_destroy` on `follower`, and non-fatal `check` warning!
    const v2_ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "version": "6.75.0",
        \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
        \\      "config": {{ "region": "eu-north-1" }}
        \\    }}
        \\  }},
        \\  "moves": [{{ "from": "aws_s3_bucket.old", "to": "aws_s3_bucket.renamed" }}],
        \\  "removed": [{{ "from": "aws_s3_bucket.keep", "destroy": false }}],
        \\  "checks": [{{ "name": "warn_only", "assertions": [{{ "condition": false, "error_message": "expected non-fatal check" }}] }}],
        \\  "nodes": [
        \\    {{ "id": "aws_s3_bucket.renamed", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-old", "tags": {{ "Owner": "ignored-edit" }} }}, "lifecycle": {{ "ignore_changes": ["tags"], "prevent_destroy": true }} }},
        \\    {{ "id": "aws_s3_bucket.trigger", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-trig", "tags": {{ "Rev": "2" }} }} }},
        \\    {{ "id": "aws_s3_bucket.follower", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-follow", "tags": {{ "Role": "follow" }} }}, "depends_on": ["aws_s3_bucket.trigger"], "lifecycle": {{ "create_before_destroy": true, "replace_triggered_by": ["aws_s3_bucket.trigger"] }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_db });
    defer alloc.free(v2_ir_json);

    var ir2 = try ir_mod.parseGraphIR(alloc, v2_ir_json);
    defer ir2.deinit();
    var pm2 = planner.ProviderManager.init(alloc, io, shim, &ir2, null);
    defer pm2.deinit();

    var p2 = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{ .refresh_mode = .cached });
    defer p2.deinit();
    try std.testing.expectEqual(@as(usize, 1), p2.check_warnings);

    // Verify actions: renamed=NOOP (moved + ignore_changes!), keep=FORGET, trigger=UPDATE, follower=REPLACE (cbd=true)
    var saw_renamed_noop = false;
    var saw_keep_forget = false;
    var saw_follower_cbd_replace = false;
    for (p2.items) |it| {
        if (std.mem.eql(u8, it.node_id, "aws_s3_bucket.renamed") and it.action == .NOOP) saw_renamed_noop = true;
        if (std.mem.eql(u8, it.node_id, "aws_s3_bucket.keep") and it.action == .FORGET) saw_keep_forget = true;
        if (std.mem.eql(u8, it.node_id, "aws_s3_bucket.follower") and it.action == .REPLACE and it.create_before_destroy) saw_follower_cbd_replace = true;
    }
    try std.testing.expect(saw_renamed_noop);
    try std.testing.expect(saw_keep_forget);
    try std.testing.expect(saw_follower_cbd_replace);

    const s2 = try executor.applyPlan(alloc, io, store, &pm2, &ir2, &p2, .{ .run_id = "t1-v2" });
    try std.testing.expectEqual(@as(usize, 1), s2.updated);
    try std.testing.expectEqual(@as(usize, 1), s2.replaced);
    try std.testing.expectEqual(@as(usize, 0), s2.deleted);

    // `keep` is gone from SQLite state, yet STILL exists in the cloud DB!
    try std.testing.expect((try store.getNode(alloc, "aws_s3_bucket.keep")) == null);
    const cloud_raw = try Io.Dir.cwd().readFileAlloc(io, cloud_db, alloc, .limited(1024 * 1024));
    defer alloc.free(cloud_raw);
    try std.testing.expect(std.mem.indexOf(u8, cloud_raw, ":aws_s3_bucket:b-keep\"") != null);

    // 3. Test `prevent_destroy = true` blocks REPLACE on `renamed`!
    const pd_ir_json = try std.mem.replaceOwned(u8, alloc, v2_ir_json, "\"bucket\": \"b-old\"", "\"bucket\": \"b-old-force-new\"");
    defer alloc.free(pd_ir_json);
    var ir_pd = try ir_mod.parseGraphIR(alloc, pd_ir_json);
    defer ir_pd.deinit();
    var pm_pd = planner.ProviderManager.init(alloc, io, shim, &ir_pd, null);
    defer pm_pd.deinit();
    try std.testing.expectError(
        error.PreventDestroyViolation,
        planner.planGraph(alloc, io, store, &pm_pd, &ir_pd, .{ .refresh_mode = .cached }),
    );

    // 4. Test `precondition` failure returns `error.PreconditionFailed`.
    const pre_ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "version": "6.75.0",
        \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
        \\      "config": {{ "region": "eu-north-1" }}
        \\    }}
        \\  }},
        \\  "nodes": [
        \\    {{ "id": "aws_s3_bucket.bad_pre", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-bad" }}, "lifecycle": {{ "preconditions": [{{ "condition": false, "error_message": "blocked by precondition" }}] }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_db });
    defer alloc.free(pre_ir_json);
    var ir_pre = try ir_mod.parseGraphIR(alloc, pre_ir_json);
    defer ir_pre.deinit();
    var pm_pre = planner.ProviderManager.init(alloc, io, shim, &ir_pre, null);
    defer pm_pre.deinit();
    try std.testing.expectError(
        error.PreconditionFailed,
        planner.planGraph(alloc, io, store, &pm_pre, &ir_pre, .{ .refresh_mode = .cached }),
    );

    // 5. Test `import` adopts the forgotten `b-keep` cloud bucket back into SQLite with 0 creates!
    const imp_ir_json = try std.fmt.allocPrint(alloc,
        \\{{
        \\  "ir_version": 1,
        \\  "providers": {{
        \\    "aws:111122223333": {{
        \\      "binary": "{s}",
        \\      "version": "6.75.0",
        \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
        \\      "config": {{ "region": "eu-north-1" }}
        \\    }}
        \\  }},
        \\  "imports": [{{ "to": "aws_s3_bucket.reimported", "id": "b-keep" }}],
        \\  "nodes": [
        \\    {{ "id": "aws_s3_bucket.renamed", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-old", "tags": {{ "Owner": "ignored-edit" }} }}, "lifecycle": {{ "ignore_changes": ["tags"] }} }},
        \\    {{ "id": "aws_s3_bucket.trigger", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-trig", "tags": {{ "Rev": "2" }} }} }},
        \\    {{ "id": "aws_s3_bucket.follower", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-follow", "tags": {{ "Role": "follow" }} }}, "depends_on": ["aws_s3_bucket.trigger"] }},
        \\    {{ "id": "aws_s3_bucket.reimported", "account_id": "111122223333", "region": "eu-north-1", "provider_key": "aws:111122223333", "type": "aws_s3_bucket", "config": {{ "bucket": "b-keep", "tags": {{ "Env": "dev" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_db });
    defer alloc.free(imp_ir_json);
    var ir_imp = try ir_mod.parseGraphIR(alloc, imp_ir_json);
    defer ir_imp.deinit();
    var pm_imp = planner.ProviderManager.init(alloc, io, shim, &ir_imp, null);
    defer pm_imp.deinit();

    var p_imp = try planner.planGraph(alloc, io, store, &pm_imp, &ir_imp, .{ .refresh_mode = .cached });
    defer p_imp.deinit();
    var saw_imported = false;
    for (p_imp.items) |it| {
        if (std.mem.eql(u8, it.node_id, "aws_s3_bucket.reimported") and it.imported and it.action == .NOOP) saw_imported = true;
    }
    try std.testing.expect(saw_imported);
    const s_imp = try executor.applyPlan(alloc, io, store, &pm_imp, &ir_imp, &p_imp, .{ .run_id = "t1-imp" });
    try std.testing.expectEqual(@as(usize, 0), s_imp.created);
    var adopted = (try store.getNode(alloc, "aws_s3_bucket.reimported")).?;
    defer adopted.deinit(alloc);
    try std.testing.expect(adopted.live_state_json != null);
}

test "HCL Parity Tier 2 & 3: two-phase data for_each, deferred $hcl_expr, provider::* functions, and zero-persistence ephemeral" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const hcl_dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/hcl_t23", .{tmp.sub_path});
    defer alloc.free(hcl_dir);
    try Io.Dir.cwd().createDirPath(io, hcl_dir);

    const db_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/t23.db", .{tmp.sub_path});
    defer alloc.free(db_path);
    const cloud_db = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/cloud_t23.json", .{tmp.sub_path});
    defer alloc.free(cloud_db);
    const cloud_env = try std.fmt.allocPrint(alloc, "TESTPROVIDER_STATE_FILE={s}", .{cloud_db});
    defer alloc.free(cloud_env);

    const tf_src =
        \\data "aws_availability_zones" "available" {
        \\  state = "available"
        \\}
        \\
        \\ephemeral "aws_ephemeral_token" "tok" {
        \\  scope = "ci"
        \\}
        \\
        \\resource "aws_vpc" "main" {
        \\  cidr_block = "10.10.0.0/16"
        \\}
        \\
        \\resource "aws_subnet" "pub" {
        \\  for_each          = toset(data.aws_availability_zones.available.names)
        \\  vpc_id            = aws_vpc.main.id
        \\  availability_zone = each.key
        \\  cidr_block        = each.key == "eu-north-1a" ? "10.10.1.0/24" : "10.10.2.0/24"
        \\}
        \\
        \\resource "aws_s3_bucket" "base" {
        \\  bucket = "substate-base"
        \\  tags = {
        \\    Origin = "base"
        \\  }
        \\}
        \\
        \\resource "aws_s3_bucket" "derived" {
        \\  bucket = lower(upper(aws_s3_bucket.base.bucket))
        \\  tags = merge(aws_s3_bucket.base.tags, {
        \\    Service = provider::aws::arn_parse(aws_s3_bucket.base.arn).service
        \\    Joined  = provider::aws::tag_join("substate", "v3")
        \\    Tok     = ephemeral.aws_ephemeral_token.tok.token
        \\  })
        \\}
    ;
    const tf_path = try std.fmt.allocPrint(alloc, "{s}/main.tf", .{hcl_dir});
    defer alloc.free(tf_path);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = tf_path, .data = tf_src });

    // Run `substate apply <hcl_dir>` end-to-end via CLI (exercises two-phase data compilation,
    // deferred `$hcl_expr`, `provider::aws::arn_parse`, `provider::aws::tag_join`, and `ephemeral`!).
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "/usr/bin/env",
                cloud_env,
                substateBin(),
                "apply",
                hcl_dir,
                "--db",
                db_path,
                "--tfshim",
                tfshimBin(),
                "--provider",
                testproviderBin(),
                "--account",
                "111122223333",
                "--region",
                "eu-north-1",
                "--no-refresh",
            },
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        });
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(alloc);
        if (child.stdout) |sf| {
            var tmp_b: [4096]u8 = undefined;
            while (true) {
                var sl = [_][]u8{&tmp_b};
                const n = sf.readStreaming(io, &sl) catch break;
                if (n == 0) break;
                try out_buf.appendSlice(alloc, tmp_b[0..n]);
            }
            sf.close(io);
            child.stdout = null;
        }
        var err_buf: std.ArrayList(u8) = .empty;
        defer err_buf.deinit(alloc);
        if (child.stderr) |ef| {
            var tmp_b: [4096]u8 = undefined;
            while (true) {
                var sl = [_][]u8{&tmp_b};
                const n = ef.readStreaming(io, &sl) catch break;
                if (n == 0) break;
                try err_buf.appendSlice(alloc, tmp_b[0..n]);
            }
            ef.close(io);
            child.stderr = null;
        }
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| {
                if (code != 0) {
                    std.debug.print("substate apply stderr:\n{s}\nstdout:\n{s}\n", .{ err_buf.items, out_buf.items });
                }
                try std.testing.expectEqual(@as(u8, 0), code);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // Verify SQLite state:
    // 1. Both data-driven `for_each` subnets (`eu-north-1a` & `eu-north-1b`) exist cleanly!
    // 2. `aws_s3_bucket.derived` contains exact evaluated `$hcl_expr` + `provider::*` + ephemeral values!
    // 3. `ephemeral.aws_ephemeral_token.tok` has ZERO rows in SQLite `nodes`!
    const sq = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sq.graphStore();
    defer store.deinit();

    var sub_a = (try store.getNode(alloc, "aws_subnet.pub[\"eu-north-1a\"]")).?;
    defer sub_a.deinit(alloc);
    try std.testing.expect(sub_a.live_state_json != null);

    var sub_b = (try store.getNode(alloc, "aws_subnet.pub[\"eu-north-1b\"]")).?;
    defer sub_b.deinit(alloc);
    try std.testing.expect(sub_b.live_state_json != null);

    var derived = (try store.getNode(alloc, "aws_s3_bucket.derived")).?;
    defer derived.deinit(alloc);
    const dstate = derived.live_state_json.?;
    try std.testing.expect(std.mem.indexOf(u8, dstate, "\"Origin\":\"base\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, dstate, "\"Service\":\"s3\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, dstate, "\"Joined\":\"substate::v3\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, dstate, "\"Tok\":\"ephemeral-secret-ci\"") != null);

    // Ephemeral node MUST NEVER be persisted to GraphStore!
    try std.testing.expect((try store.getNode(alloc, "ephemeral.aws_ephemeral_token.tok")) == null);
}

// ============================================================================
// Verification Gate 16: Transitive Dependency-Cone Refresh (auto + deps modes)
// ============================================================================
test "Verification Gate 16: Dependency-Cone Refresh in auto and deps modes" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate16-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate16-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_file);
    defer Io.Dir.cwd().deleteFile(io, cloud_file) catch {};

    const sq = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sq.graphStore();
    defer store.deinit();

    // Helper to build the 5-node IR (chain A -> B -> C + unrelated X, Y), optionally editing C or omitting C.
    const buildIr = struct {
        fn make(a: std.mem.Allocator, cloud: []const u8, leaf_env: ?[]const u8) ![]u8 {
            if (leaf_env) |env_val| {
                return std.fmt.allocPrint(a,
                    \\{{
                    \\  "ir_version": 1,
                    \\  "providers": {{
                    \\    "aws:111122223333": {{
                    \\      "binary": "{s}",
                    \\      "args": ["--protocol=6"],
                    \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
                    \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333" }}
                    \\    }}
                    \\  }},
                    \\  "nodes": [
                    \\    {{
                    \\      "id": "aws_vpc.base",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_vpc",
                    \\      "config": {{ "cidr_block": "10.61.0.0/16", "tags": {{ "Name": "gate16-vpc" }} }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_subnet.mid",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_subnet",
                    \\      "config": {{
                    \\        "vpc_id": {{ "$ref": "aws_vpc.base", "attr": "id" }},
                    \\        "cidr_block": "10.61.1.0/24",
                    \\        "tags": {{ "Name": "gate16-sub" }}
                    \\      }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_s3_bucket.leaf",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_s3_bucket",
                    \\      "config": {{
                    \\        "bucket": "gate16-leaf",
                    \\        "tags": {{ "Subnet": {{ "$ref": "aws_subnet.mid", "attr": "id" }}, "Env": "{s}" }}
                    \\      }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_s3_bucket.unrelated_x",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_s3_bucket",
                    \\      "config": {{ "bucket": "gate16-unrelated-x", "tags": {{ "Owner": "team-x" }} }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_s3_bucket.unrelated_y",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_s3_bucket",
                    \\      "config": {{ "bucket": "gate16-unrelated-y", "tags": {{ "Owner": "team-y" }} }}
                    \\    }}
                    \\  ]
                    \\}}
                , .{ testproviderBin(), cloud, env_val });
            } else {
                return std.fmt.allocPrint(a,
                    \\{{
                    \\  "ir_version": 1,
                    \\  "providers": {{
                    \\    "aws:111122223333": {{
                    \\      "binary": "{s}",
                    \\      "args": ["--protocol=6"],
                    \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
                    \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333" }}
                    \\    }}
                    \\  }},
                    \\  "nodes": [
                    \\    {{
                    \\      "id": "aws_vpc.base",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_vpc",
                    \\      "config": {{ "cidr_block": "10.61.0.0/16", "tags": {{ "Name": "gate16-vpc" }} }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_subnet.mid",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_subnet",
                    \\      "config": {{
                    \\        "vpc_id": {{ "$ref": "aws_vpc.base", "attr": "id" }},
                    \\        "cidr_block": "10.61.1.0/24",
                    \\        "tags": {{ "Name": "gate16-sub" }}
                    \\      }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_s3_bucket.unrelated_x",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_s3_bucket",
                    \\      "config": {{ "bucket": "gate16-unrelated-x", "tags": {{ "Owner": "team-x" }} }}
                    \\    }},
                    \\    {{
                    \\      "id": "aws_s3_bucket.unrelated_y",
                    \\      "account_id": "111122223333",
                    \\      "region": "eu-north-1",
                    \\      "provider_key": "aws:111122223333",
                    \\      "type": "aws_s3_bucket",
                    \\      "config": {{ "bucket": "gate16-unrelated-y", "tags": {{ "Owner": "team-y" }} }}
                    \\    }}
                    \\  ]
                    \\}}
                , .{ testproviderBin(), cloud });
            }
        }
    }.make;

    const all_ids = [_][]const u8{
        "aws_vpc.base",
        "aws_subnet.mid",
        "aws_s3_bucket.leaf",
        "aws_s3_bucket.unrelated_x",
        "aws_s3_bucket.unrelated_y",
    };

    const backdateAll = struct {
        fn run(a: std.mem.Allocator, st: gs.GraphStore, ids: []const []const u8, ts: i64) !void {
            for (ids) |id| {
                var rec = (try st.getNode(a, id)).?;
                defer rec.deinit(a);
                try st.updateObservedState(id, rec.live_state_json, rec.private_state_blob, rec.identity_json, .CLEAN, ts);
            }
        }
    }.run;

    const ir1_json = try buildIr(alloc, cloud_file, "v1");
    defer alloc.free(ir1_json);
    var ir1 = try ir_mod.parseGraphIR(alloc, ir1_json);
    defer ir1.deinit();

    const ir2_json = try buildIr(alloc, cloud_file, "v2");
    defer alloc.free(ir2_json);
    var ir2 = try ir_mod.parseGraphIR(alloc, ir2_json);
    defer ir2.deinit();

    const ir3_del_json = try buildIr(alloc, cloud_file, null);
    defer alloc.free(ir3_del_json);
    var ir3_del = try ir_mod.parseGraphIR(alloc, ir3_del_json);
    defer ir3_del.deinit();

    const client = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer client.deinit();

    // 1. Initial apply creates all 5 nodes cleanly.
    var pm1 = planner.ProviderManager.init(alloc, io, client, &ir1, null);
    defer pm1.deinit();
    var p_init = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{});
    defer p_init.deinit();
    const sum1 = try executor.applyPlan(alloc, io, store, &pm1, &ir1, &p_init, .{ .run_id = "gate16-init" });
    try std.testing.expectEqual(@as(usize, 5), sum1.created);

    // Register an active observer heartbeat (e.g. event-driven observe-lambda or slow-sweep observer).
    const now = executor.nowUnixSeconds(io);
    try store.recordObserverHeartbeat("gate16-obs", "sqs", true, now, 0, 300);

    var pm2 = planner.ProviderManager.init(alloc, io, client, &ir2, null);
    defer pm2.deinit();

    // 2. Edit leaf C while upstream A & B were JUST observed (< dep_max_age_sec=300):
    //    auto mode refreshes ONLY C (1 refreshed, 0 dep refreshes).
    {
        var p_fresh_deps = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
        defer p_fresh_deps.deinit();
        try std.testing.expect(p_fresh_deps.observer_active);
        try std.testing.expect(p_fresh_deps.fast_path_enabled);
        try std.testing.expectEqual(@as(usize, 1), p_fresh_deps.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_fresh_deps.dep_refreshed_count);
        try std.testing.expectEqual(@as(usize, 1), p_fresh_deps.mutationCount());
    }

    // 3. Backdate all 5 nodes to 10 minutes ago (> dep_max_age_sec=300, < fleet max_age_sec=3600):
    try backdateAll(alloc, store, &all_ids, now - 600);

    // 3a. Zero-edit plan stays 0 ms fast-path (0 refreshed).
    {
        var p_noop = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{});
        defer p_noop.deinit();
        try std.testing.expectEqual(@as(usize, 0), p_noop.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_noop.dep_refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_noop.mutationCount());
    }

    // 3b. Edit leaf C -> auto mode automatically refreshes stale upstream cone A & B (plus C = 3 total,
    //     2 upstream deps), leaving unrelated X & Y untouched!
    {
        var p_stale_deps = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
        defer p_stale_deps.deinit();
        try std.testing.expectEqual(@as(usize, 3), p_stale_deps.refreshed_count);
        try std.testing.expectEqual(@as(usize, 2), p_stale_deps.dep_refreshed_count);
        try std.testing.expectEqual(@as(usize, 1), p_stale_deps.mutationCount());
    }

    // 3c. Clean refresh bumped A & B's last_observed_at -> immediate repeat plan refreshes ONLY C!
    {
        var p_repeat = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
        defer p_repeat.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_repeat.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_repeat.dep_refreshed_count);
    }

    // 4. `--dep-max-age 0` disables extra dependency-cone refresh in auto mode.
    try backdateAll(alloc, store, &all_ids, now - 600);
    {
        var p_dep_disabled = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{ .dep_max_age_sec = 0 });
        defer p_dep_disabled.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_dep_disabled.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_dep_disabled.dep_refreshed_count);
    }

    // 5. Out-of-band upstream VPC deletion while A & B haven't been background-refreshed for >5m:
    //    auto mode refreshes A & B before planning C, catches deleted A (CREATE [DRIFTED]),
    //    cascades to B & C, while still leaving unrelated X & Y untouched!
    {
        const raw_cloud = try Io.Dir.cwd().readFileAlloc(io, cloud_file, alloc, .limited(8 * 1024 * 1024));
        defer alloc.free(raw_cloud);
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw_cloud, .{});
        defer parsed.deinit();
        var del_key: ?[]const u8 = null;
        var it = parsed.value.object.iterator();
        while (it.next()) |e| {
            if (std.mem.indexOf(u8, e.key_ptr.*, ":aws_vpc:") != null) {
                del_key = e.key_ptr.*;
                break;
            }
        }
        try std.testing.expect(del_key != null);
        _ = parsed.value.object.orderedRemove(del_key.?);
        const mutated_cloud = try ir_mod.stringifyValue(alloc, parsed.value);
        defer alloc.free(mutated_cloud);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_file, .data = mutated_cloud });

        var p_oob_del = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
        defer p_oob_del.deinit();
        try std.testing.expectEqual(@as(usize, 3), p_oob_del.refreshed_count);
        try std.testing.expectEqual(@as(usize, 2), p_oob_del.dep_refreshed_count);
        try std.testing.expect(p_oob_del.driftCount() >= 1);
        var vpc_create = false;
        var leaf_mut = false;
        for (p_oob_del.items) |item| {
            if (std.mem.eql(u8, item.node_id, "aws_vpc.base")) {
                try std.testing.expectEqual(planner.PlanAction.CREATE, item.action);
                try std.testing.expect(item.drifted);
                vpc_create = true;
            }
            if (std.mem.eql(u8, item.node_id, "aws_s3_bucket.leaf")) {
                try std.testing.expect(item.action.isMutation());
                leaf_mut = true;
            }
            if (std.mem.eql(u8, item.node_id, "aws_s3_bucket.unrelated_x") or
                std.mem.eql(u8, item.node_id, "aws_s3_bucket.unrelated_y"))
            {
                try std.testing.expectEqual(planner.PlanAction.NOOP, item.action);
            }
        }
        try std.testing.expect(vpc_create);
        try std.testing.expect(leaf_mut);

        // Restore VPC back via apply of v1 so subsequent sub-tests start clean.
        var p_restore = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .refresh_mode = .always });
        defer p_restore.deinit();
        _ = try executor.applyPlan(alloc, io, store, &pm1, &ir1, &p_restore, .{ .run_id = "gate16-restore" });
    }

    // 6. Expired observer + >2h stale fleet:
    //    - `.auto` fails safe to full refresh (all 5 nodes).
    //    - `.deps` (`--refresh-mode deps`) refreshes ONLY changed C + upstream A & B (3 total, 2 deps),
    //      leaving unrelated X & Y untouched even without an observer!
    try store.recordObserverHeartbeat("gate16-obs", "sqs", true, now - 600, 0, 60);
    try backdateAll(alloc, store, &all_ids, now - 7200);
    {
        var p_auto_dead = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{});
        defer p_auto_dead.deinit();
        try std.testing.expect(!p_auto_dead.observer_active);
        try std.testing.expect(!p_auto_dead.fast_path_enabled);
        try std.testing.expectEqual(@as(usize, 5), p_auto_dead.refreshed_count);
    }

    try backdateAll(alloc, store, &all_ids, now - 7200);
    {
        var p_deps_mode = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{ .refresh_mode = .deps });
        defer p_deps_mode.deinit();
        try std.testing.expectEqual(planner.RefreshMode.deps, p_deps_mode.refresh_mode);
        try std.testing.expect(p_deps_mode.fast_path_enabled);
        try std.testing.expectEqual(@as(usize, 3), p_deps_mode.refreshed_count);
        try std.testing.expectEqual(@as(usize, 2), p_deps_mode.dep_refreshed_count);
        try std.testing.expectEqual(@as(usize, 1), p_deps_mode.mutationCount());
    }

    // 7. DELETE seed: removing leaf C from IR refreshes stale upstream A & B via stored edges
    //    while keeping unrelated X & Y untouched.
    try store.recordObserverHeartbeat("gate16-obs", "sqs", true, now, 0, 300);
    try backdateAll(alloc, store, &all_ids, now - 600);
    var pm3 = planner.ProviderManager.init(alloc, io, client, &ir3_del, null);
    defer pm3.deinit();
    {
        var p_del_leaf = try planner.planGraph(alloc, io, store, &pm3, &ir3_del, .{});
        defer p_del_leaf.deinit();
        try std.testing.expectEqual(@as(usize, 2), p_del_leaf.refreshed_count);
        try std.testing.expectEqual(@as(usize, 2), p_del_leaf.dep_refreshed_count);
        try std.testing.expectEqual(@as(usize, 1), p_del_leaf.deleteCount());
    }
}

// ============================================================================
// Verification Gate 17: Scoped Observer Coverage, Event-Only Max-Age, Parallel
// Wave Planning, Attribute-Level Diffs + Sensitive Masking, Targets, Replaces,
// Leases/State Inspection, and Root HCL Outputs
// ============================================================================
test "Verification Gate 17: Scoped Observers, Parallel Plan, Sensitive Diff, Targets, Locks, State, Outputs" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate17-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate17-cloud-{d}.json", .{tag});
    defer alloc.free(cloud_file);
    defer Io.Dir.cwd().deleteFile(io, cloud_file) catch {};

    const sq = try sqlite_mod.SqliteStore.open(alloc, io, db_path);
    const store = sq.graphStore();
    defer store.deinit();

    // 1. Unit assertions on scoped observer coverage & target pattern matching.
    {
        const aws_hbs = [_]gs.ObserverHeartbeatRecord{.{
            .observer_id = "lambda-acct-a",
            .mode = "sqs",
            .sqs_enabled = true,
            .last_heartbeat_at = 1000,
            .last_sweep_at = 0,
            .expires_at = 2000,
            .scope_provider = "aws",
            .scope_account = "111122223333",
            .scope_region = "",
        }};
        const aws_a = ir_mod.NodeSpec{
            .id = "aws_s3_bucket.a",
            .kind = .resource,
            .account_id = "111122223333",
            .region = "eu-north-1",
            .provider_key = "aws:111122223333",
            .type_name = "aws_s3_bucket",
            .config_json = "{}",
            .depends_on = &.{},
        };
        const aws_b = ir_mod.NodeSpec{
            .id = "aws_s3_bucket.b",
            .kind = .resource,
            .account_id = "222233334444",
            .region = "eu-north-1",
            .provider_key = "aws:222233334444",
            .type_name = "aws_s3_bucket",
            .config_json = "{}",
            .depends_on = &.{},
        };
        const cf_a = ir_mod.NodeSpec{
            .id = "cloudflare_record.dns",
            .kind = .resource,
            .account_id = "111122223333",
            .region = "global",
            .provider_key = "cloudflare:default",
            .type_name = "cloudflare_record",
            .config_json = "{}",
            .depends_on = &.{},
        };
        const cov_a = planner.evaluateObserverCoverage(&aws_a, &aws_hbs);
        try std.testing.expect(cov_a.covered);
        try std.testing.expect(cov_a.event_only);
        const cov_b = planner.evaluateObserverCoverage(&aws_b, &aws_hbs);
        try std.testing.expect(!cov_b.covered);
        const cov_cf = planner.evaluateObserverCoverage(&cf_a, &aws_hbs);
        try std.testing.expect(!cov_cf.covered);

        try std.testing.expect(planner.matchesTargetPattern("module.net.aws_vpc.main", "module.net"));
        try std.testing.expect(planner.matchesTargetPattern("aws_subnet.pub[\"a\"]", "aws_subnet.pub"));
        try std.testing.expect(!planner.matchesTargetPattern("module.network.aws_vpc.main", "module.net"));
    }

    // 2. Multi-account graph + sensitive attribute + parallel wave planning (6 independent buckets).
    const makeIr = struct {
        fn build(a: std.mem.Allocator, cloud: []const u8, env_a: []const u8, secret_a: []const u8, env_b: []const u8) ![]u8 {
            return std.fmt.allocPrint(a,
                \\{{
                \\  "ir_version": 1,
                \\  "providers": {{
                \\    "aws:111122223333": {{
                \\      "binary": "{s}",
                \\      "args": ["--protocol=6"],
                \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
                \\      "config": {{ "region": "eu-north-1", "account_id": "111122223333" }}
                \\    }},
                \\    "aws:222233334444": {{
                \\      "binary": "{s}",
                \\      "args": ["--protocol=6"],
                \\      "env": {{ "TESTPROVIDER_STATE_FILE": "{s}" }},
                \\      "config": {{ "region": "eu-north-1", "account_id": "222233334444" }}
                \\    }}
                \\  }},
                \\  "nodes": [
                \\    {{
                \\      "id": "aws_s3_bucket.acct_a",
                \\      "account_id": "111122223333",
                \\      "region": "eu-north-1",
                \\      "provider_key": "aws:111122223333",
                \\      "type": "aws_s3_bucket",
                \\      "config": {{ "bucket": "gate17-a", "secret_token": "{s}", "tags": {{ "Env": "{s}" }} }}
                \\    }},
                \\    {{
                \\      "id": "aws_s3_bucket.acct_b",
                \\      "account_id": "222233334444",
                \\      "region": "eu-north-1",
                \\      "provider_key": "aws:222233334444",
                \\      "type": "aws_s3_bucket",
                \\      "config": {{ "bucket": "gate17-b", "tags": {{ "Env": "{s}" }} }}
                \\    }},
                \\    {{
                \\      "id": "aws_s3_bucket.w1",
                \\      "account_id": "111122223333",
                \\      "region": "eu-north-1",
                \\      "provider_key": "aws:111122223333",
                \\      "type": "aws_s3_bucket",
                \\      "config": {{ "bucket": "gate17-w1" }}
                \\    }},
                \\    {{
                \\      "id": "aws_s3_bucket.w2",
                \\      "account_id": "111122223333",
                \\      "region": "eu-north-1",
                \\      "provider_key": "aws:111122223333",
                \\      "type": "aws_s3_bucket",
                \\      "config": {{ "bucket": "gate17-w2" }}
                \\    }},
                \\    {{
                \\      "id": "aws_s3_bucket.w3",
                \\      "account_id": "111122223333",
                \\      "region": "eu-north-1",
                \\      "provider_key": "aws:111122223333",
                \\      "type": "aws_s3_bucket",
                \\      "config": {{ "bucket": "gate17-w3" }}
                \\    }},
                \\    {{
                \\      "id": "aws_s3_bucket.w4",
                \\      "account_id": "111122223333",
                \\      "region": "eu-north-1",
                \\      "provider_key": "aws:111122223333",
                \\      "type": "aws_s3_bucket",
                \\      "config": {{ "bucket": "gate17-w4" }}
                \\    }}
                \\  ]
                \\}}
            , .{ testproviderBin(), cloud, testproviderBin(), cloud, secret_a, env_a, env_b });
        }
    }.build;

    const ir1_json = try makeIr(alloc, cloud_file, "v1", "top-secret-v1", "v1");
    defer alloc.free(ir1_json);
    var ir1 = try ir_mod.parseGraphIR(alloc, ir1_json);
    defer ir1.deinit();

    const ir2_json = try makeIr(alloc, cloud_file, "v2", "top-secret-v2", "v2");
    defer alloc.free(ir2_json);
    var ir2 = try ir_mod.parseGraphIR(alloc, ir2_json);
    defer ir2.deinit();

    const client = try shim_mod.Client.init(alloc, io, tfshimBin());
    defer client.deinit();

    var pm1 = planner.ProviderManager.init(alloc, io, client, &ir1, null);
    defer pm1.deinit();

    // Bootstrap apply (all 6 resources created cleanly in parallel wave 0).
    var p_init = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .parallelism = 4 });
    defer p_init.deinit();
    const s_init = try executor.applyPlan(alloc, io, store, &pm1, &ir1, &p_init, .{ .run_id = "gate17-init" });
    try std.testing.expectEqual(@as(usize, 6), s_init.created);

    // 3. Parallel wave refresh (parallelism=4) produces the exact same SHA-256 digest as sequential (parallelism=1).
    {
        var p_par = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .refresh_mode = .always, .parallelism = 4 });
        defer p_par.deinit();
        var p_seq = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .refresh_mode = .always, .parallelism = 1 });
        defer p_seq.deinit();
        try std.testing.expectEqual(@as(usize, 6), p_par.refreshed_count);
        try std.testing.expectEqual(@as(usize, 6), p_seq.refreshed_count);
        const d_par = try p_par.computeDigestHex(alloc);
        const d_seq = try p_seq.computeDigestHex(alloc);
        try std.testing.expectEqualStrings(&d_seq, &d_par);
    }

    // 4. Scoped event-only observer for account 111122223333 ONLY (last_sweep_at=0):
    //    Backdate all 6 nodes to 67m ago (> 1h polling default, < 24h event-only default).
    //    - Account 111122223333 nodes stay on fast-path (event-only 24h ceiling!).
    //    - Account 222233334444 (uninstrumented!) refreshes live (1 refreshed)!
    const now = executor.nowUnixSeconds(io);
    try store.recordObserverHeartbeatScoped("lambda-acct-a", "sqs", true, now, 0, 1800, "aws", "111122223333", "");
    const all_ids = [_][]const u8{
        "aws_s3_bucket.acct_a",
        "aws_s3_bucket.acct_b",
        "aws_s3_bucket.w1",
        "aws_s3_bucket.w2",
        "aws_s3_bucket.w3",
        "aws_s3_bucket.w4",
    };
    for (all_ids) |id| {
        var rec = (try store.getNode(alloc, id)).?;
        defer rec.deinit(alloc);
        try store.updateObservedState(id, rec.live_state_json, rec.private_state_blob, rec.identity_json, .CLEAN, now - 4000);
    }
    {
        var p_scoped = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{});
        defer p_scoped.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_scoped.refreshed_count);
    }
    // Explicit --max-age 600 overrides event-only 24h default and refreshes all 6!
    for (all_ids) |id| {
        var rec = (try store.getNode(alloc, id)).?;
        defer rec.deinit(alloc);
        try store.updateObservedState(id, rec.live_state_json, rec.private_state_blob, rec.identity_json, .CLEAN, now - 4000);
    }
    {
        var p_explicit = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .max_age_sec = 600, .max_age_explicit = true });
        defer p_explicit.deinit();
        try std.testing.expectEqual(@as(usize, 6), p_explicit.refreshed_count);
    }

    // 5. Attribute-level diff + provider-schema sensitive masking + --target + --replace!
    var pm2 = planner.ProviderManager.init(alloc, io, client, &ir2, null);
    defer pm2.deinit();
    {
        // `--target aws_s3_bucket.acct_a` mutates ONLY acct_a (ignoring acct_b's edit!).
        const targets = [_][]const u8{"aws_s3_bucket.acct_a"};
        var p_tgt = try planner.planGraph(alloc, io, store, &pm2, &ir2, .{ .targets = &targets });
        defer p_tgt.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_tgt.mutationCount());
        var saw_a = false;
        for (p_tgt.items) |*item| {
            if (std.mem.eql(u8, item.node_id, "aws_s3_bucket.acct_a")) {
                saw_a = true;
                try std.testing.expectEqual(planner.PlanAction.UPDATE, item.action);
                try std.testing.expect(item.sensitive_attrs.len > 0);
                const diff = try planner.formatNodeDiff(alloc, item);
                defer alloc.free(diff);
                try std.testing.expect(std.mem.indexOf(u8, diff, "~ tags.Env = \"v1\" -> \"v2\"") != null);
                try std.testing.expect(std.mem.indexOf(u8, diff, "~ secret_token = (sensitive value) -> (sensitive value)") != null);
                try std.testing.expect(std.mem.indexOf(u8, diff, "top-secret-v1") == null);
                try std.testing.expect(std.mem.indexOf(u8, diff, "top-secret-v2") == null);
            } else if (std.mem.eql(u8, item.node_id, "aws_s3_bucket.acct_b")) {
                try std.testing.expectEqual(planner.PlanAction.NOOP, item.action);
            }
        }
        try std.testing.expect(saw_a);
    }
    {
        // `--replace aws_s3_bucket.w1` forces REPLACE even when w1 config is unchanged!
        const rep = [_][]const u8{"aws_s3_bucket.w1"};
        var p_rep = try planner.planGraph(alloc, io, store, &pm1, &ir1, .{ .replace_targets = &rep });
        defer p_rep.deinit();
        try std.testing.expectEqual(@as(usize, 1), p_rep.replaceCount());
        for (p_rep.items) |*item| {
            if (std.mem.eql(u8, item.node_id, "aws_s3_bucket.w1")) {
                try std.testing.expectEqual(planner.PlanAction.REPLACE, item.action);
                const diff = try planner.formatNodeDiff(alloc, item);
                defer alloc.free(diff);
                try std.testing.expect(std.mem.indexOf(u8, diff, "cli.--replace") != null);
            }
        }
    }

    // 6. Active lease inspection (`listActiveLeases`) + CLI `substate locks`, `state`, and `output`!
    {
        const seed = [_][]const u8{"aws_s3_bucket.w2"};
        var lr = try store.acquireSubgraphLease(alloc, &seed, "gate17-lock-holder", now, 120);
        defer lr.deinit(alloc);

        const active = try store.listActiveLeases(alloc, now);
        defer {
            for (active) |*l| l.deinit(alloc);
            alloc.free(active);
        }
        try std.testing.expectEqual(@as(usize, 1), active.len);
        try std.testing.expectEqualStrings("gate17-lock-holder", active[0].run_id);
        try std.testing.expectEqualStrings("aws_s3_bucket.w2", active[0].node_id);

        try store.releaseLease("gate17-lock-holder");
    }

    // 7. End-to-end CLI `substate apply` + `substate output` (sensitive masked vs --json) + `substate state list/show/rm`!
    const hcl_dir = try std.fmt.allocPrint(alloc, "/tmp/substate-gate17-hcl-{d}", .{tag});
    defer alloc.free(hcl_dir);
    defer Io.Dir.cwd().deleteTree(io, hcl_dir) catch {};
    try Io.Dir.cwd().createDirPath(io, hcl_dir);

    const hcl_main = try std.fmt.allocPrint(alloc, "{s}/main.tf", .{hcl_dir});
    defer alloc.free(hcl_main);
    try Io.Dir.cwd().writeFile(io, .{
        .sub_path = hcl_main,
        .data =
        \\resource "aws_s3_bucket" "demo" {
        \\  bucket       = "gate17-hcl-out"
        \\  secret_token = "never-print-me"
        \\}
        \\
        \\output "bucket_id" {
        \\  value = aws_s3_bucket.demo.id
        \\}
        \\
        \\output "api_secret" {
        \\  value     = "super-secret-output-99"
        \\  sensitive = true
        \\}
        \\
        ,
    });

    const cli_db = try std.fmt.allocPrint(alloc, "/tmp/substate-gate17-cli-{d}.db", .{tag});
    defer alloc.free(cli_db);
    defer Io.Dir.cwd().deleteFile(io, cli_db) catch {};
    const cloud_env = try std.fmt.allocPrint(alloc, "TESTPROVIDER_STATE_FILE={s}", .{cloud_file});
    defer alloc.free(cloud_env);

    const runCliCapture = struct {
        fn exec(a: std.mem.Allocator, io_ctx: Io, argv: []const []const u8) ![]u8 {
            var child = try std.process.spawn(io_ctx, .{
                .argv = argv,
                .stdin = .ignore,
                .stdout = .pipe,
                .stderr = .pipe,
            });
            var out_b: std.ArrayList(u8) = .empty;
            errdefer out_b.deinit(a);
            if (child.stdout) |sf| {
                var tmp_b: [4096]u8 = undefined;
                while (true) {
                    var sl = [_][]u8{&tmp_b};
                    const n = sf.readStreaming(io_ctx, &sl) catch break;
                    if (n == 0) break;
                    try out_b.appendSlice(a, tmp_b[0..n]);
                }
                sf.close(io_ctx);
                child.stdout = null;
            }
            if (child.stderr) |ef| {
                var tmp_b: [4096]u8 = undefined;
                while (true) {
                    var sl = [_][]u8{&tmp_b};
                    const n = ef.readStreaming(io_ctx, &sl) catch break;
                    if (n == 0) break;
                }
                ef.close(io_ctx);
                child.stderr = null;
            }
            const term = try child.wait(io_ctx);
            switch (term) {
                .exited => |code| try std.testing.expectEqual(@as(u8, 0), code),
                else => return error.TestUnexpectedResult,
            }
            return try out_b.toOwnedSlice(a);
        }
    }.exec;

    // 7a. `substate plan` shows attribute diff with secret_token masked!
    {
        const plan_out = try runCliCapture(alloc, io, &.{
            "/usr/bin/env",    cloud_env,      substateBin(), "plan",      hcl_dir,
            "--db",            cli_db,         "--tfshim",    tfshimBin(), "--provider",
            testproviderBin(), "--no-refresh",
        });
        defer alloc.free(plan_out);
        try std.testing.expect(std.mem.indexOf(u8, plan_out, "+ bucket = \"gate17-hcl-out\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, plan_out, "+ secret_token = (sensitive value)") != null);
        try std.testing.expect(std.mem.indexOf(u8, plan_out, "never-print-me") == null);
    }

    // 7b. `substate apply`
    {
        const apply_out = try runCliCapture(alloc, io, &.{
            "/usr/bin/env",    cloud_env,      substateBin(), "apply",     hcl_dir,
            "--db",            cli_db,         "--tfshim",    tfshimBin(), "--provider",
            testproviderBin(), "--no-refresh",
        });
        defer alloc.free(apply_out);
        try std.testing.expect(std.mem.indexOf(u8, apply_out, "created=1") != null);
    }

    // 7c. `substate output` masks sensitive output in text mode and exposes structured JSON with --json!
    {
        const text_out = try runCliCapture(alloc, io, &.{
            "/usr/bin/env",    cloud_env, substateBin(), "output",    hcl_dir,
            "--db",            cli_db,    "--tfshim",    tfshimBin(), "--provider",
            testproviderBin(),
        });
        defer alloc.free(text_out);
        try std.testing.expect(std.mem.indexOf(u8, text_out, "bucket_id = \"gate17-hcl-out\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, text_out, "api_secret = (sensitive value)") != null);
        try std.testing.expect(std.mem.indexOf(u8, text_out, "super-secret-output-99") == null);

        const json_out = try runCliCapture(alloc, io, &.{
            "/usr/bin/env",    cloud_env, substateBin(), "output",    hcl_dir,
            "--db",            cli_db,    "--tfshim",    tfshimBin(), "--provider",
            testproviderBin(), "--json",
        });
        defer alloc.free(json_out);
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"bucket_id\":{\"sensitive\":false,\"value\":\"gate17-hcl-out\"}") != null);
        try std.testing.expect(std.mem.indexOf(u8, json_out, "\"api_secret\":{\"sensitive\":true,\"value\":\"super-secret-output-99\"}") != null);
    }

    // 7d. `substate state list`, `state show`, `locks`, and `state rm`!
    {
        const list_out = try runCliCapture(alloc, io, &.{ substateBin(), "state", "list", "--db", cli_db });
        defer alloc.free(list_out);
        try std.testing.expect(std.mem.indexOf(u8, list_out, "aws_s3_bucket.demo") != null);

        const show_out = try runCliCapture(alloc, io, &.{ substateBin(), "state", "show", "aws_s3_bucket.demo", "--db", cli_db });
        defer alloc.free(show_out);
        try std.testing.expect(std.mem.indexOf(u8, show_out, "type             = aws_s3_bucket") != null);

        const locks_out = try runCliCapture(alloc, io, &.{ substateBin(), "locks", "--db", cli_db });
        defer alloc.free(locks_out);
        try std.testing.expect(std.mem.indexOf(u8, locks_out, "No active subgraph leases.") != null);

        const rm_out = try runCliCapture(alloc, io, &.{ substateBin(), "state", "rm", "aws_s3_bucket.demo", "--db", cli_db });
        defer alloc.free(rm_out);
        try std.testing.expect(std.mem.indexOf(u8, rm_out, "Removed 'aws_s3_bucket.demo'") != null);

        const list_after = try runCliCapture(alloc, io, &.{ substateBin(), "state", "list", "--db", cli_db });
        defer alloc.free(list_after);
        try std.testing.expectEqual(@as(usize, 0), std.mem.trim(u8, list_after, " \t\r\n").len);
    }
}
