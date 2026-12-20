const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const ir_mod = @import("../ir/graph_ir.zig");
const shim_mod = @import("../shim/client.zig");
const gs = @import("../store/graph_store.zig");
const sqlite_mod = @import("../store/sqlite.zig");
const planner = @import("../engine/planner.zig");
const executor = @import("../engine/executor.zig");
const scheduler = @import("../engine/scheduler.zig");
const resilience = @import("../engine/resilience.zig");
const observer = @import("../engine/observer.zig");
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
    try store.commitApplyIntent("intent-B", "s3/shared", lease_b.fencing_token, "{\"bucket\":\"shared\",\"tags\":{\"winner\":\"B\"}}", "{\"id\":\"shared\",\"bucket\":\"shared\",\"tags\":{\"winner\":\"B\"}}", null, null, 1, 1033);

    // Runner A wakes up as a ZOMBIE WRITER and tries to commit with stale fencing_token = 1!
    try std.testing.expectError(
        error.FencingTokenMismatch,
        store.commitApplyIntent("intent-A", "s3/shared", lease_a.fencing_token, "{\"bucket\":\"shared\"}", "{\"id\":\"shared\",\"bucket\":\"shared\",\"tags\":{\"winner\":\"ZOMBIE_A\"}}", null, null, 1, 1034),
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
            .last_observed_at = 1000,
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

        // With large max_age (3600s), nodes are still fresh -> fast-path 0 refreshed!
        var p_fresh = try planner.planGraph(alloc, io, store, &pm2, &ir_v1, .{ .max_age_sec = 3600 });
        defer p_fresh.deinit();
        try std.testing.expectEqual(@as(usize, 0), p_fresh.refreshed_count);
        try std.testing.expectEqual(@as(usize, 0), p_fresh.mutationCount());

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
// Verification Gate 8: Google SRE Error Budgets & Reliability-Only Freeze
// ============================================================================
test "Verification Gate 8: Google SRE Error Budget Freeze + Reliability-Only Drift Remediation" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const tag = Io.Clock.real.now(io).nanoseconds;
    const db_path = try std.fmt.allocPrint(alloc, "/tmp/substate-gate8-{d}.db", .{tag});
    defer alloc.free(db_path);
    defer Io.Dir.cwd().deleteFile(io, db_path) catch {};

    const cloud_file = try std.fmt.allocPrint(alloc, "/tmp/substate-gate8-cloud-{d}.json", .{tag});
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
        \\    {{ "id": "svc/b1", "account_id": "111122223333", "region": "eu-north-1", "type": "aws_s3_bucket", "config": {{ "bucket": "g8-b1", "tags": {{ "env": "prod" }} }} }}
        \\  ]
        \\}}
    , .{ testproviderBin(), cloud_file });
    defer alloc.free(ir_v1_json);

    var ir_v1 = try ir_mod.parseGraphIR(alloc, ir_v1_json);
    defer ir_v1.deinit();
    var pm = planner.ProviderManager.init(alloc, io, shim, &ir_v1, null);
    defer pm.deinit();

    var p1 = try planner.planGraph(alloc, io, store, &pm, &ir_v1, .{});
    defer p1.deinit();
    _ = try executor.applyPlan(alloc, io, store, &pm, &ir_v1, &p1, .{ .run_id = "g8-init" });

    // Exhaust the 99.0% error budget by recording historical failures (50 ops, 3 failed -> 6x burn rate).
    const now = executor.nowUnixSeconds(io);
    try store.recordRunHistory(.{
        .run_id = "g8-bad-run",
        .command = "apply",
        .started_at = now - 60,
        .finished_at = now - 50,
        .total_ops = 50,
        .failed_ops = 3,
        .status = "FAILED",
    });

    // 1. New feature change MUST be blocked by ErrorBudgetExhausted!
    const ir_feat_json = try std.mem.replaceOwned(u8, alloc, ir_v1_json, "\"env\": \"prod\"", "\"env\": \"feature-x\"");
    defer alloc.free(ir_feat_json);
    var ir_feat = try ir_mod.parseGraphIR(alloc, ir_feat_json);
    defer ir_feat.deinit();
    var p_feat = try planner.planGraph(alloc, io, store, &pm, &ir_feat, .{});
    defer p_feat.deinit();

    try std.testing.expectError(
        error.ErrorBudgetExhausted,
        executor.applyPlan(alloc, io, store, &pm, &ir_feat, &p_feat, .{
            .run_id = "g8-feat-blocked",
            .slo = .{ .target_pct = 99.0, .enforce = true },
        }),
    );

    // 2. Out-of-band cloud drift remediated under `--reliability-only` MUST BE ALLOWED during freeze!
    {
        const raw = try Io.Dir.cwd().readFileAlloc(io, cloud_file, alloc, .limited(8 * 1024 * 1024));
        defer alloc.free(raw);
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw, .{});
        defer parsed.deinit();
        var it = parsed.value.object.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.*.object.getPtr("tags")) |tv| {
                if (tv.*.object.getPtr("env")) |ev| ev.* = .{ .string = "drifted-console" };
            }
        }
        const s = try ir_mod.stringifyValue(alloc, parsed.value);
        defer alloc.free(s);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = cloud_file, .data = s });
    }

    const obs = try observer.runObserveSweep(alloc, io, store, &pm, .{});
    try std.testing.expectEqual(@as(usize, 1), obs.drifted);

    var p_fix = try planner.planGraph(alloc, io, store, &pm, &ir_v1, .{});
    defer p_fix.deinit();
    try std.testing.expectEqual(@as(usize, 1), p_fix.driftCount());

    const s_fix = try executor.applyPlan(alloc, io, store, &pm, &ir_v1, &p_fix, .{
        .run_id = "g8-reliability-fix",
        .slo = .{ .target_pct = 99.0, .enforce = true, .reliability_only = true },
    });
    try std.testing.expectEqual(@as(usize, 1), s_fix.updated);
}

// ============================================================================
// Verification Gate 9: Netflix Chaos Monkey Multi-Seed Fault Injection &
// Exponential-Backoff Self-Healing + Idempotent Crash Recovery
// ============================================================================
test "Verification Gate 9: Netflix Chaos Monkey (Transient RPC Retries + Crash Self-Healing)" {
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


