const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const ir_mod = @import("../ir/graph_ir.zig");
const planner = @import("planner.zig");
const scheduler = @import("scheduler.zig");
const executor = @import("executor.zig");

pub const ObserveOptions = struct {
    max_batch: usize = 50,
    rate_limit_per_sec: f64 = 5.0,
    max_concurrency: usize = 4,
};

pub const ObserveSummary = struct {
    polled: usize = 0,
    drifted: usize = 0,
    clean: usize = 0,
};

/// Ingests an AWS EventBridge / CloudTrail JSON event and marks matching resource nodes
/// in the `GraphStore` as `DRIFTED` so the background observer prioritizes them for
/// immediate `resource.read` refresh.
pub fn ingestCloudTrailEvent(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
) !usize {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, event_json, .{}) catch {
        return error.InvalidEventJson;
    };
    const root = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidEventJson,
    };

    const event_account: ?[]const u8 = if (root.get("account")) |av|
        if (av == .string) av.string else null
    else
        null;

    // Collect all candidate resource identifiers mentioned in `detail` (bucketName, vpcId, subnetId, arn, id, etc.).
    var needles: std.ArrayList([]const u8) = .empty;
    if (root.get("detail")) |det| {
        try collectIdentifierStrings(a, det, &needles);
    }
    if (root.get("resources")) |res_arr| {
        if (res_arr == .array) {
            for (res_arr.array.items) |r| {
                if (r == .string and r.string.len >= 4) try needles.append(a, r.string);
            }
        }
    }
    if (needles.items.len == 0) return 0;

    const nodes = if (event_account) |acc|
        try store.listNodesByAccount(alloc, acc)
    else
        try store.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }

    const now = executor.nowUnixSeconds(io);
    var marked: usize = 0;

    for (nodes) |node| {
        if (event_account) |acc| {
            if (!std.mem.eql(u8, node.account_id, acc)) continue;
        }
        const live = node.live_state_json orelse continue;

        var matched = false;
        for (needles.items) |needle| {
            if (std.mem.indexOf(u8, live, needle) != null) {
                matched = true;
                break;
            }
        }
        if (matched) {
            try store.markNodeStatus(node.node_id, .DRIFTED, now);
            marked += 1;
        }
    }
    return marked;
}

fn collectIdentifierStrings(a: Allocator, val: std.json.Value, out: *std.ArrayList([]const u8)) Allocator.Error!void {
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                if (e.value_ptr.* == .string and e.value_ptr.string.len >= 4) {
                    if (std.mem.indexOf(u8, k, "Id") != null or
                        std.mem.indexOf(u8, k, "id") != null or
                        std.mem.indexOf(u8, k, "Arn") != null or
                        std.mem.indexOf(u8, k, "arn") != null or
                        std.mem.indexOf(u8, k, "bucket") != null or
                        std.mem.indexOf(u8, k, "Bucket") != null or
                        std.mem.indexOf(u8, k, "Name") != null)
                    {
                        try out.append(a, e.value_ptr.string);
                    }
                } else {
                    try collectIdentifierStrings(a, e.value_ptr.*, out);
                }
            }
        },
        .array => |arr| {
            for (arr.items) |item| try collectIdentifierStrings(a, item, out);
        },
        else => {},
    }
}

/// Runs one prioritized observation sweep over the unified graph:
/// - Prioritizes `DRIFTED` and `RECONCILE_NEEDED` nodes first, then oldest `last_observed_at`.
/// - Calls `resource.read` under low-rate per-(account, service) throttling.
/// - Marks nodes `DRIFTED` when live cloud state differs from stored `live_state_json`,
///   or `CLEAN` when verified in sync.
pub fn runObserveSweep(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
    opts: ObserveOptions,
) !ObserveSummary {
    const nodes = try store.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }

    // Filter to live resources (skip IN_FLIGHT and uncreated nodes).
    var candidates: std.ArrayList(*const gs.NodeRecord) = .empty;
    defer candidates.deinit(alloc);
    for (nodes) |*n| {
        if (n.live_state_json != null and n.status != .IN_FLIGHT) {
            try candidates.append(alloc, n);
        }
    }

    // Sort by priority: DRIFTED / RECONCILE_NEEDED first, then oldest last_observed_at.
    std.mem.sort(*const gs.NodeRecord, candidates.items, {}, struct {
        fn lessThan(_: void, a: *const gs.NodeRecord, b: *const gs.NodeRecord) bool {
            const pa: u8 = switch (a.status) {
                .DRIFTED => 0,
                .RECONCILE_NEEDED => 1,
                .CLEAN => 2,
                .IN_FLIGHT => 3,
            };
            const pb: u8 = switch (b.status) {
                .DRIFTED => 0,
                .RECONCILE_NEEDED => 1,
                .CLEAN => 2,
                .IN_FLIGHT => 3,
            };
            if (pa != pb) return pa < pb;
            return a.last_observed_at < b.last_observed_at;
        }
    }.lessThan);

    const limit = @min(candidates.items.len, opts.max_batch);
    if (limit == 0) return .{};

    var sched = scheduler.AdaptiveScheduler.init(
        alloc,
        io,
        .{ .capacity = @max(opts.rate_limit_per_sec, 1.0), .refill_per_sec = opts.rate_limit_per_sec },
        opts.max_concurrency,
    );
    defer sched.deinit();

    const SweepCtx = struct {
        alloc: Allocator,
        io: Io,
        store: gs.GraphStore,
        providers: *planner.ProviderManager,
        nodes_by_id: *const std.StringHashMapUnmanaged(*const gs.NodeRecord),
        polled: std.atomic.Value(usize) = .init(0),
        drifted: std.atomic.Value(usize) = .init(0),
        clean: std.atomic.Value(usize) = .init(0),

        fn pollOne(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            const node = self.nodes_by_id.get(task.id).?;

            _ = try self.providers.ensureOpen(node.provider_key);
            var rres = try self.providers.client.resourceRead(.{
                .provider_key = node.provider_key,
                .type_name = node.type_name,
                .current_state_json = node.live_state_json.?,
                .private_b64 = node.private_state_blob,
                .current_identity_json = node.identity_json,
            });
            defer rres.deinit();
            if (rres.has_error_diag) return;

            const is_drifted = if (rres.new_state_json) |ns|
                !ir_mod.jsonEqual(self.alloc, node.live_state_json.?, ns)
            else
                true;

            const next_status: gs.NodeStatus = if (is_drifted) .DRIFTED else .CLEAN;
            try self.store.updateObservedState(
                node.node_id,
                rres.new_state_json,
                rres.private_b64,
                rres.new_identity_json,
                next_status,
                executor.nowUnixSeconds(self.io),
            );

            _ = self.polled.fetchAdd(1, .monotonic);
            if (is_drifted) {
                _ = self.drifted.fetchAdd(1, .monotonic);
            } else {
                _ = self.clean.fetchAdd(1, .monotonic);
            }
        }
    };

    var by_id: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer by_id.deinit(alloc);
    const tasks = try alloc.alloc(scheduler.AdaptiveScheduler.Task, limit);
    defer alloc.free(tasks);

    var ctx = SweepCtx{
        .alloc = alloc,
        .io = io,
        .store = store,
        .providers = providers,
        .nodes_by_id = &by_id,
    };

    for (candidates.items[0..limit], 0..) |node, i| {
        try by_id.put(alloc, node.node_id, node);
        tasks[i] = .{
            .id = node.node_id,
            .account_id = node.account_id,
            .type_name = node.type_name,
            .ctx = &ctx,
        };
    }

    try sched.runBatch(tasks, SweepCtx.pollOne);

    return .{
        .polled = ctx.polled.load(.acquire),
        .drifted = ctx.drifted.load(.acquire),
        .clean = ctx.clean.load(.acquire),
    };
}

test "CloudTrail EventBridge event marks matching node DRIFTED" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/audit-logs",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"prod-audit-logs-1111\",\"bucket\":\"prod-audit-logs-1111\"}",
        .status = .CLEAN,
    });

    const event =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "region": "eu-north-1",
        \\  "detail": {
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "prod-audit-logs-1111" }
        \\  }
        \\}
    ;

    const marked = try ingestCloudTrailEvent(alloc, io, store, event);
    try std.testing.expectEqual(@as(usize, 1), marked);

    var node = (try store.getNode(alloc, "s3/audit-logs")).?;
    defer node.deinit(alloc);
    try std.testing.expectEqual(gs.NodeStatus.DRIFTED, node.status);
}
