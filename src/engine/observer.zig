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
    drifted_only: bool = false,
    singleflight: ?*ReadSingleflight = null,
    observer_id: []const u8 = "substate-observe",
    heartbeat_ttl_sec: i64 = 180,
    sqs_enabled: bool = false,
};

pub const ObserveSummary = struct {
    polled: usize = 0,
    drifted: usize = 0,
    clean: usize = 0,
    coalesced: usize = 0,
    errors: usize = 0,
};

pub const ReadOutcome = struct {
    polled: bool = false,
    drifted: bool = false,
    coalesced: bool = false,
    had_error: bool = false,
};

/// Singleflight read coalescer (`R-12`): guarantees at most one concurrent `resource.read`
/// RPC is in-flight per `node_id` across overlapping observe sweeps or EventBridge bursts.
/// Concurrent callers for the same `node_id` await and share the leader's result.
pub const ReadSingleflight = struct {
    const Call = struct {
        done: bool = false,
        err: ?anyerror = null,
        polled: bool = false,
        drifted: bool = false,
        had_error: bool = false,
        waiters: usize = 0,
        cond: Io.Condition = .init,
    };

    alloc: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    inflight: std.StringHashMapUnmanaged(*Call) = .empty,
    coalesced_total: std.atomic.Value(usize) = .init(0),

    pub fn init(alloc: Allocator, io: Io) ReadSingleflight {
        return .{ .alloc = alloc, .io = io };
    }

    pub fn deinit(self: *ReadSingleflight) void {
        var it = self.inflight.iterator();
        while (it.next()) |e| {
            self.alloc.free(e.key_ptr.*);
            self.alloc.destroy(e.value_ptr.*);
        }
        self.inflight.deinit(self.alloc);
    }

    pub fn do(
        self: *ReadSingleflight,
        node_id: []const u8,
        ctx: anytype,
        comptime workFn: fn (@TypeOf(ctx)) anyerror!ReadOutcome,
    ) !ReadOutcome {
        self.mu.lockUncancelable(self.io);
        if (self.inflight.get(node_id)) |call| {
            call.waiters += 1;
            _ = self.coalesced_total.fetchAdd(1, .monotonic);
            while (!call.done) {
                call.cond.waitUncancelable(self.io, &self.mu);
            }
            const res = ReadOutcome{
                .polled = call.polled,
                .drifted = call.drifted,
                .coalesced = true,
                .had_error = call.had_error,
            };
            const err = call.err;
            call.waiters -= 1;
            if (call.waiters == 0) {
                self.alloc.destroy(call);
            }
            self.mu.unlock(self.io);
            if (err) |e| return e;
            return res;
        }

        const call = self.alloc.create(Call) catch |err| {
            self.mu.unlock(self.io);
            return err;
        };
        call.* = .{};
        const key = self.alloc.dupe(u8, node_id) catch |err| {
            self.alloc.destroy(call);
            self.mu.unlock(self.io);
            return err;
        };
        self.inflight.put(self.alloc, key, call) catch |err| {
            self.alloc.free(key);
            self.alloc.destroy(call);
            self.mu.unlock(self.io);
            return err;
        };
        self.mu.unlock(self.io);

        const result = workFn(ctx);

        self.mu.lockUncancelable(self.io);
        if (self.inflight.fetchRemove(key)) |kv| {
            self.alloc.free(kv.key);
        }
        if (result) |ok| {
            call.polled = ok.polled;
            call.drifted = ok.drifted;
            call.had_error = ok.had_error;
        } else |e| {
            call.err = e;
        }
        call.done = true;
        if (call.waiters == 0) {
            self.alloc.destroy(call);
        } else {
            call.cond.broadcast(self.io);
        }
        self.mu.unlock(self.io);

        return result;
    }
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
                if (std.mem.eql(u8, k, "eventName") or
                    std.mem.eql(u8, k, "eventSource") or
                    std.mem.eql(u8, k, "eventID") or
                    std.mem.eql(u8, k, "requestID") or
                    std.mem.eql(u8, k, "eventType") or
                    std.mem.eql(u8, k, "userAgent") or
                    std.mem.eql(u8, k, "recipientAccountId") or
                    std.mem.eql(u8, k, "accountId")) continue;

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
        if (n.live_state_json == null or n.status == .IN_FLIGHT) continue;
        if (opts.drifted_only and n.status != .DRIFTED and n.status != .RECONCILE_NEEDED) continue;
        try candidates.append(alloc, n);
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
    if (limit == 0) {
        if (opts.heartbeat_ttl_sec > 0) {
            const hb_now = executor.nowUnixSeconds(io);
            try store.recordObserverHeartbeat(
                opts.observer_id,
                if (opts.drifted_only) "drifted_only" else "poll",
                opts.sqs_enabled,
                hb_now,
                if (!opts.drifted_only) hb_now else 0,
                opts.heartbeat_ttl_sec,
            );
        }
        return .{};
    }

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
        live_states: *const std.StringHashMapUnmanaged([]const u8),
        singleflight: ?*ReadSingleflight = null,
        polled: std.atomic.Value(usize) = .init(0),
        drifted: std.atomic.Value(usize) = .init(0),
        clean: std.atomic.Value(usize) = .init(0),
        coalesced: std.atomic.Value(usize) = .init(0),
        errors: std.atomic.Value(usize) = .init(0),

        const Self = @This();
        const OneCtx = struct {
            sweep: *Self,
            node: *const gs.NodeRecord,
        };

        fn executeRead(c: OneCtx) !ReadOutcome {
            const self = c.sweep;
            const node = c.node;

            _ = self.providers.ensureOpen(node.provider_key) catch {
                return .{ .polled = false, .drifted = false, .had_error = true };
            };
            var rres = self.providers.client.resourceRead(.{
                .provider_key = node.provider_key,
                .type_name = node.type_name,
                .current_state_json = node.live_state_json.?,
                .private_b64 = node.private_state_blob,
                .current_identity_json = node.identity_json,
            }) catch {
                return .{ .polled = false, .drifted = false, .had_error = true };
            };
            defer rres.deinit();
            if (rres.has_error_diag) return .{ .polled = false, .drifted = false, .had_error = true };

            var is_drifted = if (rres.new_state_json) |ns|
                !ir_mod.jsonEqual(self.alloc, node.live_state_json.?, ns)
            else
                true;

            // Filter benign ReadResource computed-field normalizations by confirming with
            // resource.plan against stored desired_config_json when available.
            if (is_drifted) {
                if (rres.new_state_json) |ns| {
                    if (node.desired_config_json) |desired_cfg| {
                        const resolved_cfg = try ir_mod.resolveConfigRefs(self.alloc, desired_cfg, self.live_states);
                        defer self.alloc.free(resolved_cfg);
                        var pres = try self.providers.client.resourcePlan(.{
                            .provider_key = node.provider_key,
                            .type_name = node.type_name,
                            .prior_state_json = ns,
                            .config_json = resolved_cfg,
                            .prior_private_b64 = rres.private_b64 orelse node.private_state_blob,
                            .prior_identity_json = rres.new_identity_json orelse node.identity_json,
                        });
                        defer pres.deinit();
                        if (!pres.has_error_diag and pres.requires_replace.len == 0) {
                            if (pres.planned_state_json) |ps| {
                                if (ir_mod.jsonEqual(self.alloc, ns, ps) and !ir_mod.containsUnknown(self.alloc, ps)) {
                                    is_drifted = false;
                                }
                            }
                        }
                    }
                }
            }

            const next_status: gs.NodeStatus = if (is_drifted) .DRIFTED else .CLEAN;
            try self.store.updateObservedState(
                node.node_id,
                rres.new_state_json,
                rres.private_b64,
                rres.new_identity_json,
                next_status,
                executor.nowUnixSeconds(self.io),
            );
            return .{ .polled = true, .drifted = is_drifted };
        }

        fn pollOne(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            const node = self.nodes_by_id.get(task.id).?;
            const one_ctx = OneCtx{ .sweep = self, .node = node };
            const outcome = (if (self.singleflight) |sf|
                sf.do(node.node_id, one_ctx, executeRead)
            else
                executeRead(one_ctx)) catch {
                _ = self.errors.fetchAdd(1, .monotonic);
                return;
            };

            if (outcome.coalesced) {
                _ = self.coalesced.fetchAdd(1, .monotonic);
                return;
            }
            if (outcome.had_error) {
                _ = self.errors.fetchAdd(1, .monotonic);
                return;
            }
            if (!outcome.polled) return;
            _ = self.polled.fetchAdd(1, .monotonic);
            if (outcome.drifted) {
                _ = self.drifted.fetchAdd(1, .monotonic);
            } else {
                _ = self.clean.fetchAdd(1, .monotonic);
            }
        }
    };

    var live_states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer live_states.deinit(alloc);
    for (nodes) |*n| {
        if (n.live_state_json) |ls| {
            try live_states.put(alloc, n.node_id, ls);
        }
    }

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
        .live_states = &live_states,
        .singleflight = opts.singleflight,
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

    const err_count = ctx.errors.load(.acquire);
    // Only renew the healthy observer heartbeat when every observed node succeeded cleanly.
    // On partial read failures (e.g. AccessDenied / dead provider), immediately invalidate
    // this observer's heartbeat (`ttl_sec = 0`, `mode = "error"`) so `substate plan` fails
    // safe to live refresh right away and `substate observe-health` / `/healthz` report unhealthy.
    if (opts.heartbeat_ttl_sec > 0) {
        if (err_count == 0) {
            const hb_now = executor.nowUnixSeconds(io);
            try store.recordObserverHeartbeat(
                opts.observer_id,
                if (opts.drifted_only) "drifted_only" else "poll",
                opts.sqs_enabled,
                hb_now,
                if (!opts.drifted_only) hb_now else 0,
                opts.heartbeat_ttl_sec,
            );
        } else {
            store.recordObserverHeartbeat(
                opts.observer_id,
                "error",
                opts.sqs_enabled,
                0,
                0,
                0,
            ) catch {};
        }
    }

    return .{
        .polled = ctx.polled.load(.acquire),
        .drifted = ctx.drifted.load(.acquire),
        .clean = ctx.clean.load(.acquire),
        .coalesced = ctx.coalesced.load(.acquire),
        .errors = err_count,
    };
}

// ==================== Option B: EventBridge -> SQS Consumer ====================

pub const SqsPollOptions = struct {
    queue_url: []const u8,
    region: []const u8 = "eu-north-1",
    aws_profile: ?[]const u8 = null,
    max_messages: u8 = 10,
    wait_time_sec: u8 = 20, // SQS long polling (AGENTS.md cost guardrail #4)
};

pub const SqsPollSummary = struct {
    messages_received: usize = 0,
    nodes_marked_drifted: usize = 0,
    messages_deleted: usize = 0,
};

pub const SqsParseOutcome = struct {
    messages_received: usize,
    nodes_marked_drifted: usize,
    receipt_handles: [][]const u8,

    pub fn deinit(self: *SqsParseOutcome, alloc: Allocator) void {
        for (self.receipt_handles) |rh| alloc.free(rh);
        alloc.free(self.receipt_handles);
    }
};

/// Parses an AWS SQS `receive-message` JSON response, ingests each message body through
/// `ingestCloudTrailEvent`, and returns the receipt handles to delete in a single batch.
pub fn processSqsReceivePayload(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    sqs_json: []const u8,
) !SqsParseOutcome {
    const trimmed = std.mem.trim(u8, sqs_json, " \r\n\t");
    if (trimmed.len == 0) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    }

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, trimmed, .{}) catch {
        return error.InvalidSqsJson;
    };
    const root = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidSqsJson,
    };

    const msgs_val = root.get("Messages") orelse {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    };
    if (msgs_val != .array) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    }

    var handles: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (handles.items) |h| alloc.free(h);
        handles.deinit(alloc);
    }

    var received: usize = 0;
    var marked: usize = 0;

    for (msgs_val.array.items) |msg_val| {
        if (msg_val != .object) continue;
        received += 1;

        if (msg_val.object.get("Body")) |body_val| {
            if (body_val == .string and body_val.string.len > 0) {
                marked += ingestCloudTrailEvent(alloc, io, store, body_val.string) catch 0;
            }
        }
        if (msg_val.object.get("ReceiptHandle")) |rh_val| {
            if (rh_val == .string and rh_val.string.len > 0) {
                try handles.append(alloc, try alloc.dupe(u8, rh_val.string));
            }
        }
    }

    return .{
        .messages_received = received,
        .nodes_marked_drifted = marked,
        .receipt_handles = try handles.toOwnedSlice(alloc),
    };
}

/// Long-polls Amazon SQS (`receive-message`, batch up to 10, `WaitTimeSeconds=20`),
/// marks matching GraphStore nodes `DRIFTED`, and deletes processed messages via
/// `delete-message-batch` in a single request.
pub fn pollSqsQueueOnce(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    opts: SqsPollOptions,
) !SqsPollSummary {
    const max_str = try std.fmt.allocPrint(alloc, "{d}", .{@min(@max(opts.max_messages, 1), 10)});
    defer alloc.free(max_str);
    const wait_str = try std.fmt.allocPrint(alloc, "{d}", .{@min(opts.wait_time_sec, 20)});
    defer alloc.free(wait_str);

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    try argv.appendSlice(alloc, &.{
        "aws",
        "sqs",
        "receive-message",
        "--queue-url",
        opts.queue_url,
        "--region",
        opts.region,
        "--max-number-of-messages",
        max_str,
        "--wait-time-seconds",
        wait_str,
        "--output",
        "json",
    });
    if (opts.aws_profile) |prof| {
        try argv.appendSlice(alloc, &.{ "--profile", prof });
    }

    const recv_out = try runAwsCaptureStdout(alloc, io, argv.items);
    defer alloc.free(recv_out);

    var outcome = try processSqsReceivePayload(alloc, io, store, recv_out);
    defer outcome.deinit(alloc);

    var deleted: usize = 0;
    if (outcome.receipt_handles.len > 0) {
        var entries_buf: std.Io.Writer.Allocating = .init(alloc);
        defer entries_buf.deinit();
        const ew = &entries_buf.writer;
        try ew.writeByte('[');
        for (outcome.receipt_handles, 0..) |rh, idx| {
            if (idx > 0) try ew.writeByte(',');
            try ew.print("{{\"Id\":\"m{d}\",\"ReceiptHandle\":", .{idx});
            try std.json.Stringify.value(rh, .{}, ew);
            try ew.writeByte('}');
        }
        try ew.writeByte(']');

        var del_argv: std.ArrayList([]const u8) = .empty;
        defer del_argv.deinit(alloc);
        try del_argv.appendSlice(alloc, &.{
            "aws",
            "sqs",
            "delete-message-batch",
            "--queue-url",
            opts.queue_url,
            "--region",
            opts.region,
            "--entries",
            entries_buf.written(),
            "--output",
            "json",
        });
        if (opts.aws_profile) |prof| {
            try del_argv.appendSlice(alloc, &.{ "--profile", prof });
        }

        const del_out = try runAwsCaptureStdout(alloc, io, del_argv.items);
        alloc.free(del_out);
        deleted = outcome.receipt_handles.len;
    }

    return .{
        .messages_received = outcome.messages_received,
        .nodes_marked_drifted = outcome.nodes_marked_drifted,
        .messages_deleted = deleted,
    };
}

fn runAwsCaptureStdout(alloc: Allocator, io: Io, argv: []const []const u8) ![]u8 {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    var waited = false;
    errdefer if (!waited) child.kill(io);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    if (child.stdout) |stdout_file| {
        var buf: [8192]u8 = undefined;
        while (true) {
            var slices = [_][]u8{&buf};
            const n = stdout_file.readStreaming(io, &slices) catch break;
            if (n == 0) break;
            try out.appendSlice(alloc, buf[0..n]);
        }
        stdout_file.close(io);
        child.stdout = null;
    }

    waited = true;
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return error.AwsCliFailed,
        else => return error.AwsCliFailed,
    }
    return try out.toOwnedSlice(alloc);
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

test "SQS ReceiveMessage batch parses EventBridge CloudTrail payload and returns receipt handles" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/drift-target",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"substate-obs-bucket\",\"bucket\":\"substate-obs-bucket\"}",
        .status = .CLEAN,
    });

    const sqs_payload =
        \\{
        \\  "Messages": [
        \\    {
        \\      "MessageId": "msg-1",
        \\      "ReceiptHandle": "rh-abc-123",
        \\      "Body": "{\"source\":\"aws.s3\",\"account\":\"111122223333\",\"region\":\"eu-north-1\",\"detail\":{\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"requestParameters\":{\"bucketName\":\"substate-obs-bucket\"}}}"
        \\    }
        \\  ]
        \\}
    ;

    var res = try processSqsReceivePayload(alloc, io, store, sqs_payload);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 1), res.messages_received);
    try std.testing.expectEqual(@as(usize, 1), res.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 1), res.receipt_handles.len);
    try std.testing.expectEqualStrings("rh-abc-123", res.receipt_handles[0]);

    var node = (try store.getNode(alloc, "s3/drift-target")).?;
    defer node.deinit(alloc);
    try std.testing.expectEqual(gs.NodeStatus.DRIFTED, node.status);
}

test "ReadSingleflight coalesces concurrent observer reads for the same node_id into a single execution" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var sf = ReadSingleflight.init(alloc, io);
    defer sf.deinit();

    const Shared = struct {
        sf: *ReadSingleflight,
        io: Io,
        exec_calls: std.atomic.Value(usize) = .init(0),
        coalesced: std.atomic.Value(usize) = .init(0),
        drifted_seen: std.atomic.Value(usize) = .init(0),

        fn work(self: *@This()) !ReadOutcome {
            _ = self.exec_calls.fetchAdd(1, .monotonic);
            Io.sleep(self.io, Io.Duration.fromMilliseconds(80), .awake) catch {};
            return .{ .polled = true, .drifted = true };
        }

        fn worker(self: *@This()) void {
            const out = self.sf.do("s3/hot-bucket", self, work) catch return;
            if (out.coalesced) _ = self.coalesced.fetchAdd(1, .monotonic);
            if (out.drifted) _ = self.drifted_seen.fetchAdd(1, .monotonic);
        }
    };

    var shared = Shared{ .sf = &sf, .io = io };
    var threads: [6]std.Thread = undefined;
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Shared.worker, .{&shared});
    }
    for (&threads) |t| t.join();

    try std.testing.expectEqual(@as(usize, 1), shared.exec_calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 5), shared.coalesced.load(.acquire));
    try std.testing.expectEqual(@as(usize, 6), shared.drifted_seen.load(.acquire));
}
