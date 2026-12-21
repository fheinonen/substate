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

pub const IngestOptions = struct {
    /// IAM principal ARN/ID prefixes to ignore when ingesting CloudTrail events
    /// (e.g. `arn:aws:iam::111122223333:role/substate-deployer` or
    /// `arn:aws:sts::111122223333:assumed-role/substate-deployer/`).
    /// Checked against `detail.userIdentity.arn`, `detail.userIdentity.principalId`,
    /// and `detail.userIdentity.sessionContext.sessionIssuer.arn`.
    ignore_principals: []const []const u8 = &.{},
};

/// Parses an RFC3339 timestamp (e.g. CloudTrail `2026-12-20T18:55:12Z`,
/// `2026-12-20T18:55:12.123Z`, or `2026-12-20T20:55:12+02:00`) into Unix epoch seconds.
pub fn parseRfc3339Unix(raw: []const u8) ?i64 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len < 20) return null;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't' and s[10] != ' ') or s[13] != ':' or s[16] != ':') {
        return null;
    }

    const year = std.fmt.parseInt(i64, s[0..4], 10) catch return null;
    const month = std.fmt.parseInt(i64, s[5..7], 10) catch return null;
    const day = std.fmt.parseInt(i64, s[8..10], 10) catch return null;
    const hour = std.fmt.parseInt(i64, s[11..13], 10) catch return null;
    const minute = std.fmt.parseInt(i64, s[14..16], 10) catch return null;
    const second = std.fmt.parseInt(i64, s[17..19], 10) catch return null;

    if (month < 1 or month > 12 or day < 1 or day > 31) return null;
    if (hour < 0 or hour > 23 or minute < 0 or minute > 59 or second < 0 or second > 60) return null;

    var pos: usize = 19;
    if (pos < s.len and s[pos] == '.') {
        pos += 1;
        const frac_start = pos;
        while (pos < s.len and s[pos] >= '0' and s[pos] <= '9') : (pos += 1) {}
        if (pos == frac_start) return null;
    }

    if (pos >= s.len) return null;
    var tz_offset_sec: i64 = 0;
    if (s[pos] == 'Z' or s[pos] == 'z') {
        if (pos + 1 != s.len) return null;
    } else if (s[pos] == '+' or s[pos] == '-') {
        const sign: i64 = if (s[pos] == '+') 1 else -1;
        if (pos + 6 != s.len or s[pos + 3] != ':') return null;
        const tz_h = std.fmt.parseInt(i64, s[pos + 1 .. pos + 3], 10) catch return null;
        const tz_m = std.fmt.parseInt(i64, s[pos + 4 .. pos + 6], 10) catch return null;
        if (tz_h < 0 or tz_h > 23 or tz_m < 0 or tz_m > 59) return null;
        tz_offset_sec = sign * (tz_h * 3600 + tz_m * 60);
    } else {
        return null;
    }

    // Howard Hinnant's civil-to-days algorithm (exact proleptic Gregorian calendar).
    const yr: i64 = if (month <= 2) year - 1 else year;
    const era: i64 = @divFloor(yr, 400);
    const yoe: i64 = yr - era * 400;
    const mp: i64 = if (month > 2) month - 3 else month + 9;
    const doy: i64 = @divFloor(153 * mp + 2, 5) + day - 1;
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days: i64 = era * 146097 + doe - 719468;

    return days * 86400 + hour * 3600 + minute * 60 + second - tz_offset_sec;
}

fn matchesAnyPrefix(candidate: []const u8, prefixes: []const []const u8) bool {
    for (prefixes) |raw_pref| {
        const pref = std.mem.trim(u8, raw_pref, " \t\r\n");
        if (pref.len == 0) continue;
        if (std.mem.startsWith(u8, candidate, pref)) return true;
    }
    return false;
}

fn isIgnoredPrincipal(root: std.json.ObjectMap, ignore_principals: []const []const u8) bool {
    if (ignore_principals.len == 0) return false;
    const det_val = root.get("detail") orelse return false;
    const det = switch (det_val) {
        .object => |o| o,
        else => return false,
    };
    const ui_val = det.get("userIdentity") orelse return false;
    const ui = switch (ui_val) {
        .object => |o| o,
        else => return false,
    };

    if (ui.get("arn")) |v| {
        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
    }
    if (ui.get("principalId")) |v| {
        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
    }
    if (ui.get("sessionContext")) |sc_val| {
        if (sc_val == .object) {
            if (sc_val.object.get("sessionIssuer")) |si_val| {
                if (si_val == .object) {
                    if (si_val.object.get("arn")) |v| {
                        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
                    }
                    if (si_val.object.get("principalId")) |v| {
                        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
                    }
                }
            }
        }
    }
    return false;
}

fn extractEventTimestamp(root: std.json.ObjectMap) ?i64 {
    if (root.get("detail")) |det_val| {
        if (det_val == .object) {
            if (det_val.object.get("eventTime")) |et| {
                if (et == .string) {
                    if (parseRfc3339Unix(et.string)) |ts| return ts;
                }
            }
        }
    }
    if (root.get("time")) |t| {
        if (t == .string) {
            if (parseRfc3339Unix(t.string)) |ts| return ts;
        }
    }
    return null;
}

/// Ingests an AWS EventBridge / CloudTrail JSON event and marks matching resource nodes
/// in the `GraphStore` as `DRIFTED` so the background observer prioritizes them for
/// immediate `resource.read` refresh.
pub fn ingestCloudTrailEvent(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
) !usize {
    return ingestCloudTrailEventWithOptions(alloc, io, store, event_json, .{});
}

/// Ingests an AWS EventBridge / CloudTrail JSON event with self-echo suppression:
/// 1. Skips events initiated by any IAM principal matching `opts.ignore_principals`.
/// 2. Skips delayed CloudTrail echoes whose `detail.eventTime` (or top-level `time`)
///    is `<= node.last_observed_at` on already-`CLEAN` nodes (e.g., `substate apply`'s
///    own mutation arriving 10-60s late via EventBridge/SQS).
pub fn ingestCloudTrailEventWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
    opts: IngestOptions,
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

    if (isIgnoredPrincipal(root, opts.ignore_principals)) return 0;

    // Defense-in-depth: ignore read-only CloudTrail calls even if an EventBridge rule omitted `"readOnly":[false]`.
    if (root.get("detail")) |det| {
        if (det == .object) {
            if (det.object.get("readOnly")) |ro| {
                if (ro == .bool and ro.bool) return 0;
            }
        }
    }

    const event_time = extractEventTimestamp(root);

    const event_account: ?[]const u8 = if (root.get("account")) |av|
        if (av == .string) av.string else null
    else
        null;

    // Collect all candidate resource identifiers mentioned in `detail` (bucketName, vpcId, subnetId,
    // resources[].ARN, queueUrl, dBClusterIdentifier, etc.) excluding actor `userIdentity`.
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
        if (node.status == .IN_FLIGHT) continue;
        const live = node.live_state_json orelse continue;

        // Causality filter: suppress delayed CloudTrail echoes from `substate apply`.
        // When `ignore_principals` is configured, deployer calls are already filtered by IAM ARN,
        // so only strictly older events (`et < last_observed_at`) are suppressed — catching
        // same-second out-of-band human edits. Without `ignore_principals`, fall back to `<=`.
        if (event_time) |et| {
            if (node.status == .CLEAN and node.last_observed_at > 0) {
                const is_stale_echo = if (opts.ignore_principals.len > 0)
                    et < node.last_observed_at
                else
                    et <= node.last_observed_at;
                if (is_stale_echo) continue;
            }
        }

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

fn containsAsciiIgnoreCase(haystack: []const u8, needle_lower: []const u8) bool {
    if (needle_lower.len == 0 or haystack.len < needle_lower.len) return false;
    var i: usize = 0;
    while (i + needle_lower.len <= haystack.len) : (i += 1) {
        var match = true;
        for (needle_lower, 0..) |nc, j| {
            if (std.ascii.toLower(haystack[i + j]) != nc) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

fn isIdentifierKey(k: []const u8) bool {
    const patterns = [_][]const u8{
        "id",
        "arn",
        "bucket",
        "name",
        "url",
        "key",
        "identifier",
        "domain",
        "alias",
        "cluster",
        "queue",
        "topic",
        "table",
        "function",
        "stream",
        "distribution",
        "zone",
        "secret",
        "policy",
        "group",
        "role",
        "volume",
        "snapshot",
        "vpc",
        "subnet",
        "instance",
        "target",
    };
    for (patterns) |pat| {
        if (containsAsciiIgnoreCase(k, pat)) return true;
    }
    return false;
}

fn collectIdentifierStrings(a: Allocator, val: std.json.Value, out: *std.ArrayList([]const u8)) Allocator.Error!void {
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                // Skip CloudTrail envelope metadata and actor `userIdentity` (so an IAM role
                // mutating an S3 bucket does not falsely mark the IAM role node DRIFTED).
                if (std.mem.eql(u8, k, "userIdentity") or
                    std.mem.eql(u8, k, "eventName") or
                    std.mem.eql(u8, k, "eventSource") or
                    std.mem.eql(u8, k, "eventID") or
                    std.mem.eql(u8, k, "eventTime") or
                    std.mem.eql(u8, k, "eventVersion") or
                    std.mem.eql(u8, k, "eventCategory") or
                    std.mem.eql(u8, k, "requestID") or
                    std.mem.eql(u8, k, "eventType") or
                    std.mem.eql(u8, k, "userAgent") or
                    std.mem.eql(u8, k, "sourceIPAddress") or
                    std.mem.eql(u8, k, "awsRegion") or
                    std.mem.eql(u8, k, "tlsDetails") or
                    std.mem.eql(u8, k, "recipientAccountId") or
                    std.mem.eql(u8, k, "accountId")) continue;

                if (e.value_ptr.* == .string and e.value_ptr.string.len >= 4) {
                    if (isIdentifierKey(k)) {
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
    ignore_principals: []const []const u8 = &.{},
};

pub const SqsPollSummary = struct {
    messages_received: usize = 0,
    nodes_marked_drifted: usize = 0,
    messages_deleted: usize = 0,
    ingest_errors: usize = 0,
};

pub const SqsParseOutcome = struct {
    messages_received: usize,
    nodes_marked_drifted: usize,
    ingest_errors: usize = 0,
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
    return processSqsReceivePayloadWithOptions(alloc, io, store, sqs_json, .{});
}

/// Parses an AWS SQS `receive-message` JSON response with CloudTrail self-echo filtering
/// (`eventTime` causality and `opts.ignore_principals`). Receipt handles are returned ONLY
/// for messages ingested cleanly (including legitimately filtered self-echoes / readOnly
/// calls); messages that fail parsing or store writes are left undeleted in SQS so the
/// queue's visibility timeout can retry them or redrive them to a DLQ.
pub fn processSqsReceivePayloadWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    sqs_json: []const u8,
    opts: IngestOptions,
) !SqsParseOutcome {
    const trimmed = std.mem.trim(u8, sqs_json, " \r\n\t");
    if (trimmed.len == 0) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .ingest_errors = 0,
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
            .ingest_errors = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    };
    if (msgs_val != .array) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .ingest_errors = 0,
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
    var ingest_errors: usize = 0;

    for (msgs_val.array.items) |msg_val| {
        if (msg_val != .object) continue;
        received += 1;

        const body_str: ?[]const u8 = if (msg_val.object.get("Body")) |body_val|
            if (body_val == .string and body_val.string.len > 0) body_val.string else null
        else
            null;

        if (body_str == null) {
            ingest_errors += 1;
            std.log.warn("SQS message missing valid Body; leaving in queue for retry/DLQ", .{});
            continue;
        }

        const msg_marked = ingestCloudTrailEventWithOptions(alloc, io, store, body_str.?, opts) catch |err| {
            ingest_errors += 1;
            std.log.warn("SQS message ingest failed ({s}); leaving in queue for retry/DLQ", .{@errorName(err)});
            continue;
        };
        marked += msg_marked;

        if (msg_val.object.get("ReceiptHandle")) |rh_val| {
            if (rh_val == .string and rh_val.string.len > 0) {
                try handles.append(alloc, try alloc.dupe(u8, rh_val.string));
            }
        }
    }

    return .{
        .messages_received = received,
        .nodes_marked_drifted = marked,
        .ingest_errors = ingest_errors,
        .receipt_handles = try handles.toOwnedSlice(alloc),
    };
}

/// Long-polls Amazon SQS (`receive-message`, batch up to 10, `WaitTimeSeconds=20`),
/// marks matching GraphStore nodes `DRIFTED`, and deletes cleanly processed messages via
/// `delete-message-batch` in a single request (leaving errored messages for retry/DLQ).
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

    var outcome = try processSqsReceivePayloadWithOptions(alloc, io, store, recv_out, .{
        .ignore_principals = opts.ignore_principals,
    });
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
        .ingest_errors = outcome.ingest_errors,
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

test "parseRfc3339Unix parses CloudTrail UTC, fractional seconds, leap days, and offsets" {
    try std.testing.expectEqual(@as(?i64, 0), parseRfc3339Unix("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T12:34:56Z"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T12:34:56.789Z"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T14:34:56+02:00"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T07:34:56-05:00"));
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339Unix("not-a-timestamp"));
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339Unix("2024-13-01T00:00:00Z"));
}

test "CloudTrail eventTime causality ignores delayed echoes from substate apply and catches newer drift" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    // Node committed CLEAN by `substate apply` at 2026-12-20T18:00:10Z (1797789610).
    const commit_ts = parseRfc3339Unix("2026-12-20T18:00:10Z").?;
    try store.upsertNode(.{
        .node_id = "s3/app-bucket",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"echo-test-bucket\",\"bucket\":\"echo-test-bucket\"}",
        .status = .CLEAN,
        .last_observed_at = commit_ts,
    });

    // 1. Delayed CloudTrail echo from substate's own apply (eventTime 18:00:08Z <= commit_ts) -> ignored!
    const delayed_echo =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "time": "2026-12-20T18:00:45Z",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:08Z",
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "echo-test-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestCloudTrailEvent(alloc, io, store, delayed_echo));
    {
        var n = (try store.getNode(alloc, "s3/app-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, n.status);
    }

    // 2. Exact same-second eventTime (18:00:10Z == commit_ts) -> also ignored!
    const same_sec_echo =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:10Z",
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "echo-test-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestCloudTrailEvent(alloc, io, store, same_sec_echo));

    // 3. Real out-of-band Console edit AFTER apply (18:00:12Z > commit_ts) -> marked DRIFTED!
    const real_drift =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:12Z",
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "echo-test-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEvent(alloc, io, store, real_drift));
    {
        var n = (try store.getNode(alloc, "s3/app-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n.status);
    }
}

test "ignore_principals suppresses deployer role events while catching human edits and deleting SQS echoes" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/ci-bucket",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"ci-managed-bucket\",\"bucket\":\"ci-managed-bucket\"}",
        .status = .CLEAN,
        .last_observed_at = 1000,
    });

    const ignore = [_][]const u8{
        "arn:aws:iam::111122223333:role/substate-ci-deployer",
    };

    // 1. Deployer role event (matched via sessionContext.sessionIssuer.arn) via SQS ->
    //    0 nodes marked drifted, AND receipt handle still returned so SQS deletes the message!
    const sqs_deployer =
        \\{
        \\  "Messages": [
        \\    {
        \\      "MessageId": "m-ci",
        \\      "ReceiptHandle": "rh-ci-echo",
        \\      "Body": "{\"source\":\"aws.s3\",\"account\":\"111122223333\",\"detail\":{\"eventTime\":\"2026-12-20T18:05:00Z\",\"eventName\":\"PutBucketTagging\",\"userIdentity\":{\"type\":\"AssumedRole\",\"arn\":\"arn:aws:sts::111122223333:assumed-role/substate-ci-deployer/run-99\",\"sessionContext\":{\"sessionIssuer\":{\"arn\":\"arn:aws:iam::111122223333:role/substate-ci-deployer\"}}},\"requestParameters\":{\"bucketName\":\"ci-managed-bucket\"}}}"
        \\    }
        \\  ]
        \\}
    ;
    var res_ci = try processSqsReceivePayloadWithOptions(alloc, io, store, sqs_deployer, .{
        .ignore_principals = &ignore,
    });
    defer res_ci.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), res_ci.messages_received);
    try std.testing.expectEqual(@as(usize, 0), res_ci.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 1), res_ci.receipt_handles.len);
    try std.testing.expectEqualStrings("rh-ci-echo", res_ci.receipt_handles[0]);
    {
        var n = (try store.getNode(alloc, "s3/ci-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, n.status);
    }

    // 2. Human Console user event with the SAME ignore list -> marked DRIFTED!
    const human_event =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:06:00Z",
        \\    "eventName": "PutBucketTagging",
        \\    "userIdentity": {
        \\      "type": "IAMUser",
        \\      "arn": "arn:aws:iam::111122223333:user/human-operator"
        \\    },
        \\    "requestParameters": { "bucketName": "ci-managed-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEventWithOptions(alloc, io, store, human_event, .{
        .ignore_principals = &ignore,
    }));
    {
        var n = (try store.getNode(alloc, "s3/ci-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n.status);
    }
}

test "SQS batch leaves failed messages undeleted for retry/DLQ while deleting succeeded siblings" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/good-bucket",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"good-bucket-1\",\"bucket\":\"good-bucket-1\"}",
        .status = .CLEAN,
    });

    const sqs_payload =
        \\{
        \\  "Messages": [
        \\    {
        \\      "MessageId": "m-corrupt",
        \\      "ReceiptHandle": "rh-corrupt-keep",
        \\      "Body": "{not valid json"
        \\    },
        \\    {
        \\      "MessageId": "m-empty",
        \\      "ReceiptHandle": "rh-empty-keep",
        \\      "Body": ""
        \\    },
        \\    {
        \\      "MessageId": "m-good",
        \\      "ReceiptHandle": "rh-good-delete",
        \\      "Body": "{\"source\":\"aws.s3\",\"account\":\"111122223333\",\"detail\":{\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"requestParameters\":{\"bucketName\":\"good-bucket-1\"}}}"
        \\    }
        \\  ]
        \\}
    ;

    var res = try processSqsReceivePayload(alloc, io, store, sqs_payload);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 3), res.messages_received);
    try std.testing.expectEqual(@as(usize, 1), res.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 2), res.ingest_errors);
    try std.testing.expectEqual(@as(usize, 1), res.receipt_handles.len);
    try std.testing.expectEqualStrings("rh-good-delete", res.receipt_handles[0]);
}

test "CloudTrail ingest filters readOnly, excludes userIdentity, matches resources[].ARN & queueUrl, and catches same-second human edits" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const ts = parseRfc3339Unix("2026-12-20T18:00:10Z").?;
    try store.upsertNode(.{
        .node_id = "iam/operator-role",
        .account_id = "111122223333",
        .region = "us-east-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_iam_role",
        .live_state_json = "{\"arn\":\"arn:aws:iam::111122223333:role/human-admin\",\"name\":\"human-admin\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });
    try store.upsertNode(.{
        .node_id = "sqs/orders",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_sqs_queue",
        .live_state_json = "{\"url\":\"https://sqs.eu-north-1.amazonaws.com/111122223333/orders\",\"arn\":\"arn:aws:sqs:eu-north-1:111122223333:orders\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });
    try store.upsertNode(.{
        .node_id = "kms/data-key",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_kms_key",
        .live_state_json = "{\"arn\":\"arn:aws:kms:eu-north-1:111122223333:key/1234abcd-5678\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });

    const ignore = [_][]const u8{"arn:aws:iam::111122223333:role/substate-ci-deployer"};

    // 1. readOnly=true event is ignored defensively.
    const ro_ev =
        \\{
        \\  "source": "aws.sqs",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:01:00Z",
        \\    "eventName": "GetQueueAttributes",
        \\    "readOnly": true,
        \\    "requestParameters": { "queueUrl": "https://sqs.eu-north-1.amazonaws.com/111122223333/orders" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestCloudTrailEventWithOptions(alloc, io, store, ro_ev, .{
        .ignore_principals = &ignore,
    }));

    // 2. Same-second human mutation on SQS queueUrl: marks sqs/orders DRIFTED, and does NOT
    //    falsely mark iam/operator-role DRIFTED even though its ARN is in userIdentity!
    const sqs_ev =
        \\{
        \\  "source": "aws.sqs",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:10Z",
        \\    "eventName": "SetQueueAttributes",
        \\    "readOnly": false,
        \\    "userIdentity": { "arn": "arn:aws:iam::111122223333:role/human-admin" },
        \\    "requestParameters": { "queueUrl": "https://sqs.eu-north-1.amazonaws.com/111122223333/orders" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEventWithOptions(alloc, io, store, sqs_ev, .{
        .ignore_principals = &ignore,
    }));
    {
        var role = (try store.getNode(alloc, "iam/operator-role")).?;
        defer role.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, role.status);
        var q = (try store.getNode(alloc, "sqs/orders")).?;
        defer q.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, q.status);
    }

    // 3. Uppercase `detail.resources[].ARN` matches KMS key node.
    const kms_ev =
        \\{
        \\  "source": "aws.kms",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:02:00Z",
        \\    "eventName": "DisableKey",
        \\    "readOnly": false,
        \\    "resources": [
        \\      { "ARN": "arn:aws:kms:eu-north-1:111122223333:key/1234abcd-5678", "accountId": "111122223333" }
        \\    ]
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEventWithOptions(alloc, io, store, kms_ev, .{
        .ignore_principals = &ignore,
    }));
    {
        var k = (try store.getNode(alloc, "kms/data-key")).?;
        defer k.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, k.status);
    }
}
