const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const executor = @import("executor.zig");

/// Snapshot of observer health evaluated at a specific unix timestamp.
pub const Snapshot = struct {
    healthy: bool,
    status: []const u8, // "healthy" | "starting" | "unhealthy" | "draining"
    reason: []const u8,
    observer_id: []const u8,
    sqs_enabled: bool,
    started_at: i64,
    last_success_at: i64,
    last_attempt_at: i64,
    age_sec: i64,
    max_stale_sec: i64,
    consecutive_errors: usize,
    cycles_total: usize,
    errors_total: usize,
    last_sweep_polled: usize,
    last_sweep_drifted: usize,
    last_sweep_errors: usize,
    reconcile_remediated_total: usize = 0,
    reconcile_blocked: usize = 0,
    reconcile_quarantined: usize = 0,
    reconcile_errors: usize = 0,
    draining: bool,
    last_error_buf: [128]u8 = undefined,
    last_error_len: usize = 0,

    pub fn lastError(self: *const Snapshot) []const u8 {
        return self.last_error_buf[0..self.last_error_len];
    }
};

/// Thread-safe health tracker updated by `substate observe` on every sweep/error
/// and read by `--health-file` (atomic JSON file for `substate observe-health` / ECS Fargate
/// `CMD` health checks) and optional `--health-listen` HTTP endpoints.
pub const HealthState = struct {
    io: Io,
    mu: Io.Mutex = .init,
    observer_id: []const u8,
    sqs_enabled: bool,
    max_stale_sec: i64,
    started_at: i64,
    last_success_at: i64 = 0,
    last_attempt_at: i64 = 0,
    consecutive_errors: usize = 0,
    cycles_total: usize = 0,
    errors_total: usize = 0,
    last_sweep_polled: usize = 0,
    last_sweep_drifted: usize = 0,
    last_sweep_errors: usize = 0,
    reconcile_remediated_total: usize = 0,
    reconcile_blocked: usize = 0,
    reconcile_quarantined: usize = 0,
    reconcile_errors: usize = 0,
    draining: bool = false,
    last_error_buf: [128]u8 = undefined,
    last_error_len: usize = 0,

    pub fn init(
        io: Io,
        observer_id: []const u8,
        sqs_enabled: bool,
        max_stale_sec: i64,
        started_at: i64,
    ) HealthState {
        return .{
            .io = io,
            .observer_id = observer_id,
            .sqs_enabled = sqs_enabled,
            .max_stale_sec = @max(max_stale_sec, 10),
            .started_at = started_at,
        };
    }

    fn setLastErrorLocked(self: *HealthState, msg: []const u8) void {
        const n = @min(msg.len, self.last_error_buf.len);
        @memcpy(self.last_error_buf[0..n], msg[0..n]);
        self.last_error_len = n;
    }

    pub fn recordSuccess(self: *HealthState, now_sec: i64, polled: usize, drifted: usize) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        self.last_attempt_at = now_sec;
        self.last_success_at = now_sec;
        self.consecutive_errors = 0;
        self.cycles_total += 1;
        self.last_sweep_polled = polled;
        self.last_sweep_drifted = drifted;
        self.last_sweep_errors = 0;
        self.reconcile_errors = 0;
        self.last_error_len = 0;
    }

    pub fn recordReconcile(
        self: *HealthState,
        now_sec: i64,
        remediated: usize,
        blocked: usize,
        quarantined: usize,
        reconcile_errors: usize,
    ) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        self.last_attempt_at = now_sec;
        self.reconcile_remediated_total += remediated;
        self.reconcile_blocked = blocked;
        self.reconcile_quarantined = quarantined;
        self.reconcile_errors = reconcile_errors;
        if (reconcile_errors > 0) {
            self.consecutive_errors += 1;
            self.errors_total += 1;
            self.setLastErrorLocked("ReconcileApplyErrors");
        }
    }

    pub fn recordPartialObserveErrors(
        self: *HealthState,
        now_sec: i64,
        polled: usize,
        drifted: usize,
        sweep_errors: usize,
    ) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        self.last_attempt_at = now_sec;
        self.consecutive_errors += 1;
        self.cycles_total += 1;
        self.errors_total += 1;
        self.last_sweep_polled = polled;
        self.last_sweep_drifted = drifted;
        self.last_sweep_errors = sweep_errors;
        self.setLastErrorLocked("ObserveResourceReadErrors");
    }

    pub fn recordFailure(self: *HealthState, now_sec: i64, err_name: []const u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        self.last_attempt_at = now_sec;
        self.consecutive_errors += 1;
        self.cycles_total += 1;
        self.errors_total += 1;
        self.setLastErrorLocked(err_name);
    }

    pub fn setDraining(self: *HealthState) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.draining = true;
    }

    pub fn evaluate(self: *HealthState, now_sec: i64) Snapshot {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const age_sec: i64 = if (self.last_success_at > 0) @max(now_sec - self.last_success_at, 0) else -1;
        var snap = Snapshot{
            .healthy = false,
            .status = "unhealthy",
            .reason = "unknown",
            .observer_id = self.observer_id,
            .sqs_enabled = self.sqs_enabled,
            .started_at = self.started_at,
            .last_success_at = self.last_success_at,
            .last_attempt_at = self.last_attempt_at,
            .age_sec = age_sec,
            .max_stale_sec = self.max_stale_sec,
            .consecutive_errors = self.consecutive_errors,
            .cycles_total = self.cycles_total,
            .errors_total = self.errors_total,
            .last_sweep_polled = self.last_sweep_polled,
            .last_sweep_drifted = self.last_sweep_drifted,
            .last_sweep_errors = self.last_sweep_errors,
            .reconcile_remediated_total = self.reconcile_remediated_total,
            .reconcile_blocked = self.reconcile_blocked,
            .reconcile_quarantined = self.reconcile_quarantined,
            .reconcile_errors = self.reconcile_errors,
            .draining = self.draining,
            .last_error_len = self.last_error_len,
        };
        if (self.last_error_len > 0) {
            @memcpy(snap.last_error_buf[0..self.last_error_len], self.last_error_buf[0..self.last_error_len]);
        }

        if (self.draining) {
            snap.healthy = false;
            snap.status = "draining";
            snap.reason = "shutdown_requested";
        } else if (self.last_sweep_errors > 0) {
            snap.healthy = false;
            snap.status = "unhealthy";
            snap.reason = "observe_read_errors";
        } else if (self.reconcile_errors > 0) {
            snap.healthy = false;
            snap.status = "unhealthy";
            snap.reason = "reconcile_errors";
        } else if (self.consecutive_errors > 0) {
            snap.healthy = false;
            snap.status = "unhealthy";
            snap.reason = "observe_cycle_failed";
        } else if (self.last_success_at == 0) {
            snap.healthy = false;
            snap.status = "starting";
            snap.reason = "awaiting_first_observe";
        } else if (age_sec > self.max_stale_sec) {
            snap.healthy = false;
            snap.status = "unhealthy";
            snap.reason = "observe_stale";
        } else {
            snap.healthy = true;
            snap.status = "healthy";
            snap.reason = "ok";
        }

        return snap;
    }

    pub fn formatJson(self: *HealthState, alloc: Allocator, now_sec: i64) ![]u8 {
        const snap = self.evaluate(now_sec);
        return formatSnapshotJson(alloc, &snap);
    }

    pub fn formatPrometheus(self: *HealthState, alloc: Allocator, now_sec: i64) ![]u8 {
        const snap = self.evaluate(now_sec);
        var out: Io.Writer.Allocating = .init(alloc);
        errdefer out.deinit();
        const w = &out.writer;

        try w.writeAll("# HELP substate_observe_up 1 when substate observe is actively observing cleanly, 0 otherwise.\n");
        try w.writeAll("# TYPE substate_observe_up gauge\n");
        try w.print("substate_observe_up{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, @as(u8, if (snap.healthy) 1 else 0) });

        try w.writeAll("# HELP substate_observe_last_success_timestamp_seconds Unix timestamp of last clean observe sweep.\n");
        try w.writeAll("# TYPE substate_observe_last_success_timestamp_seconds gauge\n");
        try w.print("substate_observe_last_success_timestamp_seconds{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.last_success_at });

        try w.writeAll("# HELP substate_observe_age_seconds Seconds since last clean observe sweep (-1 if none yet).\n");
        try w.writeAll("# TYPE substate_observe_age_seconds gauge\n");
        try w.print("substate_observe_age_seconds{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.age_sec });

        try w.writeAll("# HELP substate_observe_consecutive_errors Consecutive failed or degraded observe cycles.\n");
        try w.writeAll("# TYPE substate_observe_consecutive_errors gauge\n");
        try w.print("substate_observe_consecutive_errors{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.consecutive_errors });

        try w.writeAll("# HELP substate_observe_last_sweep_polled Nodes polled in the most recent observe sweep.\n");
        try w.writeAll("# TYPE substate_observe_last_sweep_polled gauge\n");
        try w.print("substate_observe_last_sweep_polled{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.last_sweep_polled });

        try w.writeAll("# HELP substate_observe_last_sweep_drifted Drifted nodes detected in the most recent observe sweep.\n");
        try w.writeAll("# TYPE substate_observe_last_sweep_drifted gauge\n");
        try w.print("substate_observe_last_sweep_drifted{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.last_sweep_drifted });

        try w.writeAll("# HELP substate_observe_last_sweep_errors Per-node read errors in the most recent observe sweep.\n");
        try w.writeAll("# TYPE substate_observe_last_sweep_errors gauge\n");
        try w.print("substate_observe_last_sweep_errors{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.last_sweep_errors });

        try w.writeAll("# HELP substate_observe_cycles_total Total observe cycles attempted.\n");
        try w.writeAll("# TYPE substate_observe_cycles_total counter\n");
        try w.print("substate_observe_cycles_total{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.cycles_total });

        try w.writeAll("# HELP substate_observe_errors_total Total failed or degraded observe cycles.\n");
        try w.writeAll("# TYPE substate_observe_errors_total counter\n");
        try w.print("substate_observe_errors_total{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.errors_total });

        try w.writeAll("# HELP substate_observe_reconcile_remediated_total Total drifted nodes auto-remediated.\n");
        try w.writeAll("# TYPE substate_observe_reconcile_remediated_total counter\n");
        try w.print("substate_observe_reconcile_remediated_total{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.reconcile_remediated_total });

        try w.writeAll("# HELP substate_observe_reconcile_blocked Drifted nodes blocked from auto-remediation (REPLACE/CREATE safety guardrail).\n");
        try w.writeAll("# TYPE substate_observe_reconcile_blocked gauge\n");
        try w.print("substate_observe_reconcile_blocked{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.reconcile_blocked });

        try w.writeAll("# HELP substate_observe_reconcile_quarantined Nodes quarantined by anti-flapping circuit breaker.\n");
        try w.writeAll("# TYPE substate_observe_reconcile_quarantined gauge\n");
        try w.print("substate_observe_reconcile_quarantined{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.reconcile_quarantined });

        try w.writeAll("# HELP substate_observe_reconcile_errors Errors during the most recent auto-reconciliation pass.\n");
        try w.writeAll("# TYPE substate_observe_reconcile_errors gauge\n");
        try w.print("substate_observe_reconcile_errors{{observer_id=\"{s}\"}} {d}\n", .{ snap.observer_id, snap.reconcile_errors });

        return try out.toOwnedSlice();
    }

    /// Atomically writes the current health snapshot JSON to `path` (temp file + rename)
    /// so `substate observe-health --health-file <path>` (e.g. an ECS Fargate `CMD` health check)
    /// never reads a partially written file.
    pub fn writeHealthFile(self: *HealthState, alloc: Allocator, io: Io, path: []const u8, now_sec: i64) !void {
        const body = try self.formatJson(alloc, now_sec);
        defer alloc.free(body);

        const ts = Io.Clock.real.now(io).nanoseconds;
        const tid = std.Thread.getCurrentId();
        const tmp_path = try std.fmt.allocPrint(alloc, "{s}.tmp.{d}.{d}", .{ path, tid, ts });
        defer alloc.free(tmp_path);

        try Io.Dir.cwd().writeFile(io, .{ .sub_path = tmp_path, .data = body });
        errdefer Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
        try Io.Dir.cwd().rename(tmp_path, Io.Dir.cwd(), path, io);
    }
};

fn writeJsonStr(w: *Io.Writer, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |ch| {
        switch (ch) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => {
                if (ch < 0x20) {
                    try w.print("\\u{x:0>4}", .{ch});
                } else {
                    try w.writeByte(ch);
                }
            },
        }
    }
    try w.writeByte('"');
}

fn formatSnapshotJson(alloc: Allocator, snap: *const Snapshot) ![]u8 {
    var out: Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\"healthy\":");
    try w.writeAll(if (snap.healthy) "true" else "false");
    try w.writeAll(",\"status\":");
    try writeJsonStr(w, snap.status);
    try w.writeAll(",\"reason\":");
    try writeJsonStr(w, snap.reason);
    try w.writeAll(",\"observer_id\":");
    try writeJsonStr(w, snap.observer_id);
    try w.print(
        ",\"sqs_enabled\":{s},\"started_at\":{d},\"last_success_at\":{d},\"last_attempt_at\":{d}," ++
            "\"age_sec\":{d},\"max_stale_sec\":{d},\"consecutive_errors\":{d}," ++
            "\"cycles_total\":{d},\"errors_total\":{d},\"last_sweep_polled\":{d}," ++
            "\"last_sweep_drifted\":{d},\"last_sweep_errors\":{d}," ++
            "\"reconcile_remediated_total\":{d},\"reconcile_blocked\":{d}," ++
            "\"reconcile_quarantined\":{d},\"reconcile_errors\":{d},\"draining\":{s}",
        .{
            if (snap.sqs_enabled) "true" else "false",
            snap.started_at,
            snap.last_success_at,
            snap.last_attempt_at,
            snap.age_sec,
            snap.max_stale_sec,
            snap.consecutive_errors,
            snap.cycles_total,
            snap.errors_total,
            snap.last_sweep_polled,
            snap.last_sweep_drifted,
            snap.last_sweep_errors,
            snap.reconcile_remediated_total,
            snap.reconcile_blocked,
            snap.reconcile_quarantined,
            snap.reconcile_errors,
            if (snap.draining) "true" else "false",
        },
    );
    const le = snap.lastError();
    if (le.len > 0) {
        try w.writeAll(",\"last_error\":");
        try writeJsonStr(w, le);
    }
    try w.writeAll("}\n");
    return try out.toOwnedSlice();
}

// ==================== CLI Health Checks (`substate observe-health`) ====================

pub const HealthCheckOutcome = struct {
    healthy: bool,
    json: []u8,

    pub fn deinit(self: *HealthCheckOutcome, alloc: Allocator) void {
        alloc.free(self.json);
    }
};

fn getIntField(obj: std.json.ObjectMap, key: []const u8, default_val: i64) i64 {
    const v = obj.get(key) orelse return default_val;
    return switch (v) {
        .integer => |i| i,
        else => default_val,
    };
}

fn getBoolField(obj: std.json.ObjectMap, key: []const u8, default_val: bool) bool {
    const v = obj.get(key) orelse return default_val;
    return switch (v) {
        .bool => |b| b,
        else => default_val,
    };
}

fn getStrField(obj: std.json.ObjectMap, key: []const u8, default_val: []const u8) []const u8 {
    const v = obj.get(key) orelse return default_val;
    return switch (v) {
        .string => |s| s,
        else => default_val,
    };
}

/// Evaluates the local health JSON file written by `substate observe --health-file <path>`.
/// Re-checks live wall-clock staleness (`now_sec - last_success_at <= max_stale_sec`) so even
/// a hung/deadlocked/killed observer daemon whose file stops updating is flagged unhealthy.
pub fn checkHealthFile(
    alloc: Allocator,
    io: Io,
    path: []const u8,
    now_sec: i64,
) !HealthCheckOutcome {
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1024 * 1024)) catch |err| {
        var out: Io.Writer.Allocating = .init(alloc);
        errdefer out.deinit();
        const w = &out.writer;
        try w.writeAll("{\"healthy\":false,\"status\":\"unhealthy\",\"reason\":\"health_file_unreadable\",\"path\":");
        try writeJsonStr(w, path);
        try w.writeAll(",\"last_error\":");
        try writeJsonStr(w, @errorName(err));
        try w.writeAll("}\n");
        return .{ .healthy = false, .json = try out.toOwnedSlice() };
    };
    defer alloc.free(bytes);

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const parsed = std.json.parseFromSlice(std.json.Value, arena.allocator(), bytes, .{}) catch {
        var out: Io.Writer.Allocating = .init(alloc);
        errdefer out.deinit();
        const w = &out.writer;
        try w.writeAll("{\"healthy\":false,\"status\":\"unhealthy\",\"reason\":\"health_file_corrupt\",\"path\":");
        try writeJsonStr(w, path);
        try w.writeAll("}\n");
        return .{ .healthy = false, .json = try out.toOwnedSlice() };
    };
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => {
            return .{
                .healthy = false,
                .json = try alloc.dupe(u8, "{\"healthy\":false,\"status\":\"unhealthy\",\"reason\":\"health_file_corrupt\"}\n"),
            };
        },
    };

    const last_success_at = getIntField(obj, "last_success_at", 0);
    const max_stale_sec = @max(getIntField(obj, "max_stale_sec", 180), 1);
    const live_age: i64 = if (last_success_at > 0) @max(now_sec - last_success_at, 0) else -1;
    const draining = getBoolField(obj, "draining", false);
    const consec_errs = getIntField(obj, "consecutive_errors", 0);
    const sweep_errs = getIntField(obj, "last_sweep_errors", 0);
    const file_healthy = getBoolField(obj, "healthy", false);

    var snap = Snapshot{
        .healthy = false,
        .status = getStrField(obj, "status", "unhealthy"),
        .reason = getStrField(obj, "reason", "unknown"),
        .observer_id = getStrField(obj, "observer_id", "substate-observe"),
        .sqs_enabled = getBoolField(obj, "sqs_enabled", false),
        .started_at = getIntField(obj, "started_at", 0),
        .last_success_at = last_success_at,
        .last_attempt_at = getIntField(obj, "last_attempt_at", 0),
        .age_sec = live_age,
        .max_stale_sec = max_stale_sec,
        .consecutive_errors = if (consec_errs > 0) @intCast(consec_errs) else 0,
        .cycles_total = @intCast(@max(getIntField(obj, "cycles_total", 0), 0)),
        .errors_total = @intCast(@max(getIntField(obj, "errors_total", 0), 0)),
        .last_sweep_polled = @intCast(@max(getIntField(obj, "last_sweep_polled", 0), 0)),
        .last_sweep_drifted = @intCast(@max(getIntField(obj, "last_sweep_drifted", 0), 0)),
        .last_sweep_errors = if (sweep_errs > 0) @intCast(sweep_errs) else 0,
        .reconcile_remediated_total = @intCast(@max(getIntField(obj, "reconcile_remediated_total", 0), 0)),
        .reconcile_blocked = @intCast(@max(getIntField(obj, "reconcile_blocked", 0), 0)),
        .reconcile_quarantined = @intCast(@max(getIntField(obj, "reconcile_quarantined", 0), 0)),
        .reconcile_errors = @intCast(@max(getIntField(obj, "reconcile_errors", 0), 0)),
        .draining = draining,
    };
    const le = getStrField(obj, "last_error", "");
    const n = @min(le.len, snap.last_error_buf.len);
    if (n > 0) {
        @memcpy(snap.last_error_buf[0..n], le[0..n]);
        snap.last_error_len = n;
    }

    if (draining) {
        snap.healthy = false;
        snap.status = "draining";
        snap.reason = "shutdown_requested";
    } else if (sweep_errs > 0) {
        snap.healthy = false;
        snap.status = "unhealthy";
        snap.reason = "observe_read_errors";
    } else if (snap.reconcile_errors > 0) {
        snap.healthy = false;
        snap.status = "unhealthy";
        snap.reason = "reconcile_errors";
    } else if (consec_errs > 0) {
        snap.healthy = false;
        snap.status = "unhealthy";
        snap.reason = "observe_cycle_failed";
    } else if (last_success_at == 0) {
        snap.healthy = false;
        snap.status = "starting";
        snap.reason = "awaiting_first_observe";
    } else if (live_age > max_stale_sec) {
        snap.healthy = false;
        snap.status = "unhealthy";
        snap.reason = "observe_stale";
    } else if (file_healthy) {
        snap.healthy = true;
        snap.status = "healthy";
        snap.reason = "ok";
    } else {
        snap.healthy = false;
    }

    return .{
        .healthy = snap.healthy,
        .json = try formatSnapshotJson(alloc, &snap),
    };
}

/// Evaluates observer health directly from `GraphStore` (`observer_heartbeats` table).
/// Ideal for ECS Fargate `CMD` health checks (`substate observe-health --db postgres://...`)
/// and external monitoring without opening any HTTP port or sharing a local filesystem.
pub fn checkStoreHealth(
    alloc: Allocator,
    store: gs.GraphStore,
    observer_id_filter: ?[]const u8,
    now_sec: i64,
) !HealthCheckOutcome {
    const rows = try store.listObserverHeartbeats(alloc);
    defer {
        for (rows) |*r| r.deinit(alloc);
        alloc.free(rows);
    }

    var active_count: usize = 0;
    var best: ?*const gs.ObserverHeartbeatRecord = null;
    for (rows) |*r| {
        if (observer_id_filter) |want| {
            if (!std.mem.eql(u8, r.observer_id, want)) continue;
        }
        if (r.expires_at > now_sec) active_count += 1;
        if (best == null or r.expires_at > best.?.expires_at or
            (r.expires_at == best.?.expires_at and r.last_heartbeat_at > best.?.last_heartbeat_at))
        {
            best = r;
        }
    }

    var out: Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const w = &out.writer;

    if (best == null) {
        const reason = if (observer_id_filter != null) "observer_not_found" else "no_observer_heartbeat";
        try w.writeAll("{\"healthy\":false,\"status\":\"unhealthy\",\"reason\":");
        try writeJsonStr(w, reason);
        if (observer_id_filter) |want| {
            try w.writeAll(",\"observer_id\":");
            try writeJsonStr(w, want);
        }
        try w.print(",\"active_observers\":0,\"total_observers\":{d}}}\n", .{rows.len});
        return .{ .healthy = false, .json = try out.toOwnedSlice() };
    }

    const rec = best.?;
    const healthy = rec.expires_at > now_sec;
    const ttl_rem = rec.expires_at - now_sec;
    const age_sec: i64 = if (rec.last_heartbeat_at > 0) @max(now_sec - rec.last_heartbeat_at, 0) else -1;
    const status: []const u8 = if (healthy)
        "healthy"
    else if (std.mem.eql(u8, rec.mode, "draining"))
        "draining"
    else
        "unhealthy";
    const reason: []const u8 = if (healthy)
        "ok"
    else if (std.mem.eql(u8, rec.mode, "error"))
        "observe_cycle_failed"
    else if (std.mem.eql(u8, rec.mode, "draining"))
        "shutdown_requested"
    else
        "observer_heartbeat_expired";

    try w.writeAll("{\"healthy\":");
    try w.writeAll(if (healthy) "true" else "false");
    try w.writeAll(",\"status\":");
    try writeJsonStr(w, status);
    try w.writeAll(",\"reason\":");
    try writeJsonStr(w, reason);
    try w.writeAll(",\"observer_id\":");
    try writeJsonStr(w, rec.observer_id);
    try w.writeAll(",\"mode\":");
    try writeJsonStr(w, rec.mode);
    try w.print(
        ",\"sqs_enabled\":{s},\"last_heartbeat_at\":{d},\"last_sweep_at\":{d}," ++
            "\"expires_at\":{d},\"age_sec\":{d},\"ttl_remaining_sec\":{d}," ++
            "\"active_observers\":{d},\"total_observers\":{d}}}\n",
        .{
            if (rec.sqs_enabled) "true" else "false",
            rec.last_heartbeat_at,
            rec.last_sweep_at,
            rec.expires_at,
            age_sec,
            ttl_rem,
            active_count,
            rows.len,
        },
    );
    return .{ .healthy = healthy, .json = try out.toOwnedSlice() };
}

// ==================== Optional HTTP Health Server (`--health-listen`) ====================

pub fn parseListenAddress(spec: []const u8) !Io.net.IpAddress {
    const trimmed = std.mem.trim(u8, spec, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidListenAddress;

    var host: []const u8 = "0.0.0.0";
    var port_str: []const u8 = undefined;

    if (trimmed[0] == '[') {
        const close = std.mem.indexOfScalar(u8, trimmed, ']') orelse return error.InvalidListenAddress;
        if (close + 2 > trimmed.len or trimmed[close + 1] != ':') return error.InvalidListenAddress;
        host = trimmed[1..close];
        port_str = trimmed[close + 2 ..];
    } else if (std.mem.lastIndexOfScalar(u8, trimmed, ':')) |colon| {
        const h = trimmed[0..colon];
        if (h.len > 0) host = h;
        port_str = trimmed[colon + 1 ..];
    } else {
        port_str = trimmed;
    }

    const port = try std.fmt.parseInt(u16, port_str, 10);
    return Io.net.IpAddress.parse(host, port);
}

/// Optional zero-dependency HTTP/1.1 health & Prometheus metrics server for ALB target
/// groups, CloudWatch Agent, or Prometheus scrapers (`--health-listen 0.0.0.0:8080`).
pub const HealthServer = struct {
    alloc: Allocator,
    io: Io,
    state: *HealthState,
    server: Io.net.Server,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    pub fn start(
        alloc: Allocator,
        io: Io,
        listen_spec: []const u8,
        state: *HealthState,
    ) !*HealthServer {
        const addr = try parseListenAddress(listen_spec);
        var srv = try addr.listen(io, .{ .reuse_address = true });
        errdefer srv.deinit(io);

        const self = try alloc.create(HealthServer);
        errdefer alloc.destroy(self);
        self.* = .{
            .alloc = alloc,
            .io = io,
            .state = state,
            .server = srv,
        };
        self.thread = try std.Thread.spawn(.{}, serveLoop, .{self});
        return self;
    }

    pub fn port(self: *const HealthServer) u16 {
        return self.server.socket.address.getPort();
    }

    pub fn stop(self: *HealthServer) void {
        self.stop_flag.store(true, .release);
        // Dial a quick loopback wake-up connection to unblock `accept()`.
        const wake_port = self.server.socket.address.getPort();
        const wake_addr: Io.net.IpAddress = switch (self.server.socket.address) {
            .ip6 => Io.net.IpAddress.parse("::1", wake_port) catch unreachable,
            .ip4 => Io.net.IpAddress.parse("127.0.0.1", wake_port) catch unreachable,
        };
        if (wake_addr.connect(self.io, .{ .mode = .stream })) |ws| {
            ws.close(self.io);
        } else |_| {}

        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.server.deinit(self.io);
        self.alloc.destroy(self);
    }

    fn serveLoop(self: *HealthServer) void {
        while (!self.stop_flag.load(.acquire)) {
            const conn = self.server.accept(self.io) catch {
                if (self.stop_flag.load(.acquire)) break;
                Io.sleep(self.io, Io.Duration.fromMilliseconds(50), .awake) catch break;
                continue;
            };
            defer conn.close(self.io);
            if (self.stop_flag.load(.acquire)) break;
            self.handleConn(conn);
        }
    }

    fn handleConn(self: *HealthServer, conn: Io.net.Stream) void {
        var req_buf: [2048]u8 = undefined;
        var slices = [_][]u8{&req_buf};
        const n = conn.read(self.io, &slices) catch return;
        if (n == 0) return;

        const req = req_buf[0..n];
        const line_end = std.mem.indexOf(u8, req, "\r\n") orelse std.mem.indexOfScalar(u8, req, '\n') orelse req.len;
        const first_line = req[0..line_end];

        var it = std.mem.splitScalar(u8, first_line, ' ');
        const method = it.next() orelse "";
        const raw_target = it.next() orelse "/";
        const target = if (std.mem.indexOfScalar(u8, raw_target, '?')) |q| raw_target[0..q] else raw_target;

        const now_sec = executor.nowUnixSeconds(self.io);
        const is_head = std.mem.eql(u8, method, "HEAD");

        if (std.mem.eql(u8, target, "/healthz") or
            std.mem.eql(u8, target, "/health") or
            std.mem.eql(u8, target, "/readyz"))
        {
            const snap = self.state.evaluate(now_sec);
            const body = formatSnapshotJson(self.alloc, &snap) catch return;
            defer self.alloc.free(body);
            const code: []const u8 = if (snap.healthy) "200 OK" else "503 Service Unavailable";
            writeHttpResponse(self.io, conn, code, "application/json", body, is_head);
            return;
        }

        if (std.mem.eql(u8, target, "/livez")) {
            const snap = self.state.evaluate(now_sec);
            if (snap.draining) {
                writeHttpResponse(self.io, conn, "503 Service Unavailable", "application/json", "{\"status\":\"draining\"}\n", is_head);
            } else {
                writeHttpResponse(self.io, conn, "200 OK", "application/json", "{\"status\":\"alive\"}\n", is_head);
            }
            return;
        }

        if (std.mem.eql(u8, target, "/metrics")) {
            const body = self.state.formatPrometheus(self.alloc, now_sec) catch return;
            defer self.alloc.free(body);
            writeHttpResponse(self.io, conn, "200 OK", "text/plain; version=0.0.4; charset=utf-8", body, is_head);
            return;
        }

        writeHttpResponse(self.io, conn, "404 Not Found", "application/json", "{\"error\":\"not_found\"}\n", is_head);
    }

    fn writeHttpResponse(
        io: Io,
        conn: Io.net.Stream,
        status: []const u8,
        content_type: []const u8,
        body: []const u8,
        head_only: bool,
    ) void {
        var wbuf: [4096]u8 = undefined;
        var sw = conn.writer(io, &wbuf);
        sw.interface.print(
            "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ status, content_type, body.len },
        ) catch return;
        if (!head_only) {
            sw.interface.writeAll(body) catch return;
        }
        sw.interface.flush() catch return;
    }
};

// ==================== Tests ====================

fn httpGetLoopback(alloc: Allocator, io: Io, port: u16, path: []const u8) ![]u8 {
    const addr = try Io.net.IpAddress.parse("127.0.0.1", port);
    const conn = try addr.connect(io, .{ .mode = .stream });
    defer conn.close(io);

    var wbuf: [512]u8 = undefined;
    var sw = conn.writer(io, &wbuf);
    try sw.interface.print("GET {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .{path});
    try sw.interface.flush();

    var resp: std.ArrayList(u8) = .empty;
    errdefer resp.deinit(alloc);
    var rbuf: [1024]u8 = undefined;
    while (true) {
        var slices = [_][]u8{&rbuf};
        const n = conn.read(io, &slices) catch break;
        if (n == 0) break;
        try resp.appendSlice(alloc, rbuf[0..n]);
    }
    return try resp.toOwnedSlice(alloc);
}

test "health file lifecycle: starting -> healthy -> partial errors -> failure -> stale -> draining" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const path = "/tmp/substate-test-observe-health.json";
    defer Io.Dir.cwd().deleteFile(io, path) catch {};

    // Missing file -> unhealthy
    {
        var res = try checkHealthFile(alloc, io, "/tmp/substate-nonexistent-health-file.json", 1_000);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"health_file_unreadable\"") != null);
    }

    var state = HealthState.init(io, "fargate-task-1", true, 120, 1_000);

    // 1. Starting before first observe sweep -> unhealthy ("starting")
    try state.writeHealthFile(alloc, io, path, 1_005);
    {
        var res = try checkHealthFile(alloc, io, path, 1_005);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"awaiting_first_observe\"") != null);
    }

    // 2. Clean observe sweep -> healthy
    state.recordSuccess(1_010, 42, 1);
    try state.writeHealthFile(alloc, io, path, 1_010);
    {
        var res = try checkHealthFile(alloc, io, path, 1_050);
        defer res.deinit(alloc);
        try std.testing.expect(res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"status\":\"healthy\"") != null);
    }

    // 3. Frozen/hung daemon: file wasn't updated past max_stale_sec (1_010 + 120 = 1_130) -> unhealthy!
    {
        var res = try checkHealthFile(alloc, io, path, 1_200);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"observe_stale\"") != null);
    }

    // 4. Partial per-node read errors -> unhealthy
    state.recordPartialObserveErrors(1_060, 40, 0, 2);
    try state.writeHealthFile(alloc, io, path, 1_060);
    {
        var res = try checkHealthFile(alloc, io, path, 1_065);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"observe_read_errors\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"last_sweep_errors\":2") != null);
    }

    // 5. Cycle failure (e.g. SQS/DB/STS error) -> unhealthy with last_error
    state.recordFailure(1_070, "AccessDenied");
    try state.writeHealthFile(alloc, io, path, 1_070);
    {
        var res = try checkHealthFile(alloc, io, path, 1_075);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"last_error\":\"AccessDenied\"") != null);
    }

    // 6. Recovery -> healthy again
    state.recordSuccess(1_080, 42, 0);
    try state.writeHealthFile(alloc, io, path, 1_080);
    {
        var res = try checkHealthFile(alloc, io, path, 1_085);
        defer res.deinit(alloc);
        try std.testing.expect(res.healthy);
    }

    // 7. Draining on SIGTERM -> unhealthy ("draining")
    state.setDraining();
    try state.writeHealthFile(alloc, io, path, 1_090);
    {
        var res = try checkHealthFile(alloc, io, path, 1_090);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"status\":\"draining\"") != null);
    }
}

test "store health check detects missing, healthy, error-invalidated, and expired observers" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const db = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = db.graphStore();
    defer store.deinit();

    // 1. Empty store -> unhealthy ("no_observer_heartbeat")
    {
        var res = try checkStoreHealth(alloc, store, null, 2_000);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"no_observer_heartbeat\"") != null);
    }

    // 2. Active healthy observer -> healthy
    try store.recordObserverHeartbeat("fargate-obs-a", "poll", true, 2_000, 2_000, 180);
    {
        var res = try checkStoreHealth(alloc, store, "fargate-obs-a", 2_050);
        defer res.deinit(alloc);
        try std.testing.expect(res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"status\":\"healthy\"") != null);
    }

    // 3. Filter for unknown observer -> unhealthy ("observer_not_found")
    {
        var res = try checkStoreHealth(alloc, store, "fargate-obs-other", 2_050);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"observer_not_found\"") != null);
    }

    // 4. Expired heartbeat -> unhealthy ("observer_heartbeat_expired")
    {
        var res = try checkStoreHealth(alloc, store, "fargate-obs-a", 2_300);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"observer_heartbeat_expired\"") != null);
    }

    // 5. Immediate invalidation on error (ttl_sec=0, mode="error") -> unhealthy immediately even within old TTL
    try store.recordObserverHeartbeat("fargate-obs-a", "poll", true, 3_000, 3_000, 180);
    try std.testing.expect(try store.hasActiveObserver(3_010));
    try store.recordObserverHeartbeat("fargate-obs-a", "error", true, 0, 0, 0);
    try std.testing.expect(!(try store.hasActiveObserver(3_010)));
    {
        var res = try checkStoreHealth(alloc, store, "fargate-obs-a", 3_010);
        defer res.deinit(alloc);
        try std.testing.expect(!res.healthy);
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"observe_cycle_failed\"") != null);
        // Preserves prior last_heartbeat_at = 3000
        try std.testing.expect(std.mem.indexOf(u8, res.json, "\"last_heartbeat_at\":3000") != null);
    }
}

test "optional HTTP HealthServer reports 503 on startup/error/draining and 200 when healthy" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const now = executor.nowUnixSeconds(io);
    var state = HealthState.init(io, "fargate-http-1", true, 120, now);
    const srv = try HealthServer.start(alloc, io, "127.0.0.1:0", &state);
    defer srv.stop();
    const p = srv.port();

    // 1. Startup -> /healthz 503, /livez 200
    {
        const r1 = try httpGetLoopback(alloc, io, p, "/healthz");
        defer alloc.free(r1);
        try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 503 "));
        try std.testing.expect(std.mem.indexOf(u8, r1, "\"awaiting_first_observe\"") != null);

        const r2 = try httpGetLoopback(alloc, io, p, "/livez");
        defer alloc.free(r2);
        try std.testing.expect(std.mem.startsWith(u8, r2, "HTTP/1.1 200 "));
    }

    // 2. Clean observe sweep -> /healthz 200, /metrics substate_observe_up 1
    state.recordSuccess(executor.nowUnixSeconds(io), 15, 2);
    {
        const r1 = try httpGetLoopback(alloc, io, p, "/healthz");
        defer alloc.free(r1);
        try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 200 "));
        try std.testing.expect(std.mem.indexOf(u8, r1, "\"healthy\":true") != null);

        const rm = try httpGetLoopback(alloc, io, p, "/metrics");
        defer alloc.free(rm);
        try std.testing.expect(std.mem.startsWith(u8, rm, "HTTP/1.1 200 "));
        try std.testing.expect(std.mem.indexOf(u8, rm, "substate_observe_up{observer_id=\"fargate-http-1\"} 1") != null);
    }

    // 3. Error -> /healthz 503, /metrics substate_observe_up 0
    state.recordFailure(executor.nowUnixSeconds(io), "DatabaseError");
    {
        const r1 = try httpGetLoopback(alloc, io, p, "/readyz");
        defer alloc.free(r1);
        try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 503 "));
        try std.testing.expect(std.mem.indexOf(u8, r1, "\"DatabaseError\"") != null);

        const rm = try httpGetLoopback(alloc, io, p, "/metrics");
        defer alloc.free(rm);
        try std.testing.expect(std.mem.indexOf(u8, rm, "substate_observe_up{observer_id=\"fargate-http-1\"} 0") != null);
    }

    // 4. Draining -> /livez 503, unknown path -> 404
    state.setDraining();
    {
        const rl = try httpGetLoopback(alloc, io, p, "/livez");
        defer alloc.free(rl);
        try std.testing.expect(std.mem.startsWith(u8, rl, "HTTP/1.1 503 "));

        const r404 = try httpGetLoopback(alloc, io, p, "/unknown");
        defer alloc.free(r404);
        try std.testing.expect(std.mem.startsWith(u8, r404, "HTTP/1.1 404 "));
    }
}
