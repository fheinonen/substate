const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// External-first run SLI snapshot exported via `--metrics-out <path>` (`R-06`).
/// Never writes to GraphStore tables; supports both append-only JSONL (default / `.jsonl`)
/// and Prometheus text exposition format (`.prom`).
pub const RunMetrics = struct {
    timestamp: i64 = 0,
    command: []const u8,
    run_id: []const u8 = "",
    outcome: []const u8 = "success",
    error_name: ?[]const u8 = null,
    duration_ms: i64 = 0,
    nodes_total: usize = 0,
    mutations_total: usize = 0,
    created: usize = 0,
    updated: usize = 0,
    replaced: usize = 0,
    deleted: usize = 0,
    noop: usize = 0,
    drifted: usize = 0,
    refreshed: usize = 0,
    reconciled: usize = 0,
    replayed: bool = false,
    waves_completed: usize = 0,
    waves_total: usize = 0,
    chaos_retries: usize = 0,
};

pub fn formatJsonl(alloc: Allocator, m: RunMetrics) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\"timestamp\":");
    try w.print("{d}", .{m.timestamp});
    try w.writeAll(",\"command\":");
    try std.json.Stringify.value(m.command, .{}, w);
    try w.writeAll(",\"run_id\":");
    try std.json.Stringify.value(m.run_id, .{}, w);
    try w.writeAll(",\"outcome\":");
    try std.json.Stringify.value(m.outcome, .{}, w);
    if (m.error_name) |ename| {
        try w.writeAll(",\"error\":");
        try std.json.Stringify.value(ename, .{}, w);
    }
    try w.print(
        ",\"duration_ms\":{d},\"nodes_total\":{d},\"mutations_total\":{d},\"created\":{d},\"updated\":{d},\"replaced\":{d},\"deleted\":{d},\"noop\":{d},\"drifted\":{d},\"refreshed\":{d},\"reconciled\":{d},\"replayed\":{},\"waves_completed\":{d},\"waves_total\":{d},\"chaos_retries\":{d}}}\n",
        .{
            m.duration_ms,
            m.nodes_total,
            m.mutations_total,
            m.created,
            m.updated,
            m.replaced,
            m.deleted,
            m.noop,
            m.drifted,
            m.refreshed,
            m.reconciled,
            m.replayed,
            m.waves_completed,
            m.waves_total,
            m.chaos_retries,
        },
    );
    return try out.toOwnedSlice();
}

fn writePromLabelValue(w: anytype, val: []const u8) !void {
    for (val) |c| {
        switch (c) {
            '\\' => try w.writeAll("\\\\"),
            '"' => try w.writeAll("\\\""),
            '\n' => try w.writeAll("\\n"),
            else => try w.writeByte(c),
        }
    }
}

pub fn formatPrometheus(alloc: Allocator, m: RunMetrics) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const w = &out.writer;

    var labels_buf: std.Io.Writer.Allocating = .init(alloc);
    defer labels_buf.deinit();
    const lw = &labels_buf.writer;
    try lw.writeAll("command=\"");
    try writePromLabelValue(lw, m.command);
    try lw.writeAll("\",outcome=\"");
    try writePromLabelValue(lw, m.outcome);
    try lw.writeAll("\"");
    if (m.error_name) |ename| {
        try lw.writeAll(",error=\"");
        try writePromLabelValue(lw, ename);
        try lw.writeAll("\"");
    }
    const labels = labels_buf.written();

    const success_val: u8 = if (std.mem.eql(u8, m.outcome, "success")) 1 else 0;
    const replayed_val: u8 = if (m.replayed) 1 else 0;

    try w.writeAll("# HELP substate_run_timestamp_seconds Unix timestamp when the substate run completed.\n");
    try w.writeAll("# TYPE substate_run_timestamp_seconds gauge\n");
    try w.print("substate_run_timestamp_seconds{{{s}}} {d}\n", .{ labels, m.timestamp });

    try w.writeAll("# HELP substate_run_success Whether the substate run succeeded (1) or failed (0).\n");
    try w.writeAll("# TYPE substate_run_success gauge\n");
    try w.print("substate_run_success{{{s}}} {d}\n", .{ labels, success_val });

    try w.writeAll("# HELP substate_run_duration_ms End-to-end duration of the substate run in milliseconds.\n");
    try w.writeAll("# TYPE substate_run_duration_ms gauge\n");
    try w.print("substate_run_duration_ms{{{s}}} {d}\n", .{ labels, m.duration_ms });

    try w.writeAll("# HELP substate_run_nodes_total Total nodes evaluated or observed in the run.\n");
    try w.writeAll("# TYPE substate_run_nodes_total gauge\n");
    try w.print("substate_run_nodes_total{{{s}}} {d}\n", .{ labels, m.nodes_total });

    try w.writeAll("# HELP substate_run_mutations_total Total mutating operations in the run.\n");
    try w.writeAll("# TYPE substate_run_mutations_total gauge\n");
    try w.print("substate_run_mutations_total{{{s}}} {d}\n", .{ labels, m.mutations_total });

    try w.writeAll("# HELP substate_run_operations_total Resource operations broken down by action.\n");
    try w.writeAll("# TYPE substate_run_operations_total gauge\n");
    try w.print("substate_run_operations_total{{{s},action=\"create\"}} {d}\n", .{ labels, m.created });
    try w.print("substate_run_operations_total{{{s},action=\"update\"}} {d}\n", .{ labels, m.updated });
    try w.print("substate_run_operations_total{{{s},action=\"replace\"}} {d}\n", .{ labels, m.replaced });
    try w.print("substate_run_operations_total{{{s},action=\"delete\"}} {d}\n", .{ labels, m.deleted });
    try w.print("substate_run_operations_total{{{s},action=\"noop\"}} {d}\n", .{ labels, m.noop });

    try w.writeAll("# HELP substate_run_drifted_total Number of drifted nodes detected.\n");
    try w.writeAll("# TYPE substate_run_drifted_total gauge\n");
    try w.print("substate_run_drifted_total{{{s}}} {d}\n", .{ labels, m.drifted });

    try w.writeAll("# HELP substate_run_refreshed_total Number of nodes refreshed via provider read.\n");
    try w.writeAll("# TYPE substate_run_refreshed_total gauge\n");
    try w.print("substate_run_refreshed_total{{{s}}} {d}\n", .{ labels, m.refreshed });

    try w.writeAll("# HELP substate_run_reconciled_total Number of IN_FLIGHT nodes reconciled.\n");
    try w.writeAll("# TYPE substate_run_reconciled_total gauge\n");
    try w.print("substate_run_reconciled_total{{{s}}} {d}\n", .{ labels, m.reconciled });

    try w.writeAll("# HELP substate_run_replayed Whether the run was served from an idempotency replay.\n");
    try w.writeAll("# TYPE substate_run_replayed gauge\n");
    try w.print("substate_run_replayed{{{s}}} {d}\n", .{ labels, replayed_val });

    try w.writeAll("# HELP substate_run_waves_completed Rollout waves completed.\n");
    try w.writeAll("# TYPE substate_run_waves_completed gauge\n");
    try w.print("substate_run_waves_completed{{{s}}} {d}\n", .{ labels, m.waves_completed });

    try w.writeAll("# HELP substate_run_waves_total Total rollout waves planned.\n");
    try w.writeAll("# TYPE substate_run_waves_total gauge\n");
    try w.print("substate_run_waves_total{{{s}}} {d}\n", .{ labels, m.waves_total });

    try w.writeAll("# HELP substate_run_chaos_retries_total Transient RPC retries executed during the run.\n");
    try w.writeAll("# TYPE substate_run_chaos_retries_total gauge\n");
    try w.print("substate_run_chaos_retries_total{{{s}}} {d}\n", .{ labels, m.chaos_retries });

    return try out.toOwnedSlice();
}

/// Writes SLI metrics to `path`.
/// - Paths ending in `.prom` are written to a sibling temp file and atomically renamed into place
///   so a Prometheus textfile collector never scrapes a partially written or truncated file.
/// - All other paths (e.g. `.jsonl`) are opened with `O_APPEND` so concurrent runs append lines
///   without racing on file length or overwriting each other.
pub fn writeMetrics(alloc: Allocator, io: Io, path: []const u8, m: RunMetrics) !void {
    if (std.mem.endsWith(u8, path, ".prom")) {
        const body = try formatPrometheus(alloc, m);
        defer alloc.free(body);

        const ts = Io.Clock.real.now(io).nanoseconds;
        const tid = std.Thread.getCurrentId();
        const tmp_path = try std.fmt.allocPrint(alloc, "{s}.tmp.{d}.{d}", .{ path, tid, ts });
        defer alloc.free(tmp_path);

        try Io.Dir.cwd().writeFile(io, .{ .sub_path = tmp_path, .data = body });
        errdefer Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
        try Io.Dir.cwd().rename(tmp_path, Io.Dir.cwd(), path, io);
        return;
    }

    const line = try formatJsonl(alloc, m);
    defer alloc.free(line);

    if (@import("builtin").os.tag == .windows) {
        var file = try Io.Dir.cwd().createFile(io, path, .{ .truncate = false });
        defer file.close(io);
        const end_pos = try file.length(io);
        try file.writePositionalAll(io, line, end_pos);
        return;
    }

    const path_z = try alloc.dupeSentinel(u8, path, 0);
    defer alloc.free(path_z);

    const flags = std.c.O{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
    };
    const fd = std.c.open(path_z.ptr, flags, @as(std.c.mode_t, 0o644));
    if (fd < 0) return error.MetricsOpenFailed;
    defer _ = std.c.close(fd);

    var written: usize = 0;
    while (written < line.len) {
        const rc = std.c.write(fd, line.ptr + written, line.len - written);
        if (rc < 0) {
            if (std.c._errno().* == @intFromEnum(std.c.E.INTR)) continue;
            return error.MetricsWriteFailed;
        }
        if (rc == 0) return error.MetricsWriteFailed;
        written += @intCast(rc);
    }
}

test "writeMetrics formats concurrent O_APPEND JSONL and atomic-rename Prometheus exposition cleanly" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const ts = Io.Clock.real.now(io).nanoseconds;
    const jsonl_path = try std.fmt.allocPrint(alloc, "/tmp/substate-metrics-{d}.jsonl", .{ts});
    defer alloc.free(jsonl_path);
    defer Io.Dir.cwd().deleteFile(io, jsonl_path) catch {};
    const prom_path = try std.fmt.allocPrint(alloc, "/tmp/substate-metrics-{d}.prom", .{ts});
    defer alloc.free(prom_path);
    defer Io.Dir.cwd().deleteFile(io, prom_path) catch {};

    const m1 = RunMetrics{
        .timestamp = 1700000000,
        .command = "plan",
        .run_id = "run-1",
        .outcome = "success",
        .duration_ms = 42,
        .nodes_total = 10,
        .mutations_total = 3,
        .drifted = 1,
        .refreshed = 2,
    };
    const m2 = RunMetrics{
        .timestamp = 1700000010,
        .command = "apply",
        .run_id = "run-2",
        .outcome = "error",
        .error_name = "CircuitBreakerTripped",
        .duration_ms = 128,
        .nodes_total = 10,
        .mutations_total = 3,
        .created = 1,
        .waves_completed = 1,
        .waves_total = 2,
        .chaos_retries = 2,
    };

    try writeMetrics(alloc, io, jsonl_path, m1);
    try writeMetrics(alloc, io, jsonl_path, m2);

    // Concurrent O_APPEND stress test: 6 threads appending simultaneously must never overwrite each other.
    const WorkerCtx = struct {
        alloc: Allocator,
        io: Io,
        path: []const u8,
        idx: usize,
        failed: *std.atomic.Value(bool),

        fn run(c: @This()) void {
            var rid_buf: [32]u8 = undefined;
            const rid = std.fmt.bufPrint(&rid_buf, "concurrent-{d}", .{c.idx}) catch return;
            writeMetrics(c.alloc, c.io, c.path, .{
                .timestamp = 1700000020 + @as(i64, @intCast(c.idx)),
                .command = "apply",
                .run_id = rid,
                .outcome = "success",
                .duration_ms = 5,
            }) catch {
                c.failed.store(true, .release);
            };
        }
    };
    var any_failed = std.atomic.Value(bool).init(false);
    var threads: [6]std.Thread = undefined;
    for (&threads, 0..) |*t, idx| {
        t.* = try std.Thread.spawn(.{}, WorkerCtx.run, .{WorkerCtx{
            .alloc = alloc,
            .io = io,
            .path = jsonl_path,
            .idx = idx,
            .failed = &any_failed,
        }});
    }
    for (&threads) |t| t.join();
    try std.testing.expect(!any_failed.load(.acquire));

    const jsonl_bytes = try Io.Dir.cwd().readFileAlloc(io, jsonl_path, alloc, .limited(1024 * 1024));
    defer alloc.free(jsonl_bytes);

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();

    var lines_it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, jsonl_bytes, "\n"), '\n');
    var line_count: usize = 0;
    var saw_plan = false;
    var saw_err = false;
    while (lines_it.next()) |line| {
        line_count += 1;
        const p = try std.json.parseFromSlice(std.json.Value, arena.allocator(), line, .{});
        const cmd = p.value.object.get("command").?.string;
        if (std.mem.eql(u8, cmd, "plan")) {
            saw_plan = true;
            try std.testing.expectEqual(@as(i64, 42), p.value.object.get("duration_ms").?.integer);
        }
        if (p.value.object.get("error")) |ev| {
            if (std.mem.eql(u8, ev.string, "CircuitBreakerTripped")) saw_err = true;
        }
    }
    try std.testing.expectEqual(@as(usize, 8), line_count);
    try std.testing.expect(saw_plan);
    try std.testing.expect(saw_err);

    // Atomic-rename Prometheus textfile write + overwrite.
    try writeMetrics(alloc, io, prom_path, m1);
    try writeMetrics(alloc, io, prom_path, m2);
    const prom_bytes = try Io.Dir.cwd().readFileAlloc(io, prom_path, alloc, .limited(1024 * 1024));
    defer alloc.free(prom_bytes);
    try std.testing.expect(std.mem.indexOf(u8, prom_bytes, "substate_run_success{command=\"apply\",outcome=\"error\",error=\"CircuitBreakerTripped\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom_bytes, "substate_run_duration_ms{command=\"apply\",outcome=\"error\",error=\"CircuitBreakerTripped\"} 128\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom_bytes, "substate_run_chaos_retries_total{command=\"apply\",outcome=\"error\",error=\"CircuitBreakerTripped\"} 2\n") != null);
}
