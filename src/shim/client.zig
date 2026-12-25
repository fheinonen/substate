const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const ShimError = error{
    ShimClosed,
    RpcError,
    InvalidResponse,
    ProviderDiagnosticError,
};

pub const OpenProviderParams = struct {
    provider_key: []const u8,
    binary_path: []const u8,
    args: []const []const u8 = &.{},
    env_json: []const u8 = "{}",
    config_json: []const u8 = "{}",
    schema_only: bool = false,
};

pub const SchemaPklParams = struct {
    provider_key: []const u8,
    resources: []const []const u8 = &.{},
    core_import: []const u8 = "../substate/Core.pkl",
};

pub const SchemaPklResult = struct {
    alloc: Allocator,
    pkl: []const u8,
    resource_count: usize,

    pub fn deinit(self: *SchemaPklResult) void {
        self.alloc.free(self.pkl);
    }
};

pub const OpenProviderResult = struct {
    alloc: Allocator,
    provider_key: []const u8,
    protocol_version: u32,
    raw_json: []const u8,

    pub fn deinit(self: *OpenProviderResult) void {
        self.alloc.free(self.provider_key);
        self.alloc.free(self.raw_json);
    }
};

pub const ResourceReadParams = struct {
    provider_key: []const u8,
    type_name: []const u8,
    current_state_json: []const u8,
    private_b64: ?[]const u8 = null,
    current_identity_json: ?[]const u8 = null,
};

pub const ResourceReadResult = struct {
    alloc: Allocator,
    new_state_json: ?[]const u8, // null if resource no longer exists remotely
    private_b64: ?[]const u8,
    new_identity_json: ?[]const u8,
    has_error_diag: bool,
    error_message: ?[]const u8,

    pub fn deinit(self: *ResourceReadResult) void {
        if (self.new_state_json) |s| self.alloc.free(s);
        if (self.private_b64) |s| self.alloc.free(s);
        if (self.new_identity_json) |s| self.alloc.free(s);
        if (self.error_message) |s| self.alloc.free(s);
    }
};

pub const ResourcePlanParams = struct {
    provider_key: []const u8,
    type_name: []const u8,
    prior_state_json: ?[]const u8,
    proposed_new_state_json: ?[]const u8 = null,
    config_json: ?[]const u8,
    prior_private_b64: ?[]const u8 = null,
    prior_identity_json: ?[]const u8 = null,
};

pub const ResourcePlanResult = struct {
    alloc: Allocator,
    planned_state_json: ?[]const u8,
    requires_replace: []const []const u8,
    sensitive_attrs: []const []const u8 = &.{},
    planned_private_b64: ?[]const u8,
    planned_identity_json: ?[]const u8,
    schema_version: i64,
    has_error_diag: bool,
    error_message: ?[]const u8,

    pub fn deinit(self: *ResourcePlanResult) void {
        if (self.planned_state_json) |s| self.alloc.free(s);
        for (self.requires_replace) |r| self.alloc.free(r);
        self.alloc.free(self.requires_replace);
        for (self.sensitive_attrs) |s| self.alloc.free(s);
        if (self.sensitive_attrs.len > 0) self.alloc.free(self.sensitive_attrs);
        if (self.planned_private_b64) |s| self.alloc.free(s);
        if (self.planned_identity_json) |s| self.alloc.free(s);
        if (self.error_message) |s| self.alloc.free(s);
    }
};

pub const ResourceApplyParams = struct {
    provider_key: []const u8,
    type_name: []const u8,
    prior_state_json: ?[]const u8,
    planned_state_json: ?[]const u8,
    config_json: ?[]const u8,
    planned_private_b64: ?[]const u8 = null,
    planned_identity_json: ?[]const u8 = null,
};

pub const ResourceApplyResult = struct {
    alloc: Allocator,
    new_state_json: ?[]const u8,
    private_b64: ?[]const u8,
    new_identity_json: ?[]const u8,
    has_error_diag: bool,
    error_message: ?[]const u8,

    pub fn deinit(self: *ResourceApplyResult) void {
        if (self.new_state_json) |s| self.alloc.free(s);
        if (self.private_b64) |s| self.alloc.free(s);
        if (self.new_identity_json) |s| self.alloc.free(s);
        if (self.error_message) |s| self.alloc.free(s);
    }
};

pub const DataReadParams = struct {
    provider_key: []const u8,
    type_name: []const u8,
    config_json: []const u8 = "{}",
};

pub const DataReadResult = struct {
    alloc: Allocator,
    state_json: []const u8,
    has_error_diag: bool,
    error_message: ?[]const u8,

    pub fn deinit(self: *DataReadResult) void {
        self.alloc.free(self.state_json);
        if (self.error_message) |s| self.alloc.free(s);
    }
};

pub const EphemeralOpenParams = struct {
    provider_key: []const u8,
    type_name: []const u8,
    config_json: []const u8 = "{}",
};

pub const EphemeralOpenResult = struct {
    alloc: Allocator,
    result_json: []const u8,
    private_b64: ?[]const u8,
    has_error_diag: bool,
    error_message: ?[]const u8,

    pub fn deinit(self: *EphemeralOpenResult) void {
        self.alloc.free(self.result_json);
        if (self.private_b64) |s| self.alloc.free(s);
        if (self.error_message) |s| self.alloc.free(s);
    }
};

pub const EphemeralCloseParams = struct {
    provider_key: []const u8,
    type_name: []const u8,
    private_b64: ?[]const u8 = null,
};

pub const HclEvalResult = struct {
    alloc: Allocator,
    value_json: []const u8,
    unknown: bool,

    pub fn deinit(self: *HclEvalResult) void {
        self.alloc.free(self.value_json);
    }
};

const PendingSlot = struct {
    cond: Io.Condition = .init,
    done: bool = false,
    response_line: ?[]u8 = null,
};

/// Multiplexed JSON-RPC 2.0 client for the Go `tfshim` server (either a spawned stdio child
/// process or a warm shared Unix domain socket daemon via `--tfshim-socket`).
/// Thread-safe: multiple worker threads can issue concurrent RPCs with unique request IDs.
pub const Client = struct {
    alloc: Allocator,
    io: Io,
    child: ?std.process.Child = null,
    unix_stream: ?Io.net.Stream = null,
    write_mu: Io.Mutex = .init,
    pending_mu: Io.Mutex = .init,
    pending: std.AutoHashMapUnmanaged(u64, *PendingSlot) = .{},
    next_id: std.atomic.Value(u64) = .init(1),
    closed: std.atomic.Value(bool) = .init(false),
    reader_thread: ?std.Thread = null,
    stdin_closed: bool = false,
    rpc_timeout_sec: i64 = 300,

    pub fn setRpcTimeoutSec(self: *Client, sec: i64) void {
        self.rpc_timeout_sec = sec;
    }

    pub fn init(alloc: Allocator, io: Io, tfshim_bin: []const u8) !*Client {
        const self = try alloc.create(Client);
        errdefer alloc.destroy(self);

        const child = try std.process.spawn(io, .{
            .argv = &.{tfshim_bin},
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .inherit,
        });

        self.* = .{
            .alloc = alloc,
            .io = io,
            .child = child,
        };
        errdefer {
            if (self.child) |*c| c.kill(io);
        }

        self.reader_thread = try std.Thread.spawn(.{}, readerLoop, .{self});
        return self;
    }

    /// Connects to a warm `tfshim --listen <socket_path>` Unix-socket daemon, reusing already-open
    /// provider processes across CLI invocations to eliminate provider startup latency.
    pub fn initUnix(alloc: Allocator, io: Io, socket_path: []const u8) !*Client {
        const self = try alloc.create(Client);
        errdefer alloc.destroy(self);

        const ua = try Io.net.UnixAddress.init(socket_path);
        const stream = try ua.connect(io);

        self.* = .{
            .alloc = alloc,
            .io = io,
            .unix_stream = stream,
        };
        errdefer {
            if (self.unix_stream) |*s| s.close(io);
        }

        self.reader_thread = try std.Thread.spawn(.{}, readerLoop, .{self});
        return self;
    }

    pub fn initAuto(alloc: Allocator, io: Io, tfshim_bin: []const u8, tfshim_socket: ?[]const u8) !*Client {
        if (tfshim_socket) |sock| {
            if (sock.len > 0) return initUnix(alloc, io, sock);
        }
        return init(alloc, io, tfshim_bin);
    }

    pub fn killChild(self: *Client) void {
        self.closed.store(true, .release);
        if (self.child) |*c| {
            if (c.id) |pid| {
                if (@import("builtin").os.tag != .windows) {
                    _ = std.posix.system.kill(pid, .KILL);
                }
                c.kill(self.io);
            }
        }
        if (self.unix_stream) |*s| {
            s.shutdown(self.io, .both) catch {};
        }
        self.stdin_closed = true;
        self.failAllPending();
    }

    pub fn deinit(self: *Client) void {
        self.closed.store(true, .release);
        if (!self.stdin_closed) {
            if (self.child) |*c| {
                if (c.stdin) |stdin_file| {
                    stdin_file.close(self.io);
                    c.stdin = null;
                }
            }
            if (self.unix_stream) |*s| {
                s.shutdown(self.io, .both) catch {};
            }
            self.stdin_closed = true;
        }
        if (self.reader_thread) |t| {
            t.join();
            self.reader_thread = null;
        }
        if (self.child) |*c| {
            if (c.stdout) |stdout_file| {
                stdout_file.close(self.io);
                c.stdout = null;
            }
            if (c.id != null) {
                _ = c.wait(self.io) catch {};
            }
        }
        if (self.unix_stream) |*s| {
            s.close(self.io);
            self.unix_stream = null;
        }
        self.pending.deinit(self.alloc);
        self.alloc.destroy(self);
    }

    fn readerLoop(self: *Client) void {
        var line_buf: std.ArrayList(u8) = .empty;
        defer line_buf.deinit(self.alloc);
        var chunk: [16384]u8 = undefined;

        while (true) {
            var slices = [_][]u8{&chunk};
            const n: usize = if (self.unix_stream) |*s|
                s.read(self.io, &slices) catch break
            else if (self.child) |c| blk: {
                const stdout_file = c.stdout orelse break;
                break :blk stdout_file.readStreaming(self.io, &slices) catch break;
            } else break;
            if (n == 0) break;

            var start: usize = 0;
            for (chunk[0..n], 0..) |b, idx| {
                if (b == '\n') {
                    line_buf.appendSlice(self.alloc, chunk[start..idx]) catch {
                        line_buf.clearRetainingCapacity();
                        start = idx + 1;
                        continue;
                    };
                    if (line_buf.items.len > 0) {
                        self.dispatchLine(line_buf.items);
                    }
                    line_buf.clearRetainingCapacity();
                    start = idx + 1;
                }
            }
            if (start < n) {
                line_buf.appendSlice(self.alloc, chunk[start..n]) catch {
                    line_buf.clearRetainingCapacity();
                };
            }
        }
        self.failAllPending();
    }

    fn dispatchLine(self: *Client, line: []const u8) void {
        const id = extractResponseId(self.alloc, line) orelse return;
        const owned = self.alloc.dupe(u8, line) catch return;

        self.pending_mu.lockUncancelable(self.io);
        const maybe_slot = self.pending.fetchRemove(id);
        if (maybe_slot) |kv| {
            kv.value.response_line = owned;
            kv.value.done = true;
            kv.value.cond.signal(self.io);
        } else {
            self.alloc.free(owned);
        }
        self.pending_mu.unlock(self.io);
    }

    fn failAllPending(self: *Client) void {
        self.closed.store(true, .release);
        self.pending_mu.lockUncancelable(self.io);
        var it = self.pending.valueIterator();
        while (it.next()) |slot_ptr| {
            slot_ptr.*.done = true;
            slot_ptr.*.response_line = null;
            slot_ptr.*.cond.signal(self.io);
        }
        self.pending.clearRetainingCapacity();
        self.pending_mu.unlock(self.io);
    }

    pub fn callRaw(self: *Client, method: []const u8, params_json: []const u8) ![]u8 {
        if (self.closed.load(.acquire)) return error.ShimClosed;

        const id = self.next_id.fetchAdd(1, .monotonic);
        var slot = PendingSlot{};

        {
            self.pending_mu.lockUncancelable(self.io);
            defer self.pending_mu.unlock(self.io);
            if (self.closed.load(.acquire)) return error.ShimClosed;
            try self.pending.put(self.alloc, id, &slot);
        }
        // Guarantee the stack slot pointer is removed from `self.pending` on any early error (including OOM).
        errdefer self.removePending(id);

        const req_line = try std.fmt.allocPrint(
            self.alloc,
            "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}\n",
            .{ id, method, params_json },
        );
        defer self.alloc.free(req_line);

        {
            self.write_mu.lockUncancelable(self.io);
            defer self.write_mu.unlock(self.io);
            if (self.unix_stream) |s| {
                var wbuf: [4096]u8 = undefined;
                var sw = s.writer(self.io, &wbuf);
                sw.interface.writeAll(req_line) catch return error.ShimClosed;
                sw.interface.flush() catch return error.ShimClosed;
            } else if (self.child) |c| {
                const stdin_file = c.stdin orelse return error.ShimClosed;
                stdin_file.writeStreamingAll(self.io, req_line) catch return error.ShimClosed;
            } else {
                return error.ShimClosed;
            }
        }

        {
            self.pending_mu.lockUncancelable(self.io);
            defer self.pending_mu.unlock(self.io);
            if (self.rpc_timeout_sec > 0) {
                const deadline = Io.Clock.Timestamp.fromNow(self.io, .{
                    .raw = Io.Duration.fromSeconds(self.rpc_timeout_sec),
                    .clock = .awake,
                });
                while (!slot.done) {
                    slot.cond.waitTimeout(self.io, &self.pending_mu, .{ .deadline = deadline }) catch |err| switch (err) {
                        error.Timeout => {
                            if (slot.done) break;
                            _ = self.pending.remove(id);
                            slot.done = true;
                            return error.RpcTimeout;
                        },
                        error.Canceled => {
                            if (slot.done) break;
                            _ = self.pending.remove(id);
                            slot.done = true;
                            return error.ShimClosed;
                        },
                    };
                }
            } else {
                while (!slot.done) {
                    slot.cond.waitUncancelable(self.io, &self.pending_mu);
                }
            }
        }

        return slot.response_line orelse error.ShimClosed;
    }

    fn removePending(self: *Client, id: u64) void {
        self.pending_mu.lockUncancelable(self.io);
        _ = self.pending.remove(id);
        self.pending_mu.unlock(self.io);
    }

    // ==================== 6 JSON-RPC Methods ====================

    pub fn openProvider(self: *Client, params: OpenProviderParams) !OpenProviderResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"binary_path\":");
        try writeJsonString(w, params.binary_path);
        if (params.args.len > 0) {
            try w.writeAll(",\"args\":[");
            for (params.args, 0..) |a, i| {
                if (i > 0) try w.writeByte(',');
                try writeJsonString(w, a);
            }
            try w.writeByte(']');
        }
        try w.print(",\"env\":{s},\"config\":{s}", .{ params.env_json, params.config_json });
        if (params.schema_only) {
            try w.writeAll(",\"schema_only\":true");
        }
        try w.writeByte('}');

        const resp_line = try self.callRaw("provider.open", buf.written());
        errdefer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };
        const pkey = if (obj.get("provider_key")) |v| switch (v) {
            .string => |s| try self.alloc.dupe(u8, s),
            else => return error.InvalidResponse,
        } else try self.alloc.dupe(u8, params.provider_key);
        errdefer self.alloc.free(pkey);

        const proto: u32 = if (obj.get("protocol_version")) |v| switch (v) {
            .integer => |n| @intCast(n),
            else => 6,
        } else 6;

        return .{
            .alloc = self.alloc,
            .provider_key = pkey,
            .protocol_version = proto,
            .raw_json = resp_line,
        };
    }

    pub fn resourceRead(self: *Client, params: ResourceReadParams) !ResourceReadResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"type_name\":");
        try writeJsonString(w, params.type_name);
        try w.print(",\"current_state\":{s}", .{params.current_state_json});
        if (params.private_b64) |priv| {
            try w.writeAll(",\"private\":");
            try writeJsonString(w, priv);
        }
        if (params.current_identity_json) |id_json| {
            try w.print(",\"current_identity\":{s}", .{id_json});
        }
        try w.writeByte('}');

        const resp_line = try self.callRaw("resource.read", buf.written());
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };

        const diag_info = try extractDiagError(self.alloc, obj);
        return .{
            .alloc = self.alloc,
            .new_state_json = try extractOptionalJsonField(self.alloc, obj, "new_state"),
            .private_b64 = try extractOptionalStringField(self.alloc, obj, "private"),
            .new_identity_json = try extractOptionalJsonField(self.alloc, obj, "new_identity"),
            .has_error_diag = diag_info.has_err,
            .error_message = diag_info.msg,
        };
    }

    pub fn resourcePlan(self: *Client, params: ResourcePlanParams) !ResourcePlanResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"type_name\":");
        try writeJsonString(w, params.type_name);
        try w.print(",\"prior_state\":{s}", .{params.prior_state_json orelse "null"});
        if (params.proposed_new_state_json) |prop| {
            try w.print(",\"proposed_new_state\":{s}", .{prop});
        }
        try w.print(",\"config\":{s}", .{params.config_json orelse "null"});
        if (params.prior_private_b64) |priv| {
            try w.writeAll(",\"prior_private\":");
            try writeJsonString(w, priv);
        }
        if (params.prior_identity_json) |id_json| {
            try w.print(",\"prior_identity\":{s}", .{id_json});
        }
        try w.writeByte('}');

        const resp_line = try self.callRaw("resource.plan", buf.written());
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };

        var replace_list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (replace_list.items) |r| self.alloc.free(r);
            replace_list.deinit(self.alloc);
        }
        if (obj.get("requires_replace")) |rv| {
            if (rv == .array) {
                for (rv.array.items) |item| {
                    if (item == .string) {
                        try replace_list.append(self.alloc, try self.alloc.dupe(u8, item.string));
                    }
                }
            }
        }

        var sensitive_list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (sensitive_list.items) |s| self.alloc.free(s);
            sensitive_list.deinit(self.alloc);
        }
        if (obj.get("sensitive_attrs")) |sv| {
            if (sv == .array) {
                for (sv.array.items) |item| {
                    if (item == .string) {
                        try sensitive_list.append(self.alloc, try self.alloc.dupe(u8, item.string));
                    }
                }
            }
        }

        const schema_ver: i64 = if (obj.get("schema_version")) |sv| switch (sv) {
            .integer => |n| n,
            else => 0,
        } else 0;

        const diag_info = try extractDiagError(self.alloc, obj);
        return .{
            .alloc = self.alloc,
            .planned_state_json = try extractOptionalJsonField(self.alloc, obj, "planned_state"),
            .requires_replace = try replace_list.toOwnedSlice(self.alloc),
            .sensitive_attrs = try sensitive_list.toOwnedSlice(self.alloc),
            .planned_private_b64 = try extractOptionalStringField(self.alloc, obj, "planned_private"),
            .planned_identity_json = try extractOptionalJsonField(self.alloc, obj, "planned_identity"),
            .schema_version = schema_ver,
            .has_error_diag = diag_info.has_err,
            .error_message = diag_info.msg,
        };
    }

    pub fn resourceApply(self: *Client, params: ResourceApplyParams) !ResourceApplyResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"type_name\":");
        try writeJsonString(w, params.type_name);
        try w.print(",\"prior_state\":{s}", .{params.prior_state_json orelse "null"});
        try w.print(",\"planned_state\":{s}", .{params.planned_state_json orelse "null"});
        try w.print(",\"config\":{s}", .{params.config_json orelse "null"});
        if (params.planned_private_b64) |priv| {
            try w.writeAll(",\"planned_private\":");
            try writeJsonString(w, priv);
        }
        if (params.planned_identity_json) |id_json| {
            try w.print(",\"planned_identity\":{s}", .{id_json});
        }
        try w.writeByte('}');

        const resp_line = try self.callRaw("resource.apply", buf.written());
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };

        const diag_info = try extractDiagError(self.alloc, obj);
        return .{
            .alloc = self.alloc,
            .new_state_json = try extractOptionalJsonField(self.alloc, obj, "new_state"),
            .private_b64 = try extractOptionalStringField(self.alloc, obj, "private"),
            .new_identity_json = try extractOptionalJsonField(self.alloc, obj, "new_identity"),
            .has_error_diag = diag_info.has_err,
            .error_message = diag_info.msg,
        };
    }

    pub fn dataRead(self: *Client, params: DataReadParams) !DataReadResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"type_name\":");
        try writeJsonString(w, params.type_name);
        try w.print(",\"config\":{s}}}", .{params.config_json});

        const resp_line = try self.callRaw("data.read", buf.written());
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };

        const diag_info = try extractDiagError(self.alloc, obj);
        const state_json = (try extractOptionalJsonField(self.alloc, obj, "state")) orelse try self.alloc.dupe(u8, "null");
        return .{
            .alloc = self.alloc,
            .state_json = state_json,
            .has_error_diag = diag_info.has_err,
            .error_message = diag_info.msg,
        };
    }

    pub fn closeProvider(self: *Client, provider_key: []const u8) !void {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        try buf.writer.writeAll("{\"provider_key\":");
        try writeJsonString(&buf.writer, provider_key);
        try buf.writer.writeByte('}');

        const resp_line = try self.callRaw("provider.close", buf.written());
        defer self.alloc.free(resp_line);
    }

    pub fn exportPklSchema(self: *Client, params: SchemaPklParams) !SchemaPklResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"core_import\":");
        try writeJsonString(w, params.core_import);
        if (params.resources.len > 0) {
            try w.writeAll(",\"resources\":[");
            for (params.resources, 0..) |r, idx| {
                if (idx > 0) try w.writeByte(',');
                try writeJsonString(w, r);
            }
            try w.writeByte(']');
        }
        try w.writeByte('}');

        const resp_line = try self.callRaw("provider.schema_pkl", buf.written());
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };
        const pkl_str = if (obj.get("pkl")) |v| switch (v) {
            .string => |s| try self.alloc.dupe(u8, s),
            else => return error.InvalidResponse,
        } else return error.InvalidResponse;
        errdefer self.alloc.free(pkl_str);

        const count: usize = if (obj.get("resource_count")) |v| switch (v) {
            .integer => |n| if (n >= 0) @intCast(n) else 0,
            else => 0,
        } else 0;

        return .{
            .alloc = self.alloc,
            .pkl = pkl_str,
            .resource_count = count,
        };
    }

    pub fn ephemeralOpen(self: *Client, params: EphemeralOpenParams) !EphemeralOpenResult {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"type_name\":");
        try writeJsonString(w, params.type_name);
        try w.writeAll(",\"config\":");
        try w.writeAll(params.config_json);
        try w.writeAll("}");

        const resp_line = try self.callRaw("ephemeral.open", buf.written());
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };
        const res_json = (try extractOptionalJsonField(self.alloc, obj, "result")) orelse try self.alloc.dupe(u8, "{}");
        errdefer self.alloc.free(res_json);
        const priv = try extractOptionalStringField(self.alloc, obj, "private");
        errdefer if (priv) |s| self.alloc.free(s);
        const diag = try extractDiagError(self.alloc, obj);

        return .{
            .alloc = self.alloc,
            .result_json = res_json,
            .private_b64 = priv,
            .has_error_diag = diag.has_err,
            .error_message = diag.msg,
        };
    }

    pub fn ephemeralClose(self: *Client, params: EphemeralCloseParams) !void {
        var buf: std.Io.Writer.Allocating = .init(self.alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.writeAll("{\"provider_key\":");
        try writeJsonString(w, params.provider_key);
        try w.writeAll(",\"type_name\":");
        try writeJsonString(w, params.type_name);
        if (params.private_b64) |p| {
            try w.writeAll(",\"private\":");
            try writeJsonString(w, p);
        }
        try w.writeAll("}");

        const resp_line = try self.callRaw("ephemeral.close", buf.written());
        self.alloc.free(resp_line);
    }

    pub fn hclEvalRaw(self: *Client, params_json: []const u8) !HclEvalResult {
        const resp_line = try self.callRaw("hcl.eval", params_json);
        defer self.alloc.free(resp_line);

        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const result_val = try parseRpcResult(arena.allocator(), resp_line);
        const obj = switch (result_val) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };
        const val_json = (try extractOptionalJsonField(self.alloc, obj, "value")) orelse try self.alloc.dupe(u8, "null");
        errdefer self.alloc.free(val_json);
        const is_unk = if (obj.get("unknown")) |uv| (uv == .bool and uv.bool) else false;
        return .{
            .alloc = self.alloc,
            .value_json = val_json,
            .unknown = is_unk,
        };
    }
};

fn extractResponseId(alloc: Allocator, line: []const u8) ?u64 {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const parsed = std.json.parseFromSlice(std.json.Value, arena.allocator(), line, .{}) catch return null;
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return null,
    };
    const id_val = obj.get("id") orelse return null;
    return switch (id_val) {
        .integer => |n| if (n >= 0) @intCast(n) else null,
        else => null,
    };
}

fn parseRpcResult(arena_alloc: Allocator, line: []const u8) !std.json.Value {
    const parsed = std.json.parseFromSlice(std.json.Value, arena_alloc, line, .{}) catch {
        return error.InvalidResponse;
    };
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidResponse,
    };
    if (obj.get("error")) |err_val| {
        if (err_val != .null) {
            if (err_val == .object) {
                if (err_val.object.get("message")) |m| {
                    if (m == .string) {
                        std.log.err("tfshim rpc error: {s}", .{m.string});
                    }
                }
            }
            return error.RpcError;
        }
    }
    return obj.get("result") orelse error.InvalidResponse;
}

fn extractOptionalJsonField(alloc: Allocator, obj: std.json.ObjectMap, key: []const u8) !?[]const u8 {
    const val = obj.get(key) orelse return null;
    if (val == .null) return null;
    var out: std.Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    try std.json.Stringify.value(val, .{}, &out.writer);
    return try out.toOwnedSlice();
}

fn extractOptionalStringField(alloc: Allocator, obj: std.json.ObjectMap, key: []const u8) !?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| if (s.len == 0) null else try alloc.dupe(u8, s),
        else => null,
    };
}

const DiagCheck = struct {
    has_err: bool,
    msg: ?[]const u8,
};

fn extractDiagError(alloc: Allocator, obj: std.json.ObjectMap) !DiagCheck {
    const dv = obj.get("diagnostics") orelse return .{ .has_err = false, .msg = null };
    if (dv != .array) return .{ .has_err = false, .msg = null };
    for (dv.array.items) |item| {
        if (item != .object) continue;
        const sev = item.object.get("severity") orelse continue;
        if (sev == .string and std.mem.eql(u8, sev.string, "error")) {
            const sum = if (item.object.get("summary")) |s| (if (s == .string) s.string else "provider error") else "provider error";
            const det = if (item.object.get("detail")) |d| (if (d == .string) d.string else "") else "";
            const msg = if (det.len > 0)
                try std.fmt.allocPrint(alloc, "{s}: {s}", .{ sum, det })
            else
                try alloc.dupe(u8, sum);
            return .{ .has_err = true, .msg = msg };
        }
    }
    return .{ .has_err = false, .msg = null };
}

pub fn writeJsonString(writer: anytype, s: []const u8) !void {
    try std.json.Stringify.value(s, .{}, writer);
}
