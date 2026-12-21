const std = @import("std");
const Allocator = std.mem.Allocator;
const ir_mod = @import("../ir/graph_ir.zig");
const shim_mod = @import("../shim/client.zig");
const planner = @import("planner.zig");

pub const OpenEphemeralHandle = struct {
    provider_key: []const u8,
    type_name: []const u8,
    private_b64: ?[]const u8 = null,

    pub fn deinit(self: *OpenEphemeralHandle, alloc: Allocator) void {
        alloc.free(self.provider_key);
        alloc.free(self.type_name);
        if (self.private_b64) |p| alloc.free(p);
    }
};

pub fn closeEphemerals(alloc: Allocator, handles: *std.ArrayList(OpenEphemeralHandle), client: ?*shim_mod.Client) void {
    for (handles.items) |*h| {
        if (client) |cli| {
            cli.ephemeralClose(.{
                .provider_key = h.provider_key,
                .type_name = h.type_name,
                .private_b64 = h.private_b64,
            }) catch {};
        }
        h.deinit(alloc);
    }
    handles.deinit(alloc);
}

/// Resolves both standard `$ref`/`$concat` sentinels AND deferred `$hcl_expr` expressions
/// (including `for` loops over live resource lists/maps, splats, `merge`/`flatten`,
/// conditionals on live attributes, and `provider::*` functions) via `tfshim` `hcl.eval`.
/// Zero overhead when `config_json` does not contain `"$hcl_expr"`.
pub fn resolveConfigFull(
    alloc: Allocator,
    config_json: []const u8,
    node_states: *const std.StringHashMapUnmanaged([]const u8),
    providers: ?*planner.ProviderManager,
) ![]const u8 {
    const base_resolved = try ir_mod.resolveConfigRefs(alloc, config_json, node_states);
    if (!ir_mod.configContainsHclExpr(base_resolved)) {
        return base_resolved;
    }
    defer alloc.free(base_resolved);

    const pm = providers orelse return error.ProviderManagerRequired;

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = try std.json.parseFromSlice(std.json.Value, a, base_resolved, .{});
    const resolved_val = try evalHclExprsRecursive(alloc, a, parsed.value, node_states, null, pm);
    return try ir_mod.stringifyValue(alloc, resolved_val);
}

pub const ConditionOutcome = enum {
    passed,
    failed,
    unknown,
};

/// Evaluates a `precondition`, `postcondition`, or `check` assertion (`true`, `false`, or `{"$hcl_expr": ...}`).
pub fn evalCondition(
    alloc: Allocator,
    cond: ir_mod.ConditionSpec,
    node_states: *const std.StringHashMapUnmanaged([]const u8),
    self_state_json: ?[]const u8,
    providers: ?*planner.ProviderManager,
) !ConditionOutcome {
    const trimmed = std.mem.trim(u8, cond.condition_json, " \t\r\n");
    if (std.mem.eql(u8, trimmed, "true")) return .passed;
    if (std.mem.eql(u8, trimmed, "false")) return .failed;
    if (!ir_mod.configContainsHclExpr(trimmed)) return .unknown;

    const pm = providers orelse return .unknown;

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = try std.json.parseFromSlice(std.json.Value, a, trimmed, .{});
    if (parsed.value != .object) return .unknown;

    const val = try evalSingleHclExprObj(alloc, a, parsed.value.object, node_states, self_state_json, pm);
    return switch (val) {
        .bool => |b| if (b) .passed else .failed,
        .object => |o| if (o.get("$unknown") != null) .unknown else .failed,
        else => .unknown,
    };
}

fn evalHclExprsRecursive(
    alloc: Allocator,
    a: Allocator,
    val: std.json.Value,
    node_states: *const std.StringHashMapUnmanaged([]const u8),
    self_state_json: ?[]const u8,
    pm: *planner.ProviderManager,
) !std.json.Value {
    switch (val) {
        .object => |obj| {
            if (obj.get("$hcl_expr") != null) {
                return try evalSingleHclExprObj(alloc, a, obj, node_states, self_state_json, pm);
            }
            var new_obj: std.json.ObjectMap = .empty;
            var it = obj.iterator();
            while (it.next()) |entry| {
                const rv = try evalHclExprsRecursive(alloc, a, entry.value_ptr.*, node_states, self_state_json, pm);
                try new_obj.put(a, entry.key_ptr.*, rv);
            }
            return .{ .object = new_obj };
        },
        .array => |arr| {
            var new_arr = std.json.Array.init(a);
            for (arr.items) |item| {
                const rv = try evalHclExprsRecursive(alloc, a, item, node_states, self_state_json, pm);
                try new_arr.append(rv);
            }
            return .{ .array = new_arr };
        },
        else => return val,
    }
}

fn evalSingleHclExprObj(
    alloc: Allocator,
    a: Allocator,
    expr_obj: std.json.ObjectMap,
    node_states: *const std.StringHashMapUnmanaged([]const u8),
    self_state_json: ?[]const u8,
    pm: *planner.ProviderManager,
) !std.json.Value {
    const expr_str = switch (expr_obj.get("$hcl_expr") orelse return error.InvalidHclExpr) {
        .string => |s| s,
        else => return error.InvalidHclExpr,
    };

    // Ensure any provider referenced by `provider::*` functions is open in the pool.
    if (expr_obj.get("provider_funcs")) |pfv| {
        if (pfv == .array) {
            for (pfv.array.items) |item| {
                if (item != .object) continue;
                if (item.object.get("provider_key")) |pkv| {
                    if (pkv == .string and pkv.string.len > 0) {
                        _ = try pm.ensureOpen(pkv.string);
                    }
                }
            }
        }
    }

    var buf: std.Io.Writer.Allocating = .init(alloc);
    defer buf.deinit();
    const w = &buf.writer;
    try w.writeAll("{\"expr\":");
    try shim_mod.writeJsonString(w, expr_str);

    if (expr_obj.get("base_dir")) |bd| {
        if (bd == .string) {
            try w.writeAll(",\"base_dir\":");
            try shim_mod.writeJsonString(w, bd.string);
        }
    }
    if (expr_obj.get("deps")) |dv| {
        try w.writeAll(",\"deps\":");
        try std.json.Stringify.value(dv, .{}, w);
    }
    if (expr_obj.get("vars")) |vv| {
        try w.writeAll(",\"vars\":");
        try std.json.Stringify.value(vv, .{}, w);
    }
    if (expr_obj.get("provider_funcs")) |pfv| {
        try w.writeAll(",\"provider_funcs\":");
        try std.json.Stringify.value(pfv, .{}, w);
    }

    // Attach live/planned `node_states` for all referenced `deps`.
    try w.writeAll(",\"node_states\":{");
    var first_state = true;
    if (expr_obj.get("deps")) |dv| {
        if (dv == .array) {
            var seen: std.StringHashMapUnmanaged(void) = .{};
            for (dv.array.items) |dep| {
                if (dep != .object) continue;
                const is_self = if (dep.object.get("is_self")) |sv| (sv == .bool and sv.bool) else false;
                if (is_self) continue;
                const nid_v = dep.object.get("node_id") orelse continue;
                if (nid_v != .string) continue;
                if (seen.contains(nid_v.string)) continue;
                try seen.put(a, nid_v.string, {});
                if (node_states.get(nid_v.string)) |st_json| {
                    if (!first_state) try w.writeByte(',');
                    first_state = false;
                    try shim_mod.writeJsonString(w, nid_v.string);
                    try w.writeByte(':');
                    try w.writeAll(st_json);
                }
            }
        }
    }
    try w.writeByte('}');

    if (self_state_json) |ss| {
        try w.writeAll(",\"self_state\":");
        try w.writeAll(ss);
    }
    try w.writeByte('}');

    var res = try pm.client.hclEvalRaw(buf.written());
    defer res.deinit();

    const parsed_res = try std.json.parseFromSlice(std.json.Value, a, res.value_json, .{});
    return parsed_res.value;
}
