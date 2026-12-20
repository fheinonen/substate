const std = @import("std");
const Allocator = std.mem.Allocator;

pub const NodeKind = enum {
    resource,
    data,

    pub fn toString(self: NodeKind) []const u8 {
        return switch (self) {
            .resource => "resource",
            .data => "data",
        };
    }
};

pub const EdgeKind = enum {
    EXPLICIT,
    REF_ATTR,

    pub fn toString(self: EdgeKind) []const u8 {
        return switch (self) {
            .EXPLICIT => "EXPLICIT",
            .REF_ATTR => "REF_ATTR",
        };
    }
};

pub const ProviderConfig = struct {
    provider_key: []const u8,
    binary: []const u8,
    source: ?[]const u8 = null,
    version: ?[]const u8 = null,
    args: []const []const u8,
    env_json: []const u8,
    config_json: []const u8,
};

pub const EdgeSpec = struct {
    from_node_id: []const u8,
    to_node_id: []const u8,
    edge_kind: EdgeKind,
    ref_path: []const u8,
};

pub const NodeSpec = struct {
    id: []const u8,
    kind: NodeKind,
    account_id: []const u8,
    region: []const u8,
    provider_key: []const u8,
    type_name: []const u8,
    config_json: []const u8,
    depends_on: []const []const u8,
};

pub const GraphIR = struct {
    arena: std.heap.ArenaAllocator,
    ir_version: u32,
    providers: []ProviderConfig,
    nodes: []NodeSpec,
    edges: []EdgeSpec,

    pub fn deinit(self: *GraphIR) void {
        self.arena.deinit();
    }

    pub fn findNode(self: *const GraphIR, id: []const u8) ?*const NodeSpec {
        for (self.nodes) |*n| {
            if (std.mem.eql(u8, n.id, id)) return n;
        }
        return null;
    }

    pub fn findProvider(self: *const GraphIR, key: []const u8) ?*const ProviderConfig {
        for (self.providers) |*p| {
            if (std.mem.eql(u8, p.provider_key, key)) return p;
        }
        return null;
    }
};

pub const ParseError = error{
    InvalidJson,
    UnsupportedIrVersion,
    MissingField,
    InvalidFieldType,
    DuplicateNodeId,
} || Allocator.Error;

/// Parses a Graph IR v1 JSON document, extracting provider configs, resource/data nodes,
/// explicit depends_on edges, and implicit `{"$ref": ..., "attr": ...}` attribute edges.
pub fn parseGraphIR(backing_allocator: Allocator, input: []const u8) ParseError!GraphIR {
    var arena = std.heap.ArenaAllocator.init(backing_allocator);
    errdefer arena.deinit();
    const alloc = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, alloc, input, .{}) catch {
        return error.InvalidJson;
    };

    const root = switch (parsed.value) {
        .object => |obj| obj,
        else => return error.InvalidFieldType,
    };

    const ver_val = root.get("ir_version") orelse return error.MissingField;
    const ir_version: u32 = switch (ver_val) {
        .integer => |i| if (i == 1) 1 else return error.UnsupportedIrVersion,
        else => return error.InvalidFieldType,
    };

    var providers_list: std.ArrayList(ProviderConfig) = .empty;
    if (root.get("providers")) |prov_val| {
        const prov_obj = switch (prov_val) {
            .object => |o| o,
            else => return error.InvalidFieldType,
        };
        var it = prov_obj.iterator();
        while (it.next()) |entry| {
            const pkey = try alloc.dupe(u8, entry.key_ptr.*);
            const pobj = switch (entry.value_ptr.*) {
                .object => |o| o,
                else => return error.InvalidFieldType,
            };
            const binary = if (pobj.get("binary")) |b| switch (b) {
                .string => |s| try alloc.dupe(u8, s),
                else => return error.InvalidFieldType,
            } else try alloc.dupe(u8, "");

            const source: ?[]const u8 = if (pobj.get("source")) |sv| switch (sv) {
                .string => |s| if (s.len > 0) try alloc.dupe(u8, s) else null,
                .null => null,
                else => return error.InvalidFieldType,
            } else null;

            const version: ?[]const u8 = if (pobj.get("version")) |vv| switch (vv) {
                .string => |s| if (s.len > 0) try alloc.dupe(u8, s) else null,
                .null => null,
                else => return error.InvalidFieldType,
            } else null;

            var args_list: std.ArrayList([]const u8) = .empty;
            if (pobj.get("args")) |av| {
                const arr = switch (av) {
                    .array => |a| a,
                    else => return error.InvalidFieldType,
                };
                for (arr.items) |item| {
                    switch (item) {
                        .string => |s| try args_list.append(alloc, try alloc.dupe(u8, s)),
                        else => return error.InvalidFieldType,
                    }
                }
            }

            const env_json = if (pobj.get("env")) |ev|
                try stringifyValue(alloc, ev)
            else
                try alloc.dupe(u8, "{}");

            const config_json = if (pobj.get("config")) |cv|
                try stringifyValue(alloc, cv)
            else
                try alloc.dupe(u8, "{}");

            try providers_list.append(alloc, .{
                .provider_key = pkey,
                .binary = binary,
                .source = source,
                .version = version,
                .args = try args_list.toOwnedSlice(alloc),
                .env_json = env_json,
                .config_json = config_json,
            });
        }
    }

    const nodes_val = root.get("nodes") orelse return error.MissingField;
    const nodes_arr = switch (nodes_val) {
        .array => |a| a,
        else => return error.InvalidFieldType,
    };

    var nodes_list: std.ArrayList(NodeSpec) = .empty;
    var edges_list: std.ArrayList(EdgeSpec) = .empty;
    var seen_ids: std.StringHashMapUnmanaged(void) = .{};

    for (nodes_arr.items) |item| {
        const obj = switch (item) {
            .object => |o| o,
            else => return error.InvalidFieldType,
        };

        const id = try getRequiredString(alloc, obj, "id");
        if (seen_ids.contains(id)) return error.DuplicateNodeId;
        try seen_ids.put(alloc, id, {});

        const account_id = try getRequiredString(alloc, obj, "account_id");
        const region = if (obj.get("region")) |rv| switch (rv) {
            .string => |s| try alloc.dupe(u8, s),
            else => return error.InvalidFieldType,
        } else try alloc.dupe(u8, "eu-north-1");

        const type_name = try getRequiredString(alloc, obj, "type");

        const provider_key = if (obj.get("provider_key")) |pv| switch (pv) {
            .string => |s| try alloc.dupe(u8, s),
            else => return error.InvalidFieldType,
        } else try std.fmt.allocPrint(alloc, "aws:{s}", .{account_id});

        const kind: NodeKind = if (obj.get("kind")) |kv| switch (kv) {
            .string => |s| if (std.mem.eql(u8, s, "data")) .data else .resource,
            else => return error.InvalidFieldType,
        } else .resource;

        var deps_list: std.ArrayList([]const u8) = .empty;
        if (obj.get("depends_on")) |dv| {
            const darr = switch (dv) {
                .array => |a| a,
                else => return error.InvalidFieldType,
            };
            for (darr.items) |ditem| {
                const dep_id = switch (ditem) {
                    .string => |s| try alloc.dupe(u8, s),
                    else => return error.InvalidFieldType,
                };
                try deps_list.append(alloc, dep_id);
                try edges_list.append(alloc, .{
                    .from_node_id = dep_id,
                    .to_node_id = id,
                    .edge_kind = .EXPLICIT,
                    .ref_path = "",
                });
            }
        }

        const config_val = obj.get("config") orelse std.json.Value{ .object = .empty };
        try extractRefEdges(alloc, id, config_val, &edges_list);
        const config_json = try stringifyValue(alloc, config_val);

        try nodes_list.append(alloc, .{
            .id = id,
            .kind = kind,
            .account_id = account_id,
            .region = region,
            .provider_key = provider_key,
            .type_name = type_name,
            .config_json = config_json,
            .depends_on = try deps_list.toOwnedSlice(alloc),
        });
    }

    return .{
        .arena = arena,
        .ir_version = ir_version,
        .providers = try providers_list.toOwnedSlice(alloc),
        .nodes = try nodes_list.toOwnedSlice(alloc),
        .edges = try edges_list.toOwnedSlice(alloc),
    };
}

fn getRequiredString(alloc: Allocator, obj: std.json.ObjectMap, key: []const u8) ParseError![]const u8 {
    const val = obj.get(key) orelse return error.MissingField;
    return switch (val) {
        .string => |s| try alloc.dupe(u8, s),
        else => error.InvalidFieldType,
    };
}

fn extractRefEdges(
    alloc: Allocator,
    to_node_id: []const u8,
    val: std.json.Value,
    edges: *std.ArrayList(EdgeSpec),
) Allocator.Error!void {
    switch (val) {
        .object => |obj| {
            if (obj.get("$ref")) |ref_v| {
                if (ref_v == .string) {
                    const attr_path = if (obj.get("attr")) |av|
                        if (av == .string) av.string else ""
                    else
                        "";
                    try edges.append(alloc, .{
                        .from_node_id = try alloc.dupe(u8, ref_v.string),
                        .to_node_id = to_node_id,
                        .edge_kind = .REF_ATTR,
                        .ref_path = try alloc.dupe(u8, attr_path),
                    });
                    return;
                }
            }
            var it = obj.iterator();
            while (it.next()) |entry| {
                try extractRefEdges(alloc, to_node_id, entry.value_ptr.*, edges);
            }
        },
        .array => |arr| {
            for (arr.items) |item| {
                try extractRefEdges(alloc, to_node_id, item, edges);
            }
        },
        else => {},
    }
}

pub fn stringifyValue(alloc: Allocator, val: std.json.Value) Allocator.Error![]const u8 {
    var out: std.Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    std.json.Stringify.value(val, .{}, &out.writer) catch return error.OutOfMemory;
    return try out.toOwnedSlice();
}

/// Evaluates `{"$ref": "<node_id>", "attr": "<path>"}` references inside `config_json`
/// using the map of `node_id -> JSON state string`.
/// If a referenced node or attribute is unknown/missing/null, substitutes `{"$unknown": true}`
/// to propagate unknowns downstream during planning.
pub fn resolveConfigRefs(
    alloc: Allocator,
    config_json: []const u8,
    node_states: *const std.StringHashMapUnmanaged([]const u8),
) ![]const u8 {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = try std.json.parseFromSlice(std.json.Value, a, config_json, .{});
    const resolved = try resolveValue(a, parsed.value, node_states);
    return try stringifyValue(alloc, resolved);
}

fn unknownSentinel(a: Allocator) Allocator.Error!std.json.Value {
    var obj: std.json.ObjectMap = .empty;
    try obj.put(a, "$unknown", .{ .bool = true });
    return .{ .object = obj };
}

pub fn isUnknownValue(val: std.json.Value) bool {
    return switch (val) {
        .object => |obj| if (obj.get("$unknown")) |u|
            u == .bool and u.bool
        else
            false,
        else => false,
    };
}

fn resolveValue(
    a: Allocator,
    val: std.json.Value,
    node_states: *const std.StringHashMapUnmanaged([]const u8),
) !std.json.Value {
    switch (val) {
        .object => |obj| {
            if (obj.get("$ref")) |ref_v| {
                if (ref_v == .string) {
                    const attr_path = if (obj.get("attr")) |av|
                        if (av == .string) av.string else "id"
                    else
                        "id";
                    const state_json = node_states.get(ref_v.string) orelse return try unknownSentinel(a);
                    const state_parsed = std.json.parseFromSlice(std.json.Value, a, state_json, .{}) catch {
                        return try unknownSentinel(a);
                    };
                    const looked_up = lookupAttrPath(state_parsed.value, attr_path) orelse {
                        return try unknownSentinel(a);
                    };
                    if (looked_up == .null or isUnknownValue(looked_up)) {
                        return try unknownSentinel(a);
                    }
                    return looked_up;
                }
            }
            if (obj.get("$concat")) |concat_v| {
                if (concat_v == .array) {
                    var buf: std.ArrayList(u8) = .empty;
                    for (concat_v.array.items) |part| {
                        const rp = try resolveValue(a, part, node_states);
                        if (rp == .null or isUnknownValue(rp)) {
                            return try unknownSentinel(a);
                        }
                        switch (rp) {
                            .string => |s| try buf.appendSlice(a, s),
                            .integer => |iv| {
                                const s = try std.fmt.allocPrint(a, "{d}", .{iv});
                                try buf.appendSlice(a, s);
                            },
                            .float => |fv| {
                                const s = try std.fmt.allocPrint(a, "{d}", .{fv});
                                try buf.appendSlice(a, s);
                            },
                            .bool => |bv| try buf.appendSlice(a, if (bv) "true" else "false"),
                            .number_string => |ns| try buf.appendSlice(a, ns),
                            else => {
                                const s = try stringifyValue(a, rp);
                                try buf.appendSlice(a, s);
                            },
                        }
                    }
                    return .{ .string = try buf.toOwnedSlice(a) };
                }
            }
            var new_obj: std.json.ObjectMap = .empty;
            var it = obj.iterator();
            while (it.next()) |entry| {
                const resolved_child = try resolveValue(a, entry.value_ptr.*, node_states);
                try new_obj.put(a, entry.key_ptr.*, resolved_child);
            }
            return .{ .object = new_obj };
        },
        .array => |arr| {
            var new_arr = std.json.Array.init(a);
            for (arr.items) |item| {
                try new_arr.append(try resolveValue(a, item, node_states));
            }
            return .{ .array = new_arr };
        },
        else => return val,
    }
}

/// Traverses paths like `"id"`, `"roots[0].id"`, `"tags.env"`, `"tags[\"Name\"]"`, `"subnets[1].cidr_block"`.
pub fn lookupAttrPath(root: std.json.Value, path: []const u8) ?std.json.Value {
    var cur = root;
    var i: usize = 0;
    while (i < path.len) {
        if (path[i] == '.') {
            i += 1;
            continue;
        }
        if (path[i] == '[') {
            i += 1;
            if (i < path.len and path[i] == '"') {
                i += 1;
                const key_start = i;
                while (i < path.len and path[i] != '"') : (i += 1) {}
                if (i >= path.len) return null;
                const key = path[key_start..i];
                i += 1; // skip closing quote
                if (i >= path.len or path[i] != ']') return null;
                i += 1; // skip ']'
                switch (cur) {
                    .object => |obj| {
                        cur = obj.get(key) orelse return null;
                    },
                    else => return null,
                }
                continue;
            }
            const end = std.mem.indexOfScalarPos(u8, path, i, ']') orelse return null;
            const idx_str = path[i..end];
            const idx = std.fmt.parseInt(usize, idx_str, 10) catch return null;
            switch (cur) {
                .array => |arr| {
                    if (idx >= arr.items.len) return null;
                    cur = arr.items[idx];
                },
                else => return null,
            }
            i = end + 1;
            continue;
        }
        var end = i;
        while (end < path.len and path[end] != '.' and path[end] != '[') : (end += 1) {}
        const seg = path[i..end];
        switch (cur) {
            .object => |obj| {
                cur = obj.get(seg) orelse return null;
            },
            else => return null,
        }
        i = end;
    }
    return cur;
}

/// Checks semantic JSON equality (ignoring key ordering in objects).
pub fn jsonEqual(alloc: Allocator, a_json: []const u8, b_json: []const u8) bool {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const al = arena.allocator();

    const pa = std.json.parseFromSlice(std.json.Value, al, a_json, .{}) catch return false;
    const pb = std.json.parseFromSlice(std.json.Value, al, b_json, .{}) catch return false;
    return valuesEqual(pa.value, pb.value);
}

pub fn valuesEqual(a: std.json.Value, b: std.json.Value) bool {
    const tag_a = std.meta.activeTag(a);
    const tag_b = std.meta.activeTag(b);
    if (tag_a != tag_b) {
        // Handle integer vs float exact equality if needed.
        if (tag_a == .integer and tag_b == .float) return @as(f64, @floatFromInt(a.integer)) == b.float;
        if (tag_a == .float and tag_b == .integer) return a.float == @as(f64, @floatFromInt(b.integer));
        return false;
    }
    return switch (a) {
        .null => true,
        .bool => |v| v == b.bool,
        .integer => |v| v == b.integer,
        .float => |v| v == b.float,
        .number_string => |v| std.mem.eql(u8, v, b.number_string),
        .string => |v| std.mem.eql(u8, v, b.string),
        .array => |arr| {
            if (arr.items.len != b.array.items.len) return false;
            for (arr.items, b.array.items) |ai, bi| {
                if (!valuesEqual(ai, bi)) return false;
            }
            return true;
        },
        .object => |obj| {
            if (obj.count() != b.object.count()) return false;
            var it = obj.iterator();
            while (it.next()) |entry| {
                const bv = b.object.get(entry.key_ptr.*) orelse return false;
                if (!valuesEqual(entry.value_ptr.*, bv)) return false;
            }
            return true;
        },
    };
}

/// Returns true if the JSON contains any `{"$unknown": true}` sentinel anywhere.
pub fn containsUnknown(alloc: Allocator, json_str: []const u8) bool {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const parsed = std.json.parseFromSlice(std.json.Value, arena.allocator(), json_str, .{}) catch return false;
    return valueContainsUnknown(parsed.value);
}

fn valueContainsUnknown(val: std.json.Value) bool {
    if (isUnknownValue(val)) return true;
    return switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                if (valueContainsUnknown(entry.value_ptr.*)) return true;
            }
            return false;
        },
        .array => |arr| {
            for (arr.items) |item| {
                if (valueContainsUnknown(item)) return true;
            }
            return false;
        },
        else => false,
    };
}

test "parse Graph IR v1 and resolve $ref with $unknown propagation" {
    const alloc = std.testing.allocator;
    const ir_json =
        \\{
        \\  "ir_version": 1,
        \\  "nodes": [
        \\    {
        \\      "id": "org/root/main",
        \\      "kind": "data",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "type": "aws_organizations_organization",
        \\      "config": {}
        \\    },
        \\    {
        \\      "id": "org/ou/prod-workloads",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "type": "aws_organizations_organizational_unit",
        \\      "config": {
        \\        "name": "prod-workloads",
        \\        "parent_id": { "$ref": "org/root/main", "attr": "roots[0].id" }
        \\      }
        \\    }
        \\  ]
        \\}
    ;

    var ir = try parseGraphIR(alloc, ir_json);
    defer ir.deinit();

    try std.testing.expectEqual(@as(u32, 1), ir.ir_version);
    try std.testing.expectEqual(@as(usize, 2), ir.nodes.len);
    try std.testing.expectEqual(@as(usize, 1), ir.edges.len);
    try std.testing.expectEqualStrings("org/root/main", ir.edges[0].from_node_id);
    try std.testing.expectEqualStrings("org/ou/prod-workloads", ir.edges[0].to_node_id);
    try std.testing.expectEqual(EdgeKind.REF_ATTR, ir.edges[0].edge_kind);
    try std.testing.expectEqualStrings("roots[0].id", ir.edges[0].ref_path);

    var states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer states.deinit(alloc);

    // Before upstream is known -> $unknown propagates.
    const unresolved = try resolveConfigRefs(alloc, ir.nodes[1].config_json, &states);
    defer alloc.free(unresolved);
    try std.testing.expect(containsUnknown(alloc, unresolved));

    // Once upstream state is populated -> resolves roots[0].id.
    try states.put(alloc, "org/root/main", "{\"roots\":[{\"id\":\"r-0001\"}]}");
    const resolved = try resolveConfigRefs(alloc, ir.nodes[1].config_json, &states);
    defer alloc.free(resolved);
    try std.testing.expect(!containsUnknown(alloc, resolved));
    try std.testing.expect(std.mem.indexOf(u8, resolved, "\"r-0001\"") != null);
}

test "resolve $concat interpolated refs and quoted map keys" {
    const alloc = std.testing.allocator;
    const ir_json =
        \\{
        \\  "ir_version": 1,
        \\  "nodes": [
        \\    {
        \\      "id": "aws_s3_bucket.app",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "type": "aws_s3_bucket",
        \\      "config": { "bucket": "demo-app" }
        \\    },
        \\    {
        \\      "id": "aws_s3_bucket_policy.app",
        \\      "account_id": "111122223333",
        \\      "region": "eu-north-1",
        \\      "type": "aws_s3_bucket_policy",
        \\      "config": {
        \\        "policy": {
        \\          "$concat": [
        \\            "{\"Resource\":\"",
        \\            { "$ref": "aws_s3_bucket.app", "attr": "arn" },
        \\            "/*\",\"Owner\":\"",
        \\            { "$ref": "aws_s3_bucket.app", "attr": "tags[\"Owner\"]" },
        \\            "\"}"
        \\          ]
        \\        }
        \\      }
        \\    }
        \\  ]
        \\}
    ;

    var ir = try parseGraphIR(alloc, ir_json);
    defer ir.deinit();

    // extractRefEdges traverses into $concat automatically.
    try std.testing.expectEqual(@as(usize, 2), ir.edges.len);

    var states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer states.deinit(alloc);

    const unresolved = try resolveConfigRefs(alloc, ir.nodes[1].config_json, &states);
    defer alloc.free(unresolved);
    try std.testing.expect(containsUnknown(alloc, unresolved));

    try states.put(alloc, "aws_s3_bucket.app", "{\"arn\":\"arn:aws:s3:::demo-app\",\"tags\":{\"Owner\":\"platform\"}}");
    const resolved = try resolveConfigRefs(alloc, ir.nodes[1].config_json, &states);
    defer alloc.free(resolved);
    try std.testing.expect(!containsUnknown(alloc, resolved));
    try std.testing.expect(std.mem.indexOf(u8, resolved, "arn:aws:s3:::demo-app/*") != null);
    try std.testing.expect(std.mem.indexOf(u8, resolved, "platform") != null);
}

