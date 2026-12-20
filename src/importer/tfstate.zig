const std = @import("std");
const Allocator = std.mem.Allocator;
const gs = @import("../store/graph_store.zig");
const ir_mod = @import("../ir/graph_ir.zig");

pub const ImportOptions = struct {
    account_id: []const u8 = "111122223333",
    default_region: []const u8 = "eu-north-1",
    provider_key: ?[]const u8 = null,
    /// Optional prefix prepended to derived node IDs (e.g. `"landing-zone/"`).
    node_id_prefix: []const u8 = "",
    /// Optional explicit mapping from Terraform address (e.g. `"aws_s3_bucket.logs"`) to Graph IR node_id.
    address_map: ?*const std.StringHashMapUnmanaged([]const u8) = null,
    now_sec: i64 = 0,
};

pub const ImportSummary = struct {
    files_imported: usize = 0,
    resources_imported: usize = 0,
    edges_created: usize = 0,
};

const ImportedEntry = struct {
    node_id: []const u8,
    tf_address: []const u8,
    resource_id_attr: ?[]const u8,
    attrs_val: std.json.Value,
    dependencies: [][]const u8,
};

/// Ingests one or more Terraform v4 `.tfstate` JSON payloads into the unified `GraphStore`,
/// preserving `private` base64 bytes, `identity` payloads, `schema_version`, intra-state
/// `dependencies`, and inferred cross-state attribute references.
pub fn importTfStates(
    alloc: Allocator,
    store: gs.GraphStore,
    state_json_blobs: []const []const u8,
    opts: ImportOptions,
) !ImportSummary {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    var summary = ImportSummary{};
    var entries: std.ArrayList(ImportedEntry) = .empty;
    var node_batch: std.ArrayList(gs.NodeRecord) = .empty;
    var addr_to_node: std.StringHashMapUnmanaged([]const u8) = .{};
    var id_attr_to_node: std.StringHashMapUnmanaged([]const u8) = .{};

    const provider_key = opts.provider_key orelse try std.fmt.allocPrint(a, "aws:{s}", .{opts.account_id});

    for (state_json_blobs) |blob| {
        const parsed = std.json.parseFromSlice(std.json.Value, a, blob, .{}) catch {
            return error.InvalidTfStateJson;
        };
        const root = switch (parsed.value) {
            .object => |o| o,
            else => return error.InvalidTfStateJson,
        };
        const ver = root.get("version") orelse return error.InvalidTfStateJson;
        if (ver != .integer or ver.integer != 4) return error.UnsupportedTfStateVersion;

        summary.files_imported += 1;

        const resources_val = root.get("resources") orelse continue;
        if (resources_val != .array) continue;

        for (resources_val.array.items) |res_val| {
            if (res_val != .object) continue;
            const robj = res_val.object;

            const mode = if (robj.get("mode")) |m| (if (m == .string) m.string else "managed") else "managed";
            const type_name = if (robj.get("type")) |t| (if (t == .string) t.string else continue) else continue;
            const res_name = if (robj.get("name")) |n| (if (n == .string) n.string else continue) else continue;
            const module_prefix = if (robj.get("module")) |m| (if (m == .string) m.string else "") else "";

            const instances_val = robj.get("instances") orelse continue;
            if (instances_val != .array) continue;

            for (instances_val.array.items) |inst_val| {
                if (inst_val != .object) continue;
                const iobj = inst_val.object;

                const tf_addr = try buildTfAddress(a, module_prefix, mode, type_name, res_name, iobj.get("index_key"));
                const node_id = if (opts.address_map) |am|
                    am.get(tf_addr) orelse try std.fmt.allocPrint(a, "{s}{s}", .{ opts.node_id_prefix, tf_addr })
                else
                    try std.fmt.allocPrint(a, "{s}{s}", .{ opts.node_id_prefix, tf_addr });

                const schema_ver: i64 = if (iobj.get("schema_version")) |sv| switch (sv) {
                    .integer => |n| n,
                    else => 0,
                } else 0;

                const attrs_val = iobj.get("attributes") orelse std.json.Value{ .object = .empty };
                const attrs_json = try ir_mod.stringifyValue(a, attrs_val);

                // Extract per-resource region from attributes if present (AWS provider v6).
                var region = opts.default_region;
                var id_attr: ?[]const u8 = null;
                if (attrs_val == .object) {
                    if (attrs_val.object.get("region")) |rv| {
                        if (rv == .string and rv.string.len > 0) region = rv.string;
                    }
                    if (attrs_val.object.get("id")) |iv| {
                        if (iv == .string and iv.string.len > 0) id_attr = iv.string;
                    }
                }

                const private_b64: ?[]const u8 = if (iobj.get("private")) |pv|
                    if (pv == .string and pv.string.len > 0) pv.string else null
                else
                    null;

                const identity_json: ?[]const u8 = if (iobj.get("identity")) |iv|
                    if (iv != .null) try ir_mod.stringifyValue(a, iv) else null
                else
                    null;

                // Collect declared dependencies.
                var deps: std.ArrayList([]const u8) = .empty;
                if (iobj.get("dependencies")) |dv| {
                    if (dv == .array) {
                        for (dv.array.items) |ditem| {
                            if (ditem == .string) try deps.append(a, ditem.string);
                        }
                    }
                }

                try node_batch.append(a, .{
                    .node_id = node_id,
                    .account_id = opts.account_id,
                    .region = region,
                    .provider_key = provider_key,
                    .type_name = type_name,
                    .schema_version = schema_ver,
                    .desired_config_json = null,
                    .live_state_json = attrs_json,
                    .private_state_blob = private_b64,
                    .identity_json = identity_json,
                    .status = .CLEAN,
                    .fencing_token = 0,
                    .last_observed_at = opts.now_sec,
                });

                try addr_to_node.put(a, tf_addr, node_id);
                if (id_attr) |ia| {
                    // Track non-trivial IDs for cross-state reference discovery.
                    if (ia.len >= 4) {
                        try id_attr_to_node.put(a, ia, node_id);
                    }
                }

                try entries.append(a, .{
                    .node_id = node_id,
                    .tf_address = tf_addr,
                    .resource_id_attr = id_attr,
                    .attrs_val = attrs_val,
                    .dependencies = try deps.toOwnedSlice(a),
                });
                summary.resources_imported += 1;
            }
        }
    }

    if (node_batch.items.len > 0) {
        try store.upsertNodesBatch(node_batch.items);
    }

    // Second pass: resolve both explicit intra-state dependencies and cross-state ID references into `edges`.
    var edge_targets: std.ArrayList([]const u8) = .empty;
    var all_edges: std.ArrayList(gs.EdgeRecord) = .empty;

    for (entries.items) |entry| {
        const before_len = all_edges.items.len;
        var seen_from: std.StringHashMapUnmanaged(void) = .{};

        for (entry.dependencies) |dep_addr| {
            const from_node = addr_to_node.get(dep_addr) orelse continue;
            if (std.mem.eql(u8, from_node, entry.node_id)) continue;
            if (seen_from.contains(from_node)) continue;
            try seen_from.put(a, from_node, {});
            try all_edges.append(a, .{
                .from_node_id = from_node,
                .to_node_id = entry.node_id,
                .edge_kind = "EXPLICIT",
                .ref_path = "",
            });
        }

        // Cross-state reference inference: inspect string attributes for IDs belonging to other imported nodes.
        if (entry.attrs_val == .object) {
            var ait = entry.attrs_val.object.iterator();
            while (ait.next()) |kv| {
                if (std.mem.eql(u8, kv.key_ptr.*, "id") or std.mem.eql(u8, kv.key_ptr.*, "arn")) continue;
                if (kv.value_ptr.* == .string) {
                    if (id_attr_to_node.get(kv.value_ptr.string)) |from_node| {
                        if (std.mem.eql(u8, from_node, entry.node_id)) continue;
                        if (seen_from.contains(from_node)) continue;
                        try seen_from.put(a, from_node, {});
                        try all_edges.append(a, .{
                            .from_node_id = from_node,
                            .to_node_id = entry.node_id,
                            .edge_kind = "REF_ATTR",
                            .ref_path = kv.key_ptr.*,
                        });
                    }
                }
            }
        }

        if (all_edges.items.len > before_len) {
            try edge_targets.append(a, entry.node_id);
        }
    }

    if (edge_targets.items.len > 0) {
        try store.replaceEdgesBatch(edge_targets.items, all_edges.items);
        summary.edges_created = all_edges.items.len;
    }

    return summary;
}

fn buildTfAddress(
    a: Allocator,
    module_prefix: []const u8,
    mode: []const u8,
    type_name: []const u8,
    res_name: []const u8,
    index_key: ?std.json.Value,
) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    if (module_prefix.len > 0) {
        try w.print("{s}.", .{module_prefix});
    }
    if (std.mem.eql(u8, mode, "data")) {
        try w.writeAll("data.");
    }
    try w.print("{s}.{s}", .{ type_name, res_name });
    if (index_key) |ik| {
        switch (ik) {
            .integer => |n| try w.print("[{d}]", .{n}),
            .string => |s| try w.print("[\"{s}\"]", .{s}),
            else => {},
        }
    }
    return try out.toOwnedSlice();
}

test "import multiple fragmented .tfstate files with private bytes, identity, and cross-state edges" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const state_vpc =
        \\{
        \\  "version": 4,
        \\  "resources": [
        \\    {
        \\      "mode": "managed",
        \\      "type": "aws_vpc",
        \\      "name": "main",
        \\      "instances": [
        \\        {
        \\          "schema_version": 1,
        \\          "attributes": { "id": "vpc-10-0-0-0-16", "cidr_block": "10.0.0.0/16", "region": "eu-north-1" },
        \\          "private": "eyJzY2hlbWFfdmVyc2lvbiI6IjEifQ==",
        \\          "identity": { "id": "vpc-10-0-0-0-16", "region": "eu-north-1" }
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;

    const state_subnet =
        \\{
        \\  "version": 4,
        \\  "resources": [
        \\    {
        \\      "mode": "managed",
        \\      "type": "aws_subnet",
        \\      "name": "app",
        \\      "instances": [
        \\        {
        \\          "schema_version": 1,
        \\          "attributes": { "id": "subnet-10-0-1-0-24", "vpc_id": "vpc-10-0-0-0-16", "cidr_block": "10.0.1.0/24", "region": "eu-north-1" },
        \\          "private": "eyJzY2hlbWFfdmVyc2lvbiI6IjEifQ=="
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;

    const res = try importTfStates(alloc, store, &.{ state_vpc, state_subnet }, .{
        .account_id = "111122223333",
        .now_sec = 2000,
    });
    try std.testing.expectEqual(@as(usize, 2), res.files_imported);
    try std.testing.expectEqual(@as(usize, 2), res.resources_imported);
    try std.testing.expectEqual(@as(usize, 1), res.edges_created);

    var vpc_node = (try store.getNode(alloc, "aws_vpc.main")).?;
    defer vpc_node.deinit(alloc);
    try std.testing.expectEqualStrings("eyJzY2hlbWFfdmVyc2lvbiI6IjEifQ==", vpc_node.private_state_blob.?);
    try std.testing.expect(vpc_node.identity_json != null);

    // Cross-state edge aws_vpc.main -> aws_subnet.app inferred via vpc_id!
    const sub = try store.computeSubgraph(alloc, &.{"aws_vpc.main"});
    defer {
        for (sub) |s| alloc.free(s);
        alloc.free(sub);
    }
    try std.testing.expectEqual(@as(usize, 2), sub.len);
}
