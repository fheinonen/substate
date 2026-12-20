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
            const provider_raw = if (robj.get("provider")) |p| (if (p == .string) p.string else "") else "";
            const provider_key = opts.provider_key orelse try deriveProviderKeyFromTfState(a, provider_raw, type_name, opts.account_id);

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

// ==================== R-12: Rollback / Escape Hatch (`export-tfstate`) ====================

pub const ExportOptions = struct {
    /// Optional account ID filter (null = export all accounts).
    account_id: ?[]const u8 = null,
    /// Optional node ID prefix filter (stripped from exported Terraform addresses).
    node_id_prefix: []const u8 = "",
    terraform_version: []const u8 = "1.12.0",
    serial: u64 = 1,
    lineage: []const u8 = "substate-export-lineage",
    /// Optional explicit provider address override for all exported resources; when null,
    /// derived automatically per-resource from `provider_key` / `type_name`.
    provider_addr: ?[]const u8 = null,
};

fn deriveProviderKeyFromTfState(
    a: Allocator,
    provider_raw: []const u8,
    type_name: []const u8,
    account_id: []const u8,
) ![]const u8 {
    // Parse strings like:
    //   provider["registry.opentofu.org/hashicorp/aws"]
    //   provider["registry.terraform.io/hashicorp/aws"].west
    //   module.net.provider["registry.opentofu.org/cloudflare/cloudflare"]
    if (std.mem.indexOf(u8, provider_raw, "provider[\"")) |pidx| {
        const start = pidx + "provider[\"".len;
        if (std.mem.indexOf(u8, provider_raw[start..], "\"]")) |rel_end| {
            const addr = provider_raw[start .. start + rel_end];
            const after = provider_raw[start + rel_end + 2 ..];
            var ptype = addr;
            if (std.mem.lastIndexOfScalar(u8, addr, '/')) |sl| {
                ptype = addr[sl + 1 ..];
            }
            if (ptype.len > 0) {
                if (after.len > 1 and after[0] == '.') {
                    return try std.fmt.allocPrint(a, "{s}.{s}:{s}", .{ ptype, after[1..], account_id });
                }
                return try std.fmt.allocPrint(a, "{s}:{s}", .{ ptype, account_id });
            }
        }
    }
    const pfx = if (std.mem.indexOfScalar(u8, type_name, '_')) |u| type_name[0..u] else type_name;
    return try std.fmt.allocPrint(a, "{s}:{s}", .{ pfx, account_id });
}

fn defaultNamespaceForProvider(local_name: []const u8) []const u8 {
    if (std.mem.eql(u8, local_name, "cloudflare")) return "cloudflare";
    if (std.mem.eql(u8, local_name, "github")) return "integrations";
    if (std.mem.eql(u8, local_name, "datadog")) return "DataDog";
    if (std.mem.eql(u8, local_name, "digitalocean")) return "digitalocean";
    if (std.mem.eql(u8, local_name, "grafana")) return "grafana";
    if (std.mem.eql(u8, local_name, "tailscale")) return "tailscale";
    if (std.mem.eql(u8, local_name, "linode")) return "linode";
    if (std.mem.eql(u8, local_name, "mongodbatlas")) return "mongodb";
    return "hashicorp";
}

fn deriveProviderAddrForExport(a: Allocator, provider_key: []const u8, type_name: []const u8) ![]const u8 {
    const prov_ref = if (std.mem.indexOfScalar(u8, provider_key, ':')) |colon|
        provider_key[0..colon]
    else
        provider_key;

    var local_name = prov_ref;
    var alias: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, prov_ref, '.')) |dot| {
        local_name = prov_ref[0..dot];
        if (dot + 1 < prov_ref.len) alias = prov_ref[dot + 1 ..];
    }
    if (local_name.len == 0) {
        local_name = if (std.mem.indexOfScalar(u8, type_name, '_')) |u| type_name[0..u] else type_name;
    }
    const ns = defaultNamespaceForProvider(local_name);
    if (alias) |al| {
        return try std.fmt.allocPrint(a, "provider[\"registry.opentofu.org/{s}/{s}\"].{s}", .{ ns, local_name, al });
    }
    return try std.fmt.allocPrint(a, "provider[\"registry.opentofu.org/{s}/{s}\"]", .{ ns, local_name });
}

pub const ExportResult = struct {
    json: []u8,
    resources_exported: usize = 0,

    pub fn deinit(self: *ExportResult, alloc: Allocator) void {
        alloc.free(self.json);
    }
};

const ParsedTfAddr = struct {
    module_prefix: []const u8,
    mode: []const u8,
    res_name: []const u8,
    index_key_int: ?i64 = null,
    index_key_str: ?[]const u8 = null,
    canonical_addr: []const u8,
};

fn parseOrDeriveTfAddr(a: Allocator, raw_node_id: []const u8, type_name: []const u8, strip_prefix: []const u8) !ParsedTfAddr {
    const stripped = if (strip_prefix.len > 0 and std.mem.startsWith(u8, raw_node_id, strip_prefix))
        raw_node_id[strip_prefix.len..]
    else
        raw_node_id;

    // Detect `<optional module.><optional data.><type_name>.<res_name>[optional index]`.
    const needle = try std.fmt.allocPrint(a, "{s}.", .{type_name});
    if (std.mem.indexOf(u8, stripped, needle)) |idx| {
        const before = stripped[0..idx];
        const after = stripped[idx + needle.len ..];

        var mode: []const u8 = "managed";
        var module_prefix: []const u8 = "";
        if (std.mem.endsWith(u8, before, "data.")) {
            mode = "data";
            const mod_raw = before[0 .. before.len - "data.".len];
            module_prefix = std.mem.trimEnd(u8, mod_raw, ".");
        } else {
            module_prefix = std.mem.trimEnd(u8, before, ".");
        }

        var res_name = after;
        var index_int: ?i64 = null;
        var index_str: ?[]const u8 = null;
        if (std.mem.indexOfScalar(u8, after, '[')) |lb| {
            if (std.mem.endsWith(u8, after, "]") and lb + 1 < after.len - 1) {
                res_name = after[0..lb];
                const inside = after[lb + 1 .. after.len - 1];
                if (inside.len >= 2 and inside[0] == '"' and inside[inside.len - 1] == '"') {
                    index_str = inside[1 .. inside.len - 1];
                } else if (std.fmt.parseInt(i64, inside, 10)) |iv| {
                    index_int = iv;
                } else |_| {}
            }
        }
        if (res_name.len > 0) {
            return .{
                .module_prefix = module_prefix,
                .mode = mode,
                .res_name = res_name,
                .index_key_int = index_int,
                .index_key_str = index_str,
                .canonical_addr = stripped,
            };
        }
    }

    // Fallback for hierarchical substate node IDs (e.g. `net/vpc` -> `net_vpc`).
    const sanitized = try a.alloc(u8, stripped.len);
    for (stripped, 0..) |ch, i| {
        sanitized[i] = if (std.ascii.isAlphanumeric(ch) or ch == '_') ch else '_';
    }
    const res_name = if (sanitized.len > 0) sanitized else "resource";
    const canonical = try std.fmt.allocPrint(a, "{s}.{s}", .{ type_name, res_name });
    return .{
        .module_prefix = "",
        .mode = "managed",
        .res_name = res_name,
        .canonical_addr = canonical,
    };
}

/// Exports tracked GraphStore nodes with live state into a valid Terraform v4 `.tfstate` JSON
/// document, preserving `schema_version`, `attributes`, `private` bytes, `identity`, and
/// dependency edges (`R-12` rollback / escape hatch).
pub fn exportTfState(alloc: Allocator, store: gs.GraphStore, opts: ExportOptions) !ExportResult {
    const all_nodes = try store.listNodes(alloc);
    defer {
        for (all_nodes) |*n| n.deinit(alloc);
        alloc.free(all_nodes);
    }
    const all_edges = try store.listEdges(alloc);
    defer {
        for (all_edges) |*e| e.deinit(alloc);
        alloc.free(all_edges);
    }

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    // Filter to exportable nodes with live state and sort deterministically by node_id.
    var selected: std.ArrayList(*const gs.NodeRecord) = .empty;
    for (all_nodes) |*n| {
        if (n.live_state_json == null) continue;
        if (opts.account_id) |acc| {
            if (!std.mem.eql(u8, n.account_id, acc)) continue;
        }
        if (opts.node_id_prefix.len > 0 and !std.mem.startsWith(u8, n.node_id, opts.node_id_prefix)) continue;
        try selected.append(a, n);
    }
    std.mem.sort(*const gs.NodeRecord, selected.items, {}, struct {
        fn lt(_: void, x: *const gs.NodeRecord, y: *const gs.NodeRecord) bool {
            return std.mem.order(u8, x.node_id, y.node_id) == .lt;
        }
    }.lt);

    // Pre-compute Terraform addresses for all selected nodes so dependency edges map cleanly.
    var node_to_addr: std.StringHashMapUnmanaged(ParsedTfAddr) = .empty;
    for (selected.items) |n| {
        const parsed_addr = try parseOrDeriveTfAddr(a, n.node_id, n.type_name, opts.node_id_prefix);
        try node_to_addr.put(a, n.node_id, parsed_addr);
    }

    // Build incoming dependency adjacency list: to_node_id -> []canonical_addr.
    var deps_by_node: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .empty;
    for (all_edges) |e| {
        const from_addr = node_to_addr.get(e.from_node_id) orelse continue;
        if (!node_to_addr.contains(e.to_node_id)) continue;
        const gop = try deps_by_node.getOrPut(a, e.to_node_id);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        var dup = false;
        for (gop.value_ptr.items) |existing| {
            if (std.mem.eql(u8, existing, from_addr.canonical_addr)) {
                dup = true;
                break;
            }
        }
        if (!dup) try gop.value_ptr.append(a, from_addr.canonical_addr);
    }

    var out: std.Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\n  \"version\": 4,\n  \"terraform_version\": ");
    try std.json.Stringify.value(opts.terraform_version, .{}, w);
    try w.print(",\n  \"serial\": {d},\n  \"lineage\": ", .{opts.serial});
    try std.json.Stringify.value(opts.lineage, .{}, w);
    try w.writeAll(",\n  \"outputs\": {},\n  \"resources\": [");

    for (selected.items, 0..) |n, idx| {
        const addr = node_to_addr.get(n.node_id).?;
        const prov_addr = opts.provider_addr orelse try deriveProviderAddrForExport(a, n.provider_key, n.type_name);
        if (idx > 0) try w.writeByte(',');
        try w.writeAll("\n    {\n");
        if (addr.module_prefix.len > 0) {
            try w.writeAll("      \"module\": ");
            try std.json.Stringify.value(addr.module_prefix, .{}, w);
            try w.writeAll(",\n");
        }
        try w.writeAll("      \"mode\": ");
        try std.json.Stringify.value(addr.mode, .{}, w);
        try w.writeAll(",\n      \"type\": ");
        try std.json.Stringify.value(n.type_name, .{}, w);
        try w.writeAll(",\n      \"name\": ");
        try std.json.Stringify.value(addr.res_name, .{}, w);
        try w.writeAll(",\n      \"provider\": ");
        try std.json.Stringify.value(prov_addr, .{}, w);
        try w.writeAll(",\n      \"instances\": [\n        {\n");
        if (addr.index_key_int) |ik| {
            try w.print("          \"index_key\": {d},\n", .{ik});
        } else if (addr.index_key_str) |sk| {
            try w.writeAll("          \"index_key\": ");
            try std.json.Stringify.value(sk, .{}, w);
            try w.writeAll(",\n");
        }
        try w.print("          \"schema_version\": {d},\n", .{n.schema_version});
        try w.writeAll("          \"attributes\": ");
        try w.writeAll(n.live_state_json.?);
        if (n.private_state_blob) |priv| {
            try w.writeAll(",\n          \"private\": ");
            try std.json.Stringify.value(priv, .{}, w);
        }
        if (n.identity_json) |ident| {
            try w.writeAll(",\n          \"identity\": ");
            try w.writeAll(ident);
        }
        if (deps_by_node.getPtr(n.node_id)) |dep_list| {
            if (dep_list.items.len > 0) {
                std.mem.sort([]const u8, dep_list.items, {}, struct {
                    fn lt(_: void, x: []const u8, y: []const u8) bool {
                        return std.mem.order(u8, x, y) == .lt;
                    }
                }.lt);
                try w.writeAll(",\n          \"dependencies\": [");
                for (dep_list.items, 0..) |d, di| {
                    if (di > 0) try w.writeAll(", ");
                    try std.json.Stringify.value(d, .{}, w);
                }
                try w.writeByte(']');
            }
        }
        try w.writeAll("\n        }\n      ]\n    }");
    }

    if (selected.items.len > 0) try w.writeByte('\n');
    try w.writeAll("  ]\n}\n");

    return .{
        .json = try out.toOwnedSlice(),
        .resources_exported = selected.items.len,
    };
}

test "exportTfState round-trips live state, private bytes, identity, and edges through importTfStates" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const src_sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const src = src_sqlite.graphStore();
    defer src.deinit();

    try src.upsertNode(.{
        .node_id = "aws_vpc.main",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_vpc",
        .schema_version = 1,
        .live_state_json = "{\"id\":\"vpc-999\",\"cidr_block\":\"10.0.0.0/16\",\"region\":\"eu-north-1\"}",
        .private_state_blob = "eyJzY2hlbWFfdmVyc2lvbiI6IjEifQ==",
        .identity_json = "{\"id\":\"vpc-999\",\"region\":\"eu-north-1\"}",
        .status = .CLEAN,
    });
    try src.upsertNode(.{
        .node_id = "aws_subnet.app[0]",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_subnet",
        .schema_version = 1,
        .live_state_json = "{\"id\":\"subnet-999\",\"vpc_id\":\"vpc-999\",\"cidr_block\":\"10.0.1.0/24\",\"region\":\"eu-north-1\"}",
        .status = .CLEAN,
    });
    // Node without live state should not be exported.
    try src.upsertNode(.{
        .node_id = "aws_s3_bucket.uncreated",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = null,
    });
    try src.replaceEdgesForNode("aws_subnet.app[0]", &.{.{
        .from_node_id = "aws_vpc.main",
        .to_node_id = "aws_subnet.app[0]",
        .edge_kind = "REF_ATTR",
        .ref_path = "vpc_id",
    }});

    var exported = try exportTfState(alloc, src, .{ .account_id = "111122223333" });
    defer exported.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), exported.resources_exported);

    // Re-import exported .tfstate into a fresh store and verify full parity.
    const dst_sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const dst = dst_sqlite.graphStore();
    defer dst.deinit();

    const imp = try importTfStates(alloc, dst, &.{exported.json}, .{
        .account_id = "111122223333",
        .now_sec = 5000,
    });
    try std.testing.expectEqual(@as(usize, 2), imp.resources_imported);
    try std.testing.expectEqual(@as(usize, 1), imp.edges_created);

    var vpc = (try dst.getNode(alloc, "aws_vpc.main")).?;
    defer vpc.deinit(alloc);
    try std.testing.expectEqualStrings("eyJzY2hlbWFfdmVyc2lvbiI6IjEifQ==", vpc.private_state_blob.?);
    try std.testing.expect(vpc.identity_json != null);
    try std.testing.expect(ir_mod.jsonEqual(alloc, "{\"id\":\"vpc-999\",\"cidr_block\":\"10.0.0.0/16\",\"region\":\"eu-north-1\"}", vpc.live_state_json.?));

    const sub = try dst.computeSubgraph(alloc, &.{"aws_vpc.main"});
    defer {
        for (sub) |s| alloc.free(s);
        alloc.free(sub);
    }
    try std.testing.expectEqual(@as(usize, 2), sub.len);
}

test "multi-provider importTfStates and exportTfState preserve provider keys and aliases" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const multi_state =
        \\{
        \\  "version": 4,
        \\  "resources": [
        \\    {
        \\      "mode": "managed",
        \\      "type": "aws_vpc",
        \\      "name": "west",
        \\      "provider": "provider[\"registry.opentofu.org/hashicorp/aws\"].west",
        \\      "instances": [
        \\        { "schema_version": 1, "attributes": { "id": "vpc-west-1", "region": "us-west-2" } }
        \\      ]
        \\    },
        \\    {
        \\      "mode": "managed",
        \\      "type": "cloudflare_record",
        \\      "name": "app",
        \\      "provider": "provider[\"registry.opentofu.org/cloudflare/cloudflare\"]",
        \\      "instances": [
        \\        { "schema_version": 0, "attributes": { "id": "rec-12345", "content": "vpc-west-1" } }
        \\      ]
        \\    },
        \\    {
        \\      "mode": "managed",
        \\      "type": "random_id",
        \\      "name": "tok",
        \\      "provider": "provider[\"registry.terraform.io/hashicorp/random\"]",
        \\      "instances": [
        \\        { "schema_version": 0, "attributes": { "id": "abcd1234", "hex": "abcd1234" } }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;

    const imp = try importTfStates(alloc, store, &.{multi_state}, .{ .account_id = "111122223333" });
    try std.testing.expectEqual(@as(usize, 3), imp.resources_imported);

    var n_west = (try store.getNode(alloc, "aws_vpc.west")).?;
    defer n_west.deinit(alloc);
    try std.testing.expectEqualStrings("aws.west:111122223333", n_west.provider_key);

    var n_cf = (try store.getNode(alloc, "cloudflare_record.app")).?;
    defer n_cf.deinit(alloc);
    try std.testing.expectEqualStrings("cloudflare:111122223333", n_cf.provider_key);

    var n_rnd = (try store.getNode(alloc, "random_id.tok")).?;
    defer n_rnd.deinit(alloc);
    try std.testing.expectEqualStrings("random:111122223333", n_rnd.provider_key);

    var exported = try exportTfState(alloc, store, .{ .account_id = "111122223333" });
    defer exported.deinit(alloc);
    try std.testing.expect(std.mem.indexOf(u8, exported.json, "registry.opentofu.org/hashicorp/aws\\\"].west") != null);
    try std.testing.expect(std.mem.indexOf(u8, exported.json, "registry.opentofu.org/cloudflare/cloudflare") != null);
    try std.testing.expect(std.mem.indexOf(u8, exported.json, "registry.opentofu.org/hashicorp/random") != null);
}

