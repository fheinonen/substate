const std = @import("std");
const Allocator = std.mem.Allocator;
const gs = @import("graph_store.zig");

pub const MigrateReport = struct {
    nodes_copied: usize = 0,
    edges_copied: usize = 0,
    parity: ParityReport = .{},
};

pub const ParityReport = struct {
    src_nodes: usize = 0,
    dst_nodes: usize = 0,
    src_edges: usize = 0,
    dst_edges: usize = 0,
    missing_in_dst: usize = 0,
    extra_in_dst: usize = 0,
    mismatched_nodes: usize = 0,
    src_sha256: [64]u8 = undefined,
    dst_sha256: [64]u8 = undefined,
    in_sync: bool = false,
};

fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return std.mem.eql(u8, a.?, b.?);
}

fn hashStoreSnapshot(alloc: Allocator, nodes: []const gs.NodeRecord, edges: []const gs.EdgeRecord) ![64]u8 {
    const n_ptrs = try alloc.alloc(*const gs.NodeRecord, nodes.len);
    defer alloc.free(n_ptrs);
    for (nodes, 0..) |*n, idx| n_ptrs[idx] = n;
    std.mem.sort(*const gs.NodeRecord, n_ptrs, {}, struct {
        fn lt(_: void, a: *const gs.NodeRecord, b: *const gs.NodeRecord) bool {
            return std.mem.order(u8, a.node_id, b.node_id) == .lt;
        }
    }.lt);

    const e_ptrs = try alloc.alloc(*const gs.EdgeRecord, edges.len);
    defer alloc.free(e_ptrs);
    for (edges, 0..) |*e, idx| e_ptrs[idx] = e;
    std.mem.sort(*const gs.EdgeRecord, e_ptrs, {}, struct {
        fn lt(_: void, a: *const gs.EdgeRecord, b: *const gs.EdgeRecord) bool {
            const c1 = std.mem.order(u8, a.from_node_id, b.from_node_id);
            if (c1 != .eq) return c1 == .lt;
            const c2 = std.mem.order(u8, a.to_node_id, b.to_node_id);
            if (c2 != .eq) return c2 == .lt;
            return std.mem.order(u8, a.ref_path, b.ref_path) == .lt;
        }
    }.lt);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("substate-store-v1\n");
    for (n_ptrs) |n| {
        hasher.update(n.node_id);
        hasher.update("|");
        hasher.update(n.account_id);
        hasher.update("|");
        hasher.update(n.region);
        hasher.update("|");
        hasher.update(n.type_name);
        hasher.update("|");
        hasher.update(n.status.toString());
        hasher.update("|");
        if (n.desired_config_json) |s| hasher.update(s);
        hasher.update("|");
        if (n.live_state_json) |s| hasher.update(s);
        hasher.update("\n");
    }
    hasher.update("---EDGES---\n");
    for (e_ptrs) |e| {
        hasher.update(e.from_node_id);
        hasher.update("->");
        hasher.update(e.to_node_id);
        hasher.update("|");
        hasher.update(e.edge_kind);
        hasher.update("|");
        hasher.update(e.ref_path);
        hasher.update("\n");
    }
    var raw: [32]u8 = undefined;
    hasher.final(&raw);
    return std.fmt.bytesToHex(raw, .lower);
}

/// Copies all nodes and edges from `src` to `dst` in atomic batches (e.g., SQLite -> Postgres),
/// then immediately verifies bit-for-bit SHA-256 parity before returning.
pub fn migrateStore(alloc: Allocator, src: gs.GraphStore, dst: gs.GraphStore) !MigrateReport {
    var rep = MigrateReport{};

    const nodes = try src.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }
    const chunk_size: usize = 500;
    var i: usize = 0;
    while (i < nodes.len) : (i += chunk_size) {
        const end = @min(i + chunk_size, nodes.len);
        try dst.upsertNodesBatch(nodes[i..end]);
    }
    rep.nodes_copied = nodes.len;

    const edges = try src.listEdges(alloc);
    defer {
        for (edges) |*e| e.deinit(alloc);
        alloc.free(edges);
    }
    if (edges.len > 0) {
        var to_set: std.StringHashMapUnmanaged(void) = .{};
        defer to_set.deinit(alloc);
        var to_ids: std.ArrayList([]const u8) = .empty;
        defer to_ids.deinit(alloc);
        for (edges) |e| {
            const gop = try to_set.getOrPut(alloc, e.to_node_id);
            if (!gop.found_existing) try to_ids.append(alloc, e.to_node_id);
        }
        try dst.replaceEdgesBatch(to_ids.items, edges);
        rep.edges_copied = edges.len;
    }

    rep.parity = try verifyStoreParity(alloc, src, dst);
    if (!rep.parity.in_sync) return error.StoreParityMismatch;
    return rep;
}

/// Compares all nodes and edges between `src` and `dst` via deterministic SHA-256 digests.
pub fn verifyStoreParity(alloc: Allocator, src: gs.GraphStore, dst: gs.GraphStore) !ParityReport {
    const src_nodes = try src.listNodes(alloc);
    defer {
        for (src_nodes) |*n| n.deinit(alloc);
        alloc.free(src_nodes);
    }
    const dst_nodes = try dst.listNodes(alloc);
    defer {
        for (dst_nodes) |*n| n.deinit(alloc);
        alloc.free(dst_nodes);
    }
    const src_edges = try src.listEdges(alloc);
    defer {
        for (src_edges) |*e| e.deinit(alloc);
        alloc.free(src_edges);
    }
    const dst_edges = try dst.listEdges(alloc);
    defer {
        for (dst_edges) |*e| e.deinit(alloc);
        alloc.free(dst_edges);
    }

    var dst_map: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer dst_map.deinit(alloc);
    for (dst_nodes) |*n| try dst_map.put(alloc, n.node_id, n);

    var src_map: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer src_map.deinit(alloc);
    for (src_nodes) |*n| try src_map.put(alloc, n.node_id, n);

    var rep = ParityReport{
        .src_nodes = src_nodes.len,
        .dst_nodes = dst_nodes.len,
        .src_edges = src_edges.len,
        .dst_edges = dst_edges.len,
        .src_sha256 = try hashStoreSnapshot(alloc, src_nodes, src_edges),
        .dst_sha256 = try hashStoreSnapshot(alloc, dst_nodes, dst_edges),
    };

    for (src_nodes) |sn| {
        if (dst_map.get(sn.node_id)) |dn| {
            const eq = std.mem.eql(u8, sn.account_id, dn.account_id) and
                std.mem.eql(u8, sn.region, dn.region) and
                std.mem.eql(u8, sn.type_name, dn.type_name) and
                sn.status == dn.status and
                optEql(sn.desired_config_json, dn.desired_config_json) and
                optEql(sn.live_state_json, dn.live_state_json);
            if (!eq) rep.mismatched_nodes += 1;
        } else {
            rep.missing_in_dst += 1;
        }
    }
    for (dst_nodes) |dn| {
        if (!src_map.contains(dn.node_id)) rep.extra_in_dst += 1;
    }

    rep.in_sync = rep.missing_in_dst == 0 and
        rep.extra_in_dst == 0 and
        rep.mismatched_nodes == 0 and
        std.mem.eql(u8, &rep.src_sha256, &rep.dst_sha256);
    return rep;
}

test "migrateStore copies nodes/edges and verifies bit-for-bit SHA-256 parity" {
    const sqlite_mod = @import("sqlite.zig");
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const src_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const src = src_s.graphStore();
    defer src.deinit();
    const dst_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const dst = dst_s.graphStore();
    defer dst.deinit();

    try src.upsertNode(.{ .node_id = "org/vpc", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_vpc", .desired_config_json = "{\"cidr\":\"10.0.0.0/16\"}", .live_state_json = "{\"id\":\"vpc-1\"}" });
    try src.upsertNode(.{ .node_id = "org/sub", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_subnet", .desired_config_json = "{\"cidr\":\"10.0.1.0/24\"}", .live_state_json = "{\"id\":\"sub-1\"}" });
    try src.replaceEdgesForNode("org/sub", &.{.{ .from_node_id = "org/vpc", .to_node_id = "org/sub", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" }});

    const rep = try migrateStore(alloc, src, dst);
    try std.testing.expectEqual(@as(usize, 2), rep.nodes_copied);
    try std.testing.expectEqual(@as(usize, 1), rep.edges_copied);
    try std.testing.expect(rep.parity.in_sync);
}
