const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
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

fn updateField(hasher: *std.crypto.hash.sha2.Sha256, s: []const u8) void {
    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, s.len, .big);
    hasher.update(&len_buf);
    hasher.update(s);
}

fn updateOptField(hasher: *std.crypto.hash.sha2.Sha256, opt: ?[]const u8) void {
    if (opt) |s| {
        hasher.update(&[_]u8{1});
        updateField(hasher, s);
    } else {
        hasher.update(&[_]u8{0});
    }
}

fn updateInt(hasher: *std.crypto.hash.sha2.Sha256, v: i64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(i64, &buf, v, .big);
    hasher.update(&buf);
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
            const c3 = std.mem.order(u8, a.edge_kind, b.edge_kind);
            if (c3 != .eq) return c3 == .lt;
            return std.mem.order(u8, a.ref_path, b.ref_path) == .lt;
        }
    }.lt);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("substate-store-v2\n");
    for (n_ptrs) |n| {
        updateField(&hasher, n.node_id);
        updateField(&hasher, n.account_id);
        updateField(&hasher, n.region);
        updateField(&hasher, n.provider_key);
        updateField(&hasher, n.type_name);
        updateInt(&hasher, n.schema_version);
        updateField(&hasher, n.status.toString());
        updateInt(&hasher, n.fencing_token);
        updateOptField(&hasher, n.desired_config_json);
        updateOptField(&hasher, n.live_state_json);
        updateOptField(&hasher, n.private_state_blob);
        updateOptField(&hasher, n.identity_json);
    }
    hasher.update("---EDGES---\n");
    for (e_ptrs) |e| {
        updateField(&hasher, e.from_node_id);
        updateField(&hasher, e.to_node_id);
        updateField(&hasher, e.edge_kind);
        updateField(&hasher, e.ref_path);
    }
    var raw: [32]u8 = undefined;
    hasher.final(&raw);
    return std.fmt.bytesToHex(raw, .lower);
}

fn nowUnixSeconds(io: Io) i64 {
    return @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, 1_000_000_000));
}

/// Copies all nodes and edges from `src` to an empty `dst` in atomic batches (e.g., SQLite -> Postgres),
/// refusing to migrate while active leases or IN_FLIGHT mutations exist in `src`, and verifies
/// complete SHA-256 parity across all node state, private bytes, identity, schema version, and fencing tokens.
pub fn migrateStore(alloc: Allocator, io: Io, src: gs.GraphStore, dst: gs.GraphStore) !MigrateReport {
    var rep = MigrateReport{};

    const now = nowUnixSeconds(io);
    if (try src.hasActiveLeases(now)) return error.ActiveOperationsInProgress;

    const dst_nodes = try dst.listNodes(alloc);
    defer {
        for (dst_nodes) |*n| n.deinit(alloc);
        alloc.free(dst_nodes);
    }
    const dst_edges = try dst.listEdges(alloc);
    defer {
        for (dst_edges) |*e| e.deinit(alloc);
        alloc.free(dst_edges);
    }
    if (dst_nodes.len > 0 or dst_edges.len > 0) return error.DestinationNotEmpty;

    const nodes = try src.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }
    for (nodes) |n| {
        if (n.status == .IN_FLIGHT) return error.ActiveOperationsInProgress;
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

/// Compares all nodes (including private_state_blob, identity_json, schema_version, provider_key,
/// and fencing_token) and edges between `src` and `dst` via deterministic SHA-256 digests.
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
                std.mem.eql(u8, sn.provider_key, dn.provider_key) and
                std.mem.eql(u8, sn.type_name, dn.type_name) and
                sn.schema_version == dn.schema_version and
                sn.status == dn.status and
                sn.fencing_token == dn.fencing_token and
                optEql(sn.desired_config_json, dn.desired_config_json) and
                optEql(sn.live_state_json, dn.live_state_json) and
                optEql(sn.private_state_blob, dn.private_state_blob) and
                optEql(sn.identity_json, dn.identity_json);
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

test "migrateStore copies all node fields/edges and verifies bit-for-bit SHA-256 parity" {
    const sqlite_mod = @import("sqlite.zig");
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const src_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const src = src_s.graphStore();
    defer src.deinit();
    const dst_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const dst = dst_s.graphStore();
    defer dst.deinit();

    try src.upsertNode(.{
        .node_id = "org/vpc",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:1",
        .type_name = "aws_vpc",
        .schema_version = 2,
        .desired_config_json = "{\"cidr\":\"10.0.0.0/16\"}",
        .live_state_json = "{\"id\":\"vpc-1\"}",
        .private_state_blob = "eyJzZWNyZXQiOnRydWV9",
        .identity_json = "{\"arn\":\"arn:aws:ec2:eu-north-1:111122223333:vpc/vpc-1\"}",
        .fencing_token = 7,
    });
    try src.upsertNode(.{
        .node_id = "org/sub",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:1",
        .type_name = "aws_subnet",
        .schema_version = 1,
        .desired_config_json = "{\"cidr\":\"10.0.1.0/24\"}",
        .live_state_json = "{\"id\":\"sub-1\"}",
        .fencing_token = 5,
    });
    try src.replaceEdgesForNode("org/sub", &.{.{ .from_node_id = "org/vpc", .to_node_id = "org/sub", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" }});

    const rep = try migrateStore(alloc, io, src, dst);
    try std.testing.expectEqual(@as(usize, 2), rep.nodes_copied);
    try std.testing.expectEqual(@as(usize, 1), rep.edges_copied);
    try std.testing.expect(rep.parity.in_sync);

    // Migrating into a non-empty destination must fail cleanly.
    try std.testing.expectError(error.DestinationNotEmpty, migrateStore(alloc, io, src, dst));
}
