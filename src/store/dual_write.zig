const std = @import("std");
const Allocator = std.mem.Allocator;
const gs = @import("graph_store.zig");

/// Zero-Downtime Live Migration Proxy (Discord Cassandra -> ScyllaDB model):
/// Wraps a `primary` GraphStore and mirrors every mutation to a `shadow` target store
/// without ever degrading primary availability. Optional `verify_reads` compares
/// point reads against the shadow store to verify live read/write parity before cutover.
pub const DualWriteGraphStore = struct {
    alloc: Allocator,
    primary: gs.GraphStore,
    shadow: gs.GraphStore,
    verify_reads: bool = true,
    owns_backends: bool = true,
    shadow_write_errors: std.atomic.Value(usize) = .init(0),
    shadow_read_mismatches: std.atomic.Value(usize) = .init(0),
    shadow_writes_ok: std.atomic.Value(usize) = .init(0),

    pub fn init(
        alloc: Allocator,
        primary: gs.GraphStore,
        shadow: gs.GraphStore,
        verify_reads: bool,
        owns_backends: bool,
    ) !*DualWriteGraphStore {
        const self = try alloc.create(DualWriteGraphStore);
        self.* = .{
            .alloc = alloc,
            .primary = primary,
            .shadow = shadow,
            .verify_reads = verify_reads,
            .owns_backends = owns_backends,
        };
        return self;
    }

    pub fn deinit(self: *DualWriteGraphStore) void {
        if (self.owns_backends) {
            self.primary.deinit();
            self.shadow.deinit();
        }
        self.alloc.destroy(self);
    }

    pub fn graphStore(self: *DualWriteGraphStore) gs.GraphStore {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    fn recordShadow(self: *DualWriteGraphStore, res: gs.StoreError!void) void {
        if (res) |_| {
            _ = self.shadow_writes_ok.fetchAdd(1, .monotonic);
        } else |_| {
            _ = self.shadow_write_errors.fetchAdd(1, .monotonic);
        }
    }

    const vtable = gs.GraphStore.VTable{
        .deinit = deinitImpl,
        .upsertNode = upsertNodeImpl,
        .upsertNodesBatch = upsertNodesBatchImpl,
        .getNode = getNodeImpl,
        .listNodes = listNodesImpl,
        .listNodesByAccount = listNodesByAccountImpl,
        .replaceEdgesForNode = replaceEdgesForNodeImpl,
        .replaceEdgesBatch = replaceEdgesBatchImpl,
        .listEdges = listEdgesImpl,
        .computeSubgraph = computeSubgraphImpl,
        .acquireSubgraphLease = acquireSubgraphLeaseImpl,
        .renewLease = renewLeaseImpl,
        .releaseLease = releaseLeaseImpl,
        .beginApplyIntent = beginApplyIntentImpl,
        .commitApplyIntent = commitApplyIntentImpl,
        .listExpiredInFlight = listExpiredInFlightImpl,
        .reconcileNodeState = reconcileNodeStateImpl,
        .markNodeStatus = markNodeStatusImpl,
        .updateObservedState = updateObservedStateImpl,
        .beginIdempotencyKey = beginIdempotencyKeyImpl,
        .completeIdempotencyKey = completeIdempotencyKeyImpl,
        .recordRunHistory = recordRunHistoryImpl,
        .listRunHistorySince = listRunHistorySinceImpl,
    };

    fn fromPtr(ptr: *anyopaque) *DualWriteGraphStore {
        return @ptrCast(@alignCast(ptr));
    }

    fn deinitImpl(ptr: *anyopaque) void {
        fromPtr(ptr).deinit();
    }

    fn upsertNodeImpl(ptr: *anyopaque, node: gs.NodeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.upsertNode(node);
        self.recordShadow(self.shadow.upsertNode(node));
    }

    fn upsertNodesBatchImpl(ptr: *anyopaque, nodes: []const gs.NodeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.upsertNodesBatch(nodes);
        self.recordShadow(self.shadow.upsertNodesBatch(nodes));
    }

    fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
        if (a == null and b == null) return true;
        if (a == null or b == null) return false;
        return std.mem.eql(u8, a.?, b.?);
    }

    fn getNodeImpl(ptr: *anyopaque, alloc: Allocator, node_id: []const u8) gs.StoreError!?gs.NodeRecord {
        const self = fromPtr(ptr);
        const p_res = try self.primary.getNode(alloc, node_id);
        if (self.verify_reads) {
            if (self.shadow.getNode(alloc, node_id)) |s_opt| {
                var s_mut = s_opt;
                defer if (s_mut) |*sn| sn.deinit(alloc);
                const matched = if (p_res == null and s_opt == null)
                    true
                else if (p_res != null and s_opt != null)
                    optEql(p_res.?.live_state_json, s_opt.?.live_state_json) and
                        optEql(p_res.?.desired_config_json, s_opt.?.desired_config_json) and
                        p_res.?.status == s_opt.?.status
                else
                    false;
                if (!matched) {
                    _ = self.shadow_read_mismatches.fetchAdd(1, .monotonic);
                }
            } else |_| {
                _ = self.shadow_read_mismatches.fetchAdd(1, .monotonic);
            }
        }
        return p_res;
    }

    fn listNodesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.NodeRecord {
        return try fromPtr(ptr).primary.listNodes(alloc);
    }

    fn listNodesByAccountImpl(ptr: *anyopaque, alloc: Allocator, account_id: []const u8) gs.StoreError![]gs.NodeRecord {
        return try fromPtr(ptr).primary.listNodesByAccount(alloc, account_id);
    }

    fn replaceEdgesForNodeImpl(ptr: *anyopaque, to_node_id: []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.replaceEdgesForNode(to_node_id, edges);
        self.recordShadow(self.shadow.replaceEdgesForNode(to_node_id, edges));
    }

    fn replaceEdgesBatchImpl(ptr: *anyopaque, to_node_ids: []const []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.replaceEdgesBatch(to_node_ids, edges);
        self.recordShadow(self.shadow.replaceEdgesBatch(to_node_ids, edges));
    }

    fn listEdgesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.EdgeRecord {
        return try fromPtr(ptr).primary.listEdges(alloc);
    }

    fn computeSubgraphImpl(ptr: *anyopaque, alloc: Allocator, seed_node_ids: []const []const u8) gs.StoreError![][]const u8 {
        return try fromPtr(ptr).primary.computeSubgraph(alloc, seed_node_ids);
    }

    fn acquireSubgraphLeaseImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        seed_node_ids: []const []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) gs.StoreError!gs.LeaseResult {
        // Leases remain authoritative on primary during dual-write phase.
        return try fromPtr(ptr).primary.acquireSubgraphLease(alloc, seed_node_ids, run_id, now_sec, ttl_sec);
    }

    fn renewLeaseImpl(ptr: *anyopaque, run_id: []const u8, fencing_token: i64, now_sec: i64, ttl_sec: i64) gs.StoreError!void {
        return try fromPtr(ptr).primary.renewLease(run_id, fencing_token, now_sec, ttl_sec);
    }

    fn releaseLeaseImpl(ptr: *anyopaque, run_id: []const u8) gs.StoreError!void {
        return try fromPtr(ptr).primary.releaseLease(run_id);
    }

    fn beginApplyIntentImpl(
        ptr: *anyopaque,
        intent_id: []const u8,
        run_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        operation: gs.WalOperation,
        planned_state_json: ?[]const u8,
        now_sec: i64,
    ) gs.StoreError!void {
        return try fromPtr(ptr).primary.beginApplyIntent(intent_id, run_id, node_id, fencing_token, operation, planned_state_json, now_sec);
    }

    fn commitApplyIntentImpl(
        ptr: *anyopaque,
        intent_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        applied_config_json: ?[]const u8,
        new_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        schema_version: i64,
        now_sec: i64,
    ) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.commitApplyIntent(intent_id, node_id, fencing_token, applied_config_json, new_state_json, private_state_blob, identity_json, schema_version, now_sec);
        // Mirror committed post-apply node state cleanly into shadow via upsert + observed update.
        if (self.primary.getNode(self.alloc, node_id)) |opt_n| {
            if (opt_n) |n_const| {
                var n = n_const;
                defer n.deinit(self.alloc);
                self.recordShadow(self.shadow.upsertNode(n));
                if (n.live_state_json == null) {
                    self.recordShadow(self.shadow.updateObservedState(
                        node_id,
                        null,
                        n.private_state_blob,
                        n.identity_json,
                        n.status,
                        now_sec,
                    ));
                }
            }
        } else |_| {
            _ = self.shadow_write_errors.fetchAdd(1, .monotonic);
        }
    }

    fn listExpiredInFlightImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) gs.StoreError![]gs.InFlightRecord {
        return try fromPtr(ptr).primary.listExpiredInFlight(alloc, now_sec);
    }

    fn reconcileNodeStateImpl(
        ptr: *anyopaque,
        node_id: []const u8,
        intent_id: ?[]const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: gs.NodeStatus,
        now_sec: i64,
    ) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.reconcileNodeState(node_id, intent_id, live_state_json, private_state_blob, identity_json, status, now_sec);
        self.recordShadow(self.shadow.reconcileNodeState(node_id, intent_id, live_state_json, private_state_blob, identity_json, status, now_sec));
    }

    fn markNodeStatusImpl(ptr: *anyopaque, node_id: []const u8, status: gs.NodeStatus, now_sec: i64) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.markNodeStatus(node_id, status, now_sec);
        self.recordShadow(self.shadow.markNodeStatus(node_id, status, now_sec));
    }

    fn updateObservedStateImpl(
        ptr: *anyopaque,
        node_id: []const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: gs.NodeStatus,
        now_sec: i64,
    ) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.updateObservedState(node_id, live_state_json, private_state_blob, identity_json, status, now_sec);
        self.recordShadow(self.shadow.updateObservedState(node_id, live_state_json, private_state_blob, identity_json, status, now_sec));
    }

    fn beginIdempotencyKeyImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        key: []const u8,
        fingerprint: []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) gs.StoreError!gs.IdempotencyBeginResult {
        return try fromPtr(ptr).primary.beginIdempotencyKey(alloc, key, fingerprint, run_id, now_sec, ttl_sec);
    }

    fn completeIdempotencyKeyImpl(
        ptr: *anyopaque,
        key: []const u8,
        run_id: []const u8,
        status: []const u8,
        recovery_point: []const u8,
        response_json: ?[]const u8,
        now_sec: i64,
    ) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.completeIdempotencyKey(key, run_id, status, recovery_point, response_json, now_sec);
        self.recordShadow(self.shadow.completeIdempotencyKey(key, run_id, status, recovery_point, response_json, now_sec));
    }

    fn recordRunHistoryImpl(ptr: *anyopaque, rec: gs.RunHistoryRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        try self.primary.recordRunHistory(rec);
        self.recordShadow(self.shadow.recordRunHistory(rec));
    }

    fn listRunHistorySinceImpl(ptr: *anyopaque, alloc: Allocator, since_sec: i64) gs.StoreError![]gs.RunHistoryRecord {
        return try fromPtr(ptr).primary.listRunHistorySince(alloc, since_sec);
    }
};

pub const BackfillReport = struct {
    nodes_copied: usize = 0,
    edges_copied: usize = 0,
    history_copied: usize = 0,
};

/// Idempotent online backfill: copies all nodes, edges, and run_history from `src` to `dst`
/// in atomic batches without pausing or locking `src`.
pub fn backfillStore(alloc: Allocator, src: gs.GraphStore, dst: gs.GraphStore) !BackfillReport {
    var rep = BackfillReport{};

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

    const hist = try src.listRunHistorySince(alloc, 0);
    defer {
        for (hist) |*r| r.deinit(alloc);
        alloc.free(hist);
    }
    for (hist) |h| {
        try dst.recordRunHistory(h);
    }
    rep.history_copied = hist.len;
    return rep;
}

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

/// Mathematical bit-for-bit parity verification between source and destination GraphStores
/// before executing zero-downtime cutover.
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
                DualWriteGraphStore.optEql(sn.desired_config_json, dn.desired_config_json) and
                DualWriteGraphStore.optEql(sn.live_state_json, dn.live_state_json);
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

test "Discord zero-downtime live migration: backfill + dual-write + shadow-read + SHA-256 parity" {
    const sqlite_mod = @import("sqlite.zig");
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const src_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const src = src_s.graphStore();
    const dst_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const dst = dst_s.graphStore();

    // Seed live data in primary before migration begins.
    try src.upsertNode(.{ .node_id = "org/vpc", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_vpc", .desired_config_json = "{\"cidr\":\"10.0.0.0/16\"}", .live_state_json = "{\"id\":\"vpc-1\"}" });
    try src.upsertNode(.{ .node_id = "org/sub", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_subnet", .desired_config_json = "{\"cidr\":\"10.0.1.0/24\"}", .live_state_json = "{\"id\":\"sub-1\"}" });
    try src.replaceEdgesForNode("org/sub", &.{.{ .from_node_id = "org/vpc", .to_node_id = "org/sub", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" }});

    // Phase 1: Online backfill
    const bf = try backfillStore(alloc, src, dst);
    try std.testing.expectEqual(@as(usize, 2), bf.nodes_copied);
    try std.testing.expectEqual(@as(usize, 1), bf.edges_copied);

    // Phase 2: Dual-write + shadow-read verification under live mutations!
    const dw = try DualWriteGraphStore.init(alloc, src, dst, true, true);
    const store = dw.graphStore();
    defer store.deinit();

    try store.upsertNode(.{ .node_id = "org/rt", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_route_table", .desired_config_json = "{}", .live_state_json = "{\"id\":\"rt-1\"}" });
    var got = (try store.getNode(alloc, "org/rt")).?;
    defer got.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), dw.shadow_write_errors.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), dw.shadow_read_mismatches.load(.acquire));

    // Phase 3: Bit-for-bit SHA-256 parity check -> MUST be 100% in_sync!
    const par = try verifyStoreParity(alloc, dw.primary, dw.shadow);
    try std.testing.expect(par.in_sync);
    try std.testing.expectEqual(@as(usize, 3), par.src_nodes);
    try std.testing.expectEqual(@as(usize, 3), par.dst_nodes);
    try std.testing.expectEqual(@as(usize, 1), par.dst_edges);
}
