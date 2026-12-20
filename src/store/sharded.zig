const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("graph_store.zig");

/// Horizontal ShardedGraphStore (Figma Postgres sharding model):
/// Partitions nodes, edges, WAL intents, and subgraph leases deterministically across
/// N independent GraphStore shards (SQLite or PostgreSQL) by `account_id` hash,
/// eliminating single-primary write bottlenecks and cross-account lock contention.
pub const ShardedGraphStore = struct {
    alloc: Allocator,
    io: Io,
    shards: []gs.GraphStore,
    mu: Io.Mutex = .init,
    /// Directory cache mapping `node_id` -> shard index for O(1) point lookups & lease routing.
    node_shard: std.StringHashMapUnmanaged(usize) = .{},

    pub fn init(alloc: Allocator, io: Io, shards: []const gs.GraphStore) !*ShardedGraphStore {
        if (shards.len == 0) return error.DatabaseError;
        const self = try alloc.create(ShardedGraphStore);
        errdefer alloc.destroy(self);

        const owned_shards = try alloc.dupe(gs.GraphStore, shards);
        errdefer alloc.free(owned_shards);

        self.* = .{
            .alloc = alloc,
            .io = io,
            .shards = owned_shards,
        };
        errdefer self.freeDirectory();

        // Warm the node_id -> shard directory from existing rows across all shards.
        for (self.shards, 0..) |sh, idx| {
            const nodes = try sh.listNodes(alloc);
            defer {
                for (nodes) |*n| n.deinit(alloc);
                alloc.free(nodes);
            }
            for (nodes) |n| {
                try self.recordNodeShardUnlocked(n.node_id, idx);
            }
        }
        return self;
    }

    fn freeDirectory(self: *ShardedGraphStore) void {
        var it = self.node_shard.keyIterator();
        while (it.next()) |k| self.alloc.free(k.*);
        self.node_shard.deinit(self.alloc);
    }

    pub fn deinit(self: *ShardedGraphStore) void {
        for (self.shards) |sh| sh.deinit();
        self.alloc.free(self.shards);
        self.freeDirectory();
        self.alloc.destroy(self);
    }

    pub fn graphStore(self: *ShardedGraphStore) gs.GraphStore {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    pub fn shardForAccount(self: *const ShardedGraphStore, account_id: []const u8) usize {
        const h = std.hash.Wyhash.hash(0, account_id);
        return @intCast(h % self.shards.len);
    }

    fn recordNodeShardUnlocked(self: *ShardedGraphStore, node_id: []const u8, idx: usize) gs.StoreError!void {
        const gop = self.node_shard.getOrPut(self.alloc, node_id) catch return error.OutOfMemory;
        if (!gop.found_existing) {
            gop.key_ptr.* = self.alloc.dupe(u8, node_id) catch {
                _ = self.node_shard.remove(node_id);
                return error.OutOfMemory;
            };
        }
        gop.value_ptr.* = idx;
    }

    fn lookupShardForNode(self: *ShardedGraphStore, node_id: []const u8) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.node_shard.get(node_id)) |idx| return idx;
        // Fallback deterministic hash on node_id if never seen before
        return @intCast(std.hash.Wyhash.hash(0, node_id) % self.shards.len);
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

    fn fromPtr(ptr: *anyopaque) *ShardedGraphStore {
        return @ptrCast(@alignCast(ptr));
    }

    fn deinitImpl(ptr: *anyopaque) void {
        fromPtr(ptr).deinit();
    }

    fn upsertNodeImpl(ptr: *anyopaque, node: gs.NodeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        const idx = self.shardForAccount(node.account_id);
        try self.shards[idx].upsertNode(node);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        try self.recordNodeShardUnlocked(node.node_id, idx);
    }

    fn upsertNodesBatchImpl(ptr: *anyopaque, nodes: []const gs.NodeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        var buckets = self.alloc.alloc(std.ArrayList(gs.NodeRecord), self.shards.len) catch return error.OutOfMemory;
        defer {
            for (buckets) |*b| b.deinit(self.alloc);
            self.alloc.free(buckets);
        }
        for (buckets) |*b| b.* = .empty;

        for (nodes) |n| {
            const idx = self.shardForAccount(n.account_id);
            buckets[idx].append(self.alloc, n) catch return error.OutOfMemory;
        }
        for (buckets, 0..) |b, idx| {
            if (b.items.len == 0) continue;
            try self.shards[idx].upsertNodesBatch(b.items);
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            for (b.items) |n| try self.recordNodeShardUnlocked(n.node_id, idx);
        }
    }

    fn getNodeImpl(ptr: *anyopaque, alloc: Allocator, node_id: []const u8) gs.StoreError!?gs.NodeRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        const maybe_idx = self.node_shard.get(node_id);
        self.mu.unlock(self.io);

        if (maybe_idx) |idx| {
            return try self.shards[idx].getNode(alloc, node_id);
        }
        for (self.shards, 0..) |sh, idx| {
            if (try sh.getNode(alloc, node_id)) |rec| {
                self.mu.lockUncancelable(self.io);
                self.recordNodeShardUnlocked(node_id, idx) catch {};
                self.mu.unlock(self.io);
                return rec;
            }
        }
        return null;
    }

    fn listNodesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.NodeRecord {
        const self = fromPtr(ptr);
        var out: std.ArrayList(gs.NodeRecord) = .empty;
        errdefer {
            for (out.items) |*n| n.deinit(alloc);
            out.deinit(alloc);
        }
        for (self.shards, 0..) |sh, idx| {
            const part = try sh.listNodes(alloc);
            defer alloc.free(part);
            for (part) |n| {
                self.mu.lockUncancelable(self.io);
                self.recordNodeShardUnlocked(n.node_id, idx) catch {};
                self.mu.unlock(self.io);
                out.append(alloc, n) catch return error.OutOfMemory;
            }
        }
        return out.toOwnedSlice(alloc) catch return error.OutOfMemory;
    }

    fn listNodesByAccountImpl(ptr: *anyopaque, alloc: Allocator, account_id: []const u8) gs.StoreError![]gs.NodeRecord {
        const self = fromPtr(ptr);
        const idx = self.shardForAccount(account_id);
        return try self.shards[idx].listNodesByAccount(alloc, account_id);
    }

    fn replaceEdgesForNodeImpl(ptr: *anyopaque, to_node_id: []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        const idx = self.lookupShardForNode(to_node_id);
        return try self.shards[idx].replaceEdgesForNode(to_node_id, edges);
    }

    fn replaceEdgesBatchImpl(ptr: *anyopaque, to_node_ids: []const []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        const self = fromPtr(ptr);
        var id_buckets = self.alloc.alloc(std.ArrayList([]const u8), self.shards.len) catch return error.OutOfMemory;
        defer {
            for (id_buckets) |*b| b.deinit(self.alloc);
            self.alloc.free(id_buckets);
        }
        var edge_buckets = self.alloc.alloc(std.ArrayList(gs.EdgeRecord), self.shards.len) catch return error.OutOfMemory;
        defer {
            for (edge_buckets) |*b| b.deinit(self.alloc);
            self.alloc.free(edge_buckets);
        }
        for (0..self.shards.len) |i| {
            id_buckets[i] = .empty;
            edge_buckets[i] = .empty;
        }
        for (to_node_ids) |tid| {
            const idx = self.lookupShardForNode(tid);
            id_buckets[idx].append(self.alloc, tid) catch return error.OutOfMemory;
        }
        for (edges) |e| {
            const idx = self.lookupShardForNode(e.to_node_id);
            edge_buckets[idx].append(self.alloc, e) catch return error.OutOfMemory;
        }
        for (0..self.shards.len) |idx| {
            if (id_buckets[idx].items.len == 0 and edge_buckets[idx].items.len == 0) continue;
            try self.shards[idx].replaceEdgesBatch(id_buckets[idx].items, edge_buckets[idx].items);
        }
    }

    fn listEdgesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.EdgeRecord {
        const self = fromPtr(ptr);
        var out: std.ArrayList(gs.EdgeRecord) = .empty;
        errdefer {
            for (out.items) |*e| e.deinit(alloc);
            out.deinit(alloc);
        }
        for (self.shards) |sh| {
            const part = try sh.listEdges(alloc);
            defer alloc.free(part);
            for (part) |e| out.append(alloc, e) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(alloc) catch return error.OutOfMemory;
    }

    fn computeSubgraphImpl(ptr: *anyopaque, alloc: Allocator, seed_node_ids: []const []const u8) gs.StoreError![][]const u8 {
        const self = fromPtr(ptr);
        var buckets = self.alloc.alloc(std.ArrayList([]const u8), self.shards.len) catch return error.OutOfMemory;
        defer {
            for (buckets) |*b| b.deinit(self.alloc);
            self.alloc.free(buckets);
        }
        for (buckets) |*b| b.* = .empty;
        for (seed_node_ids) |sid| {
            buckets[self.lookupShardForNode(sid)].append(self.alloc, sid) catch return error.OutOfMemory;
        }

        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |s| alloc.free(s);
            out.deinit(alloc);
        }
        for (buckets, 0..) |b, idx| {
            if (b.items.len == 0) continue;
            const part = try self.shards[idx].computeSubgraph(alloc, b.items);
            defer alloc.free(part);
            for (part) |s| out.append(alloc, s) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(alloc) catch return error.OutOfMemory;
    }

    fn acquireSubgraphLeaseImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        seed_node_ids: []const []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) gs.StoreError!gs.LeaseResult {
        const self = fromPtr(ptr);
        var buckets = self.alloc.alloc(std.ArrayList([]const u8), self.shards.len) catch return error.OutOfMemory;
        defer {
            for (buckets) |*b| b.deinit(self.alloc);
            self.alloc.free(buckets);
        }
        for (buckets) |*b| b.* = .empty;
        for (seed_node_ids) |sid| {
            buckets[self.lookupShardForNode(sid)].append(self.alloc, sid) catch return error.OutOfMemory;
        }

        var locked: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (locked.items) |s| alloc.free(s);
            locked.deinit(alloc);
        }
        var acquired_shards: std.ArrayList(usize) = .empty;
        defer acquired_shards.deinit(self.alloc);
        errdefer {
            for (acquired_shards.items) |sidx| self.shards[sidx].releaseLease(run_id) catch {};
        }

        var max_token: i64 = 0;
        for (buckets, 0..) |b, idx| {
            if (b.items.len == 0) continue;
            var res = try self.shards[idx].acquireSubgraphLease(alloc, b.items, run_id, now_sec, ttl_sec);
            acquired_shards.append(self.alloc, idx) catch {
                res.deinit(alloc);
                return error.OutOfMemory;
            };
            if (res.fencing_token > max_token) max_token = res.fencing_token;
            for (res.locked_node_ids) |id| {
                locked.append(alloc, id) catch {
                    alloc.free(res.locked_node_ids);
                    return error.OutOfMemory;
                };
            }
            alloc.free(res.locked_node_ids);
        }

        return .{
            .fencing_token = max_token,
            .locked_node_ids = locked.toOwnedSlice(alloc) catch return error.OutOfMemory,
            .expires_at = now_sec + ttl_sec,
        };
    }

    fn renewLeaseImpl(ptr: *anyopaque, run_id: []const u8, fencing_token: i64, now_sec: i64, ttl_sec: i64) gs.StoreError!void {
        const self = fromPtr(ptr);
        for (self.shards) |sh| {
            try sh.renewLease(run_id, fencing_token, now_sec, ttl_sec);
        }
    }

    fn releaseLeaseImpl(ptr: *anyopaque, run_id: []const u8) gs.StoreError!void {
        const self = fromPtr(ptr);
        for (self.shards) |sh| {
            try sh.releaseLease(run_id);
        }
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
        const self = fromPtr(ptr);
        const idx = self.lookupShardForNode(node_id);
        return try self.shards[idx].beginApplyIntent(intent_id, run_id, node_id, fencing_token, operation, planned_state_json, now_sec);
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
        const idx = self.lookupShardForNode(node_id);
        return try self.shards[idx].commitApplyIntent(intent_id, node_id, fencing_token, applied_config_json, new_state_json, private_state_blob, identity_json, schema_version, now_sec);
    }

    fn listExpiredInFlightImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) gs.StoreError![]gs.InFlightRecord {
        const self = fromPtr(ptr);
        var out: std.ArrayList(gs.InFlightRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        for (self.shards) |sh| {
            const part = try sh.listExpiredInFlight(alloc, now_sec);
            defer alloc.free(part);
            for (part) |r| out.append(alloc, r) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(alloc) catch return error.OutOfMemory;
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
        const idx = self.lookupShardForNode(node_id);
        return try self.shards[idx].reconcileNodeState(node_id, intent_id, live_state_json, private_state_blob, identity_json, status, now_sec);
    }

    fn markNodeStatusImpl(ptr: *anyopaque, node_id: []const u8, status: gs.NodeStatus, now_sec: i64) gs.StoreError!void {
        const self = fromPtr(ptr);
        const idx = self.lookupShardForNode(node_id);
        return try self.shards[idx].markNodeStatus(node_id, status, now_sec);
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
        const idx = self.lookupShardForNode(node_id);
        return try self.shards[idx].updateObservedState(node_id, live_state_json, private_state_blob, identity_json, status, now_sec);
    }

    // Shard 0 acts as the global coordinator for cross-cluster idempotency keys & SLO run history.
    fn beginIdempotencyKeyImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        key: []const u8,
        fingerprint: []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) gs.StoreError!gs.IdempotencyBeginResult {
        return try fromPtr(ptr).shards[0].beginIdempotencyKey(alloc, key, fingerprint, run_id, now_sec, ttl_sec);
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
        return try fromPtr(ptr).shards[0].completeIdempotencyKey(key, run_id, status, recovery_point, response_json, now_sec);
    }

    fn recordRunHistoryImpl(ptr: *anyopaque, rec: gs.RunHistoryRecord) gs.StoreError!void {
        return try fromPtr(ptr).shards[0].recordRunHistory(rec);
    }

    fn listRunHistorySinceImpl(ptr: *anyopaque, alloc: Allocator, since_sec: i64) gs.StoreError![]gs.RunHistoryRecord {
        return try fromPtr(ptr).shards[0].listRunHistorySince(alloc, since_sec);
    }
};

test "ShardedGraphStore partitions across shards by account_id with disjoint locking" {
    const sqlite_mod = @import("sqlite.zig");
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const s0 = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const s1 = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const sharded = try ShardedGraphStore.init(alloc, io, &.{ s0.graphStore(), s1.graphStore() });
    const store = sharded.graphStore();
    defer store.deinit();

    // Pick two synthetic account IDs that hash to different shards
    const acct_a = "111122223333";
    const candidates = [_][]const u8{ "222233334444", "333344445555", "444455556666", "555566667777", "666677778888" };
    var acct_b: []const u8 = candidates[0];
    for (candidates) |cand| {
        if (sharded.shardForAccount(cand) != sharded.shardForAccount(acct_a)) {
            acct_b = cand;
            break;
        }
    }
    try std.testing.expect(sharded.shardForAccount(acct_a) != sharded.shardForAccount(acct_b));

    try store.upsertNode(.{ .node_id = "acct-a/vpc", .account_id = acct_a, .region = "eu-north-1", .provider_key = "aws:a", .type_name = "aws_vpc", .live_state_json = "{\"id\":\"vpc-a\"}" });
    try store.upsertNode(.{ .node_id = "acct-b/vpc", .account_id = acct_b, .region = "us-east-1", .provider_key = "aws:b", .type_name = "aws_vpc", .live_state_json = "{\"id\":\"vpc-b\"}" });

    // Verify physical partitioning: each underlying shard holds exactly 1 node!
    const n0 = try s0.graphStore().listNodes(alloc);
    defer {
        for (n0) |*n| n.deinit(alloc);
        alloc.free(n0);
    }
    const n1 = try s1.graphStore().listNodes(alloc);
    defer {
        for (n1) |*n| n.deinit(alloc);
        alloc.free(n1);
    }
    try std.testing.expectEqual(@as(usize, 1), n0.len);
    try std.testing.expectEqual(@as(usize, 1), n1.len);

    // Unified view aggregates both shards seamlessly!
    const all = try store.listNodes(alloc);
    defer {
        for (all) |*n| n.deinit(alloc);
        alloc.free(all);
    }
    try std.testing.expectEqual(@as(usize, 2), all.len);

    // Disjoint leases across shards succeed cleanly
    var la = try store.acquireSubgraphLease(alloc, &.{"acct-a/vpc"}, "run-a", 1000, 30);
    defer la.deinit(alloc);
    var lb = try store.acquireSubgraphLease(alloc, &.{"acct-b/vpc"}, "run-b", 1000, 30);
    defer lb.deinit(alloc);
    try store.releaseLease("run-a");
    try store.releaseLease("run-b");
}
