const std = @import("std");
const Allocator = std.mem.Allocator;

pub const NodeStatus = enum {
    CLEAN,
    IN_FLIGHT,
    DRIFTED,
    RECONCILE_NEEDED,

    pub fn toString(self: NodeStatus) []const u8 {
        return switch (self) {
            .CLEAN => "CLEAN",
            .IN_FLIGHT => "IN_FLIGHT",
            .DRIFTED => "DRIFTED",
            .RECONCILE_NEEDED => "RECONCILE_NEEDED",
        };
    }

    pub fn fromString(s: []const u8) NodeStatus {
        if (std.mem.eql(u8, s, "IN_FLIGHT")) return .IN_FLIGHT;
        if (std.mem.eql(u8, s, "DRIFTED")) return .DRIFTED;
        if (std.mem.eql(u8, s, "RECONCILE_NEEDED")) return .RECONCILE_NEEDED;
        return .CLEAN;
    }
};

pub const WalOperation = enum {
    CREATE,
    UPDATE,
    DELETE,

    pub fn toString(self: WalOperation) []const u8 {
        return switch (self) {
            .CREATE => "CREATE",
            .UPDATE => "UPDATE",
            .DELETE => "DELETE",
        };
    }

    pub fn fromString(s: []const u8) WalOperation {
        if (std.mem.eql(u8, s, "UPDATE")) return .UPDATE;
        if (std.mem.eql(u8, s, "DELETE")) return .DELETE;
        return .CREATE;
    }
};

pub const NodeRecord = struct {
    node_id: []const u8,
    account_id: []const u8,
    region: []const u8,
    provider_key: []const u8,
    type_name: []const u8,
    schema_version: i64 = 0,
    desired_config_json: ?[]const u8 = null,
    live_state_json: ?[]const u8 = null,
    private_state_blob: ?[]const u8 = null,
    identity_json: ?[]const u8 = null,
    status: NodeStatus = .CLEAN,
    fencing_token: i64 = 0,
    last_observed_at: i64 = 0,

    pub fn deinit(self: *NodeRecord, alloc: Allocator) void {
        alloc.free(self.node_id);
        alloc.free(self.account_id);
        alloc.free(self.region);
        alloc.free(self.provider_key);
        alloc.free(self.type_name);
        if (self.desired_config_json) |s| alloc.free(s);
        if (self.live_state_json) |s| alloc.free(s);
        if (self.private_state_blob) |s| alloc.free(s);
        if (self.identity_json) |s| alloc.free(s);
    }
};

pub const EdgeRecord = struct {
    from_node_id: []const u8,
    to_node_id: []const u8,
    edge_kind: []const u8,
    ref_path: []const u8,

    pub fn deinit(self: *EdgeRecord, alloc: Allocator) void {
        alloc.free(self.from_node_id);
        alloc.free(self.to_node_id);
        alloc.free(self.edge_kind);
        alloc.free(self.ref_path);
    }
};

pub const InFlightRecord = struct {
    node: NodeRecord,
    intent_id: ?[]const u8,
    run_id: ?[]const u8,
    operation: WalOperation,
    planned_state_json: ?[]const u8,
    started_at: i64,

    pub fn deinit(self: *InFlightRecord, alloc: Allocator) void {
        self.node.deinit(alloc);
        if (self.intent_id) |s| alloc.free(s);
        if (self.run_id) |s| alloc.free(s);
        if (self.planned_state_json) |s| alloc.free(s);
    }
};

pub const LeaseResult = struct {
    fencing_token: i64,
    locked_node_ids: [][]const u8,
    expires_at: i64,

    pub fn deinit(self: *LeaseResult, alloc: Allocator) void {
        for (self.locked_node_ids) |id| alloc.free(id);
        alloc.free(self.locked_node_ids);
    }
};

/// Result of attempting to begin a Stripe-style idempotent mutation run.
pub const IdempotencyBeginResult = union(enum) {
    /// Lock acquired (fresh key, expired key, or crashed prior key ready to resume).
    acquired: void,
    /// Key already completed with matching fingerprint; returns cached response JSON.
    replayed: []const u8,

    pub fn deinit(self: *IdempotencyBeginResult, alloc: Allocator) void {
        switch (self.*) {
            .acquired => {},
            .replayed => |s| alloc.free(s),
        }
    }
};

/// Immutable audit row for Google SRE rolling-window SLO / error-budget calculation.
pub const RunHistoryRecord = struct {
    run_id: []const u8,
    idempotency_key: ?[]const u8 = null,
    command: []const u8,
    started_at: i64,
    finished_at: i64,
    total_ops: i64,
    failed_ops: i64,
    drifted_ops: i64 = 0,
    status: []const u8, // SUCCESS, FAILED, HALTED_CANARY, RELIABILITY_ONLY
    summary_json: ?[]const u8 = null,

    pub fn deinit(self: *RunHistoryRecord, alloc: Allocator) void {
        alloc.free(self.run_id);
        if (self.idempotency_key) |s| alloc.free(s);
        alloc.free(self.command);
        alloc.free(self.status);
        if (self.summary_json) |s| alloc.free(s);
    }
};

pub const StoreError = error{
    SubgraphLocked,
    FencingTokenMismatch,
    LeaseExpiredOrMissing,
    IdempotencyKeyConflict,
    IdempotencyKeyInProgress,
    NodeNotFound,
    DatabaseError,
    OutOfMemory,
};

/// Backend-agnostic GraphStore interface hiding SQLite (Phases 1-3) and Postgres (Phase 4)
/// behind a uniform contract over the 4-table graph schema: nodes, edges, wal_intents, leases.
pub const GraphStore = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        deinit: *const fn (ptr: *anyopaque) void,
        upsertNode: *const fn (ptr: *anyopaque, node: NodeRecord) StoreError!void,
        upsertNodesBatch: *const fn (ptr: *anyopaque, nodes: []const NodeRecord) StoreError!void,
        getNode: *const fn (ptr: *anyopaque, alloc: Allocator, node_id: []const u8) StoreError!?NodeRecord,
        listNodes: *const fn (ptr: *anyopaque, alloc: Allocator) StoreError![]NodeRecord,
        listNodesByAccount: *const fn (ptr: *anyopaque, alloc: Allocator, account_id: []const u8) StoreError![]NodeRecord,
        replaceEdgesForNode: *const fn (ptr: *anyopaque, to_node_id: []const u8, edges: []const EdgeRecord) StoreError!void,
        replaceEdgesBatch: *const fn (ptr: *anyopaque, to_node_ids: []const []const u8, edges: []const EdgeRecord) StoreError!void,
        listEdges: *const fn (ptr: *anyopaque, alloc: Allocator) StoreError![]EdgeRecord,
        computeSubgraph: *const fn (ptr: *anyopaque, alloc: Allocator, seed_node_ids: []const []const u8) StoreError![][]const u8,
        acquireSubgraphLease: *const fn (
            ptr: *anyopaque,
            alloc: Allocator,
            seed_node_ids: []const []const u8,
            run_id: []const u8,
            now_sec: i64,
            ttl_sec: i64,
        ) StoreError!LeaseResult,
        renewLease: *const fn (
            ptr: *anyopaque,
            run_id: []const u8,
            fencing_token: i64,
            now_sec: i64,
            ttl_sec: i64,
        ) StoreError!void,
        releaseLease: *const fn (ptr: *anyopaque, run_id: []const u8) StoreError!void,
        beginApplyIntent: *const fn (
            ptr: *anyopaque,
            intent_id: []const u8,
            run_id: []const u8,
            node_id: []const u8,
            fencing_token: i64,
            operation: WalOperation,
            planned_state_json: ?[]const u8,
            now_sec: i64,
        ) StoreError!void,
        commitApplyIntent: *const fn (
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
        ) StoreError!void,
        listExpiredInFlight: *const fn (ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]InFlightRecord,
        reconcileNodeState: *const fn (
            ptr: *anyopaque,
            node_id: []const u8,
            intent_id: ?[]const u8,
            live_state_json: ?[]const u8,
            private_state_blob: ?[]const u8,
            identity_json: ?[]const u8,
            status: NodeStatus,
            now_sec: i64,
        ) StoreError!void,
        markNodeStatus: *const fn (ptr: *anyopaque, node_id: []const u8, status: NodeStatus, now_sec: i64) StoreError!void,
        updateObservedState: *const fn (
            ptr: *anyopaque,
            node_id: []const u8,
            live_state_json: ?[]const u8,
            private_state_blob: ?[]const u8,
            identity_json: ?[]const u8,
            status: NodeStatus,
            now_sec: i64,
        ) StoreError!void,
        beginIdempotencyKey: *const fn (
            ptr: *anyopaque,
            alloc: Allocator,
            key: []const u8,
            fingerprint: []const u8,
            run_id: []const u8,
            now_sec: i64,
            ttl_sec: i64,
        ) StoreError!IdempotencyBeginResult,
        completeIdempotencyKey: *const fn (
            ptr: *anyopaque,
            key: []const u8,
            run_id: []const u8,
            status: []const u8,
            recovery_point: []const u8,
            response_json: ?[]const u8,
            now_sec: i64,
        ) StoreError!void,
        recordRunHistory: *const fn (ptr: *anyopaque, rec: RunHistoryRecord) StoreError!void,
        listRunHistorySince: *const fn (ptr: *anyopaque, alloc: Allocator, since_sec: i64) StoreError![]RunHistoryRecord,
    };

    pub fn deinit(self: GraphStore) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn upsertNode(self: GraphStore, node: NodeRecord) StoreError!void {
        return self.vtable.upsertNode(self.ptr, node);
    }

    pub fn upsertNodesBatch(self: GraphStore, nodes: []const NodeRecord) StoreError!void {
        return self.vtable.upsertNodesBatch(self.ptr, nodes);
    }

    pub fn getNode(self: GraphStore, alloc: Allocator, node_id: []const u8) StoreError!?NodeRecord {
        return self.vtable.getNode(self.ptr, alloc, node_id);
    }

    pub fn listNodes(self: GraphStore, alloc: Allocator) StoreError![]NodeRecord {
        return self.vtable.listNodes(self.ptr, alloc);
    }

    pub fn listNodesByAccount(self: GraphStore, alloc: Allocator, account_id: []const u8) StoreError![]NodeRecord {
        return self.vtable.listNodesByAccount(self.ptr, alloc, account_id);
    }

    pub fn replaceEdgesForNode(self: GraphStore, to_node_id: []const u8, edges: []const EdgeRecord) StoreError!void {
        return self.vtable.replaceEdgesForNode(self.ptr, to_node_id, edges);
    }

    pub fn replaceEdgesBatch(self: GraphStore, to_node_ids: []const []const u8, edges: []const EdgeRecord) StoreError!void {
        return self.vtable.replaceEdgesBatch(self.ptr, to_node_ids, edges);
    }

    pub fn listEdges(self: GraphStore, alloc: Allocator) StoreError![]EdgeRecord {
        return self.vtable.listEdges(self.ptr, alloc);
    }

    pub fn computeSubgraph(self: GraphStore, alloc: Allocator, seed_node_ids: []const []const u8) StoreError![][]const u8 {
        return self.vtable.computeSubgraph(self.ptr, alloc, seed_node_ids);
    }

    pub fn acquireSubgraphLease(
        self: GraphStore,
        alloc: Allocator,
        seed_node_ids: []const []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) StoreError!LeaseResult {
        return self.vtable.acquireSubgraphLease(self.ptr, alloc, seed_node_ids, run_id, now_sec, ttl_sec);
    }

    pub fn renewLease(self: GraphStore, run_id: []const u8, fencing_token: i64, now_sec: i64, ttl_sec: i64) StoreError!void {
        return self.vtable.renewLease(self.ptr, run_id, fencing_token, now_sec, ttl_sec);
    }

    pub fn releaseLease(self: GraphStore, run_id: []const u8) StoreError!void {
        return self.vtable.releaseLease(self.ptr, run_id);
    }

    pub fn beginApplyIntent(
        self: GraphStore,
        intent_id: []const u8,
        run_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        operation: WalOperation,
        planned_state_json: ?[]const u8,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.beginApplyIntent(self.ptr, intent_id, run_id, node_id, fencing_token, operation, planned_state_json, now_sec);
    }

    pub fn commitApplyIntent(
        self: GraphStore,
        intent_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        applied_config_json: ?[]const u8,
        new_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        schema_version: i64,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.commitApplyIntent(self.ptr, intent_id, node_id, fencing_token, applied_config_json, new_state_json, private_state_blob, identity_json, schema_version, now_sec);
    }

    pub fn listExpiredInFlight(self: GraphStore, alloc: Allocator, now_sec: i64) StoreError![]InFlightRecord {
        return self.vtable.listExpiredInFlight(self.ptr, alloc, now_sec);
    }

    pub fn reconcileNodeState(
        self: GraphStore,
        node_id: []const u8,
        intent_id: ?[]const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: NodeStatus,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.reconcileNodeState(self.ptr, node_id, intent_id, live_state_json, private_state_blob, identity_json, status, now_sec);
    }

    pub fn markNodeStatus(self: GraphStore, node_id: []const u8, status: NodeStatus, now_sec: i64) StoreError!void {
        return self.vtable.markNodeStatus(self.ptr, node_id, status, now_sec);
    }

    pub fn updateObservedState(
        self: GraphStore,
        node_id: []const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: NodeStatus,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.updateObservedState(self.ptr, node_id, live_state_json, private_state_blob, identity_json, status, now_sec);
    }

    pub fn beginIdempotencyKey(
        self: GraphStore,
        alloc: Allocator,
        key: []const u8,
        fingerprint: []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) StoreError!IdempotencyBeginResult {
        return self.vtable.beginIdempotencyKey(self.ptr, alloc, key, fingerprint, run_id, now_sec, ttl_sec);
    }

    pub fn completeIdempotencyKey(
        self: GraphStore,
        key: []const u8,
        run_id: []const u8,
        status: []const u8,
        recovery_point: []const u8,
        response_json: ?[]const u8,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.completeIdempotencyKey(self.ptr, key, run_id, status, recovery_point, response_json, now_sec);
    }

    pub fn recordRunHistory(self: GraphStore, rec: RunHistoryRecord) StoreError!void {
        return self.vtable.recordRunHistory(self.ptr, rec);
    }

    pub fn listRunHistorySince(self: GraphStore, alloc: Allocator, since_sec: i64) StoreError![]RunHistoryRecord {
        return self.vtable.listRunHistorySince(self.ptr, alloc, since_sec);
    }
};
