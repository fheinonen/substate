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

    pub fn fromString(s: []const u8) StoreError!NodeStatus {
        if (std.mem.eql(u8, s, "CLEAN")) return .CLEAN;
        if (std.mem.eql(u8, s, "IN_FLIGHT")) return .IN_FLIGHT;
        if (std.mem.eql(u8, s, "DRIFTED")) return .DRIFTED;
        if (std.mem.eql(u8, s, "RECONCILE_NEEDED")) return .RECONCILE_NEEDED;
        return error.DatabaseError;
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

    pub fn fromString(s: []const u8) StoreError!WalOperation {
        if (std.mem.eql(u8, s, "CREATE")) return .CREATE;
        if (std.mem.eql(u8, s, "UPDATE")) return .UPDATE;
        if (std.mem.eql(u8, s, "DELETE")) return .DELETE;
        return error.DatabaseError;
    }
};

pub const NodeRecord = struct {
    node_id: []const u8,
    account_id: []const u8,
    region: []const u8,
    provider_key: []const u8,
    provider_version: ?[]const u8 = null,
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
        if (self.provider_version) |s| alloc.free(s);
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

pub const WalIntentRecord = struct {
    intent_id: []const u8,
    run_id: []const u8,
    node_id: []const u8,
    operation: WalOperation,
    planned_state_json: ?[]const u8 = null,
    started_at: i64 = 0,
    completed_at: ?i64 = null,

    pub fn deinit(self: *WalIntentRecord, alloc: Allocator) void {
        alloc.free(self.intent_id);
        alloc.free(self.run_id);
        alloc.free(self.node_id);
        if (self.planned_state_json) |s| alloc.free(s);
    }
};

pub const IdempotencyRecord = struct {
    idempotency_key: []const u8,
    request_fingerprint: []const u8,
    status: []const u8,
    recovery_point: []const u8,
    run_id: []const u8,
    response_json: ?[]const u8 = null,
    created_at: i64 = 0,
    expires_at: i64 = 0,

    pub fn deinit(self: *IdempotencyRecord, alloc: Allocator) void {
        alloc.free(self.idempotency_key);
        alloc.free(self.request_fingerprint);
        alloc.free(self.status);
        alloc.free(self.recovery_point);
        alloc.free(self.run_id);
        if (self.response_json) |s| alloc.free(s);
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

pub const ObserverHeartbeatRecord = struct {
    observer_id: []const u8,
    mode: []const u8,
    sqs_enabled: bool = false,
    last_heartbeat_at: i64 = 0,
    last_sweep_at: i64 = 0,
    expires_at: i64 = 0,

    pub fn deinit(self: *ObserverHeartbeatRecord, alloc: Allocator) void {
        alloc.free(self.observer_id);
        alloc.free(self.mode);
    }
};

pub const ReconcilePauseRecord = struct {
    prefix: []const u8,
    reason: []const u8,
    created_at: i64 = 0,
    expires_at: i64 = 0,

    pub fn deinit(self: *ReconcilePauseRecord, alloc: Allocator) void {
        alloc.free(self.prefix);
        alloc.free(self.reason);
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
        getNodesByIds: *const fn (ptr: *anyopaque, alloc: Allocator, node_ids: []const []const u8) StoreError![]NodeRecord,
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
            provider_version: ?[]const u8,
            now_sec: i64,
        ) StoreError!void,
        listExpiredInFlight: *const fn (ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]InFlightRecord,
        reconcileNodeState: *const fn (
            ptr: *anyopaque,
            node_id: []const u8,
            intent_id: ?[]const u8,
            owner_run_id: ?[]const u8,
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
            in_progress_ttl_sec: i64,
        ) StoreError!IdempotencyBeginResult,
        renewIdempotencyKey: *const fn (
            ptr: *anyopaque,
            key: []const u8,
            run_id: []const u8,
            now_sec: i64,
            in_progress_ttl_sec: i64,
        ) StoreError!void,
        completeIdempotencyKey: *const fn (
            ptr: *anyopaque,
            key: []const u8,
            run_id: []const u8,
            status: []const u8,
            recovery_point: []const u8,
            response_json: ?[]const u8,
            now_sec: i64,
            retention_ttl_sec: i64,
        ) StoreError!void,
        hasActiveLeases: *const fn (ptr: *anyopaque, now_sec: i64) StoreError!bool,
        listWalIntents: *const fn (ptr: *anyopaque, alloc: Allocator) StoreError![]WalIntentRecord,
        upsertWalIntentsBatch: *const fn (ptr: *anyopaque, intents: []const WalIntentRecord) StoreError!void,
        listIdempotencyKeys: *const fn (ptr: *anyopaque, alloc: Allocator) StoreError![]IdempotencyRecord,
        upsertIdempotencyKeysBatch: *const fn (ptr: *anyopaque, keys: []const IdempotencyRecord) StoreError!void,
        recordObserverHeartbeat: *const fn (
            ptr: *anyopaque,
            observer_id: []const u8,
            mode: []const u8,
            sqs_enabled: bool,
            now_sec: i64,
            last_sweep_sec: i64,
            ttl_sec: i64,
        ) StoreError!void,
        hasActiveObserver: *const fn (ptr: *anyopaque, now_sec: i64) StoreError!bool,
        listObserverHeartbeats: *const fn (ptr: *anyopaque, alloc: Allocator) StoreError![]ObserverHeartbeatRecord,
        setReconcilePause: *const fn (ptr: *anyopaque, prefix: []const u8, reason: []const u8, now_sec: i64, ttl_sec: i64) StoreError!void,
        clearReconcilePause: *const fn (ptr: *anyopaque, prefix: ?[]const u8) StoreError!void,
        listActiveReconcilePauses: *const fn (ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]ReconcilePauseRecord,
        moveNode: *const fn (ptr: *anyopaque, from_id: []const u8, to_id: []const u8) StoreError!bool,
        forgetNode: *const fn (ptr: *anyopaque, node_id: []const u8) StoreError!void,
        findNodeIdsByExternalIds: *const fn (
            ptr: *anyopaque,
            alloc: Allocator,
            account_id: ?[]const u8,
            external_ids: []const []const u8,
        ) StoreError![][]const u8,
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

    pub fn getNodesByIds(self: GraphStore, alloc: Allocator, node_ids: []const []const u8) StoreError![]NodeRecord {
        return self.vtable.getNodesByIds(self.ptr, alloc, node_ids);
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
        provider_version: ?[]const u8,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.commitApplyIntent(self.ptr, intent_id, node_id, fencing_token, applied_config_json, new_state_json, private_state_blob, identity_json, schema_version, provider_version, now_sec);
    }

    pub fn listExpiredInFlight(self: GraphStore, alloc: Allocator, now_sec: i64) StoreError![]InFlightRecord {
        return self.vtable.listExpiredInFlight(self.ptr, alloc, now_sec);
    }

    pub fn reconcileNodeState(
        self: GraphStore,
        node_id: []const u8,
        intent_id: ?[]const u8,
        owner_run_id: ?[]const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: NodeStatus,
        now_sec: i64,
    ) StoreError!void {
        return self.vtable.reconcileNodeState(self.ptr, node_id, intent_id, owner_run_id, live_state_json, private_state_blob, identity_json, status, now_sec);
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
        in_progress_ttl_sec: i64,
    ) StoreError!IdempotencyBeginResult {
        return self.vtable.beginIdempotencyKey(self.ptr, alloc, key, fingerprint, run_id, now_sec, in_progress_ttl_sec);
    }

    pub fn renewIdempotencyKey(
        self: GraphStore,
        key: []const u8,
        run_id: []const u8,
        now_sec: i64,
        in_progress_ttl_sec: i64,
    ) StoreError!void {
        return self.vtable.renewIdempotencyKey(self.ptr, key, run_id, now_sec, in_progress_ttl_sec);
    }

    pub fn completeIdempotencyKey(
        self: GraphStore,
        key: []const u8,
        run_id: []const u8,
        status: []const u8,
        recovery_point: []const u8,
        response_json: ?[]const u8,
        now_sec: i64,
        retention_ttl_sec: i64,
    ) StoreError!void {
        return self.vtable.completeIdempotencyKey(self.ptr, key, run_id, status, recovery_point, response_json, now_sec, retention_ttl_sec);
    }

    pub fn hasActiveLeases(self: GraphStore, now_sec: i64) StoreError!bool {
        return self.vtable.hasActiveLeases(self.ptr, now_sec);
    }

    pub fn listWalIntents(self: GraphStore, alloc: Allocator) StoreError![]WalIntentRecord {
        return self.vtable.listWalIntents(self.ptr, alloc);
    }

    pub fn upsertWalIntentsBatch(self: GraphStore, intents: []const WalIntentRecord) StoreError!void {
        return self.vtable.upsertWalIntentsBatch(self.ptr, intents);
    }

    pub fn listIdempotencyKeys(self: GraphStore, alloc: Allocator) StoreError![]IdempotencyRecord {
        return self.vtable.listIdempotencyKeys(self.ptr, alloc);
    }

    pub fn upsertIdempotencyKeysBatch(self: GraphStore, keys: []const IdempotencyRecord) StoreError!void {
        return self.vtable.upsertIdempotencyKeysBatch(self.ptr, keys);
    }

    pub fn recordObserverHeartbeat(
        self: GraphStore,
        observer_id: []const u8,
        mode: []const u8,
        sqs_enabled: bool,
        now_sec: i64,
        last_sweep_sec: i64,
        ttl_sec: i64,
    ) StoreError!void {
        return self.vtable.recordObserverHeartbeat(self.ptr, observer_id, mode, sqs_enabled, now_sec, last_sweep_sec, ttl_sec);
    }

    pub fn hasActiveObserver(self: GraphStore, now_sec: i64) StoreError!bool {
        return self.vtable.hasActiveObserver(self.ptr, now_sec);
    }

    pub fn listObserverHeartbeats(self: GraphStore, alloc: Allocator) StoreError![]ObserverHeartbeatRecord {
        return self.vtable.listObserverHeartbeats(self.ptr, alloc);
    }

    pub fn setReconcilePause(self: GraphStore, prefix: []const u8, reason: []const u8, now_sec: i64, ttl_sec: i64) StoreError!void {
        return self.vtable.setReconcilePause(self.ptr, prefix, reason, now_sec, ttl_sec);
    }

    pub fn clearReconcilePause(self: GraphStore, prefix: ?[]const u8) StoreError!void {
        return self.vtable.clearReconcilePause(self.ptr, prefix);
    }

    pub fn listActiveReconcilePauses(self: GraphStore, alloc: Allocator, now_sec: i64) StoreError![]ReconcilePauseRecord {
        return self.vtable.listActiveReconcilePauses(self.ptr, alloc, now_sec);
    }

    pub fn moveNode(self: GraphStore, from_id: []const u8, to_id: []const u8) StoreError!bool {
        return self.vtable.moveNode(self.ptr, from_id, to_id);
    }

    pub fn forgetNode(self: GraphStore, node_id: []const u8) StoreError!void {
        return self.vtable.forgetNode(self.ptr, node_id);
    }

    pub fn findNodeIdsByExternalIds(
        self: GraphStore,
        alloc: Allocator,
        account_id: ?[]const u8,
        external_ids: []const []const u8,
    ) StoreError![][]const u8 {
        return self.vtable.findNodeIdsByExternalIds(self.ptr, alloc, account_id, external_ids);
    }
};

fn containsAsciiIgnoreCase(haystack: []const u8, needle_lower: []const u8) bool {
    if (needle_lower.len == 0 or haystack.len < needle_lower.len) return false;
    var i: usize = 0;
    while (i + needle_lower.len <= haystack.len) : (i += 1) {
        var match = true;
        for (needle_lower, 0..) |nc, j| {
            if (std.ascii.toLower(haystack[i + j]) != nc) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

pub fn isExternalIdKey(k: []const u8) bool {
    // Skip policy/document JSON blobs and noisy metadata fields.
    if (std.mem.eql(u8, k, "policy") or
        std.mem.eql(u8, k, "assume_role_policy") or
        std.mem.eql(u8, k, "redrive_policy") or
        std.mem.eql(u8, k, "event_pattern") or
        std.mem.eql(u8, k, "tags") or
        std.mem.eql(u8, k, "tags_all") or
        std.mem.eql(u8, k, "region") or
        std.mem.eql(u8, k, "account_id")) return false;

    const patterns = [_][]const u8{
        "id",
        "arn",
        "bucket",
        "name",
        "url",
        "key",
        "identifier",
        "domain",
        "alias",
        "cluster",
        "queue",
        "topic",
        "table",
        "function",
        "stream",
        "distribution",
        "zone",
        "secret",
        "group",
        "role",
        "volume",
        "snapshot",
        "vpc",
        "subnet",
        "instance",
        "target",
    };
    for (patterns) |pat| {
        if (containsAsciiIgnoreCase(k, pat)) return true;
    }
    return false;
}

fn collectStateExternalIds(
    a: Allocator,
    val: std.json.Value,
    depth: u8,
    seen: *std.StringHashMapUnmanaged(void),
    out: *std.ArrayList([]const u8),
) Allocator.Error!void {
    if (depth > 3) return;
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                if (e.value_ptr.* == .string) {
                    const s = std.mem.trim(u8, e.value_ptr.string, " \r\n\t");
                    if (s.len >= 4 and s.len <= 256 and s[0] != '{' and s[0] != '[' and isExternalIdKey(k)) {
                        if (!seen.contains(s)) {
                            try seen.put(a, s, {});
                            try out.append(a, s);
                        }
                    }
                } else if (!std.mem.eql(u8, k, "tags") and !std.mem.eql(u8, k, "tags_all")) {
                    try collectStateExternalIds(a, e.value_ptr.*, depth + 1, seen, out);
                }
            }
        },
        .array => |arr| {
            for (arr.items) |item| {
                try collectStateExternalIds(a, item, depth + 1, seen, out);
            }
        },
        else => {},
    }
}

/// Extracts deduplicated cloud external identifiers (id, arn, bucket, url, name, etc.)
/// from a node's `live_state_json` for indexing in `node_external_ids`.
pub fn extractExternalIds(alloc: Allocator, live_state_json: []const u8) Allocator.Error![][]const u8 {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, live_state_json, .{}) catch {
        return try alloc.alloc([]const u8, 0);
    };

    var seen: std.StringHashMapUnmanaged(void) = .{};
    var tmp: std.ArrayList([]const u8) = .empty;
    try collectStateExternalIds(a, parsed.value, 0, &seen, &tmp);

    var out: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (out.items) |s| alloc.free(s);
        out.deinit(alloc);
    }
    for (tmp.items) |s| {
        try out.append(alloc, try alloc.dupe(u8, s));
    }
    return try out.toOwnedSlice(alloc);
}
