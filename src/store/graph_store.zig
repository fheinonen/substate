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

pub const LeaseRecord = struct {
    node_id: []const u8,
    run_id: []const u8,
    fencing_token: i64,
    expires_at: i64,

    pub fn deinit(self: *LeaseRecord, alloc: Allocator) void {
        alloc.free(self.node_id);
        alloc.free(self.run_id);
    }
};

pub const ObserverHeartbeatRecord = struct {
    observer_id: []const u8,
    mode: []const u8,
    sqs_enabled: bool = false,
    last_heartbeat_at: i64 = 0,
    last_sweep_at: i64 = 0,
    expires_at: i64 = 0,
    /// Optional observer coverage filters (empty string = infer from `mode` / all).
    /// E.g. `scope_provider="aws"|"azurerm"|"*"`, `scope_account="111122223333"`, `scope_region="eu-north-1"`.
    scope_provider: []const u8 = "",
    scope_account: []const u8 = "",
    scope_region: []const u8 = "",

    pub fn deinit(self: *ObserverHeartbeatRecord, alloc: Allocator) void {
        alloc.free(self.observer_id);
        alloc.free(self.mode);
        if (self.scope_provider.len > 0) alloc.free(self.scope_provider);
        if (self.scope_account.len > 0) alloc.free(self.scope_account);
        if (self.scope_region.len > 0) alloc.free(self.scope_region);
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
        listActiveLeases: *const fn (ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]LeaseRecord,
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
        recordObserverHeartbeatScoped: *const fn (
            ptr: *anyopaque,
            observer_id: []const u8,
            mode: []const u8,
            sqs_enabled: bool,
            now_sec: i64,
            last_sweep_sec: i64,
            ttl_sec: i64,
            scope_provider: []const u8,
            scope_account: []const u8,
            scope_region: []const u8,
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

    pub fn listActiveLeases(self: GraphStore, alloc: Allocator, now_sec: i64) StoreError![]LeaseRecord {
        return self.vtable.listActiveLeases(self.ptr, alloc, now_sec);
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

    pub fn recordObserverHeartbeatScoped(
        self: GraphStore,
        observer_id: []const u8,
        mode: []const u8,
        sqs_enabled: bool,
        now_sec: i64,
        last_sweep_sec: i64,
        ttl_sec: i64,
        scope_provider: []const u8,
        scope_account: []const u8,
        scope_region: []const u8,
    ) StoreError!void {
        return self.vtable.recordObserverHeartbeatScoped(self.ptr, observer_id, mode, sqs_enabled, now_sec, last_sweep_sec, ttl_sec, scope_provider, scope_account, scope_region);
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

/// Scope/locator keys in Terraform/OpenTofu provider `ResourceIdentity` (`identity_json`)
/// that identify the account/region rather than the individual resource.
/// Canonical source of truth: `spec/observe_identity_contract.json`.
pub const identity_excluded_keys = [_][]const u8{
    "account_id",
    "region",
    "aws_region",
    "partition",
    "subscription_id",
    "tenant_id",
    "project",
    "project_id",
    "location",
};

/// Strict top-level primary/secondary identifier keys on `live_state_json`.
/// Never recursed into nested blocks (tags, grant, environment, ingress/egress, vpc_config),
/// and fail-closed against foreign keys (`vpc_id`, `owner_id`, `role_arn`) and provider computed
/// metadata (`bucket_region`, `bucket_namespace`, `hosted_zone_id`, `instance_type`, etc.).
/// Canonical source of truth: `spec/observe_identity_contract.json`.
pub const state_primary_keys = [_][]const u8{
    "id",
    "arn",
    "uuid",
    "unique_id",
    "name",
    "fqdn",
    "bucket",
    "bucket_domain_name",
    "bucket_regional_domain_name",
    "url",
    "queue_url",
    "queue_arn",
    "topic_arn",
    "qualified_arn",
    "invoke_arn",
    "table_name",
    "stream_name",
    "stream_arn",
    "cluster_identifier",
    "db_instance_identifier",
    "db_cluster_identifier",
    "key_id",
    "distribution_id",
    "domain_name",
    "secret_id",
    "group_id",
    "security_group_id",
    "repository_name",
    "repository_url",
    "log_group_name",
    "rule_arn",
    "target_group_arn",
    "load_balancer_arn",
    "file_system_id",
    "state_machine_arn",
    "rest_api_id",
    "api_id",
    "certificate_arn",
    "trail_arn",
    "instance_id",
    "allocation_id",
    "transit_gateway_id",
    "nat_gateway_id",
    "internet_gateway_id",
    "vpn_gateway_id",
    "customer_gateway_id",
    "route_table_id",
    "network_acl_id",
    "flow_log_id",
    "launch_template_id",
    "snapshot_id",
    "volume_id",
};

/// Generic boolean/enum literals that must never be indexed into `node_external_ids`.
/// Canonical source of truth: `spec/observe_identity_contract.json`.
pub const rejected_generic_values = [_][]const u8{
    "true",
    "false",
    "null",
    "none",
    "global",
    "default",
    "regional",
    "enabled",
    "disabled",
    "active",
    "available",
    "standard",
};

fn eqlAsciiIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }
    return true;
}

fn isIdentityExcludedKey(k: []const u8) bool {
    for (identity_excluded_keys) |ex| {
        if (std.mem.eql(u8, k, ex)) return true;
    }
    return false;
}

pub fn isExternalIdKey(k: []const u8) bool {
    for (state_primary_keys) |allowed| {
        if (std.mem.eql(u8, k, allowed)) return true;
    }
    return false;
}

fn isValidExternalIdValue(raw: []const u8) ?[]const u8 {
    const s = std.mem.trim(u8, raw, " \r\n\t");
    if (s.len < 4 or s.len > 256) return null;
    if (s[0] == '{' or s[0] == '[') return null;
    for (rejected_generic_values) |rej| {
        if (eqlAsciiIgnoreCase(s, rej)) return null;
    }
    return s;
}

fn appendUniqueExternalId(
    a: Allocator,
    raw: []const u8,
    seen: *std.StringHashMapUnmanaged(void),
    out: *std.ArrayList([]const u8),
) Allocator.Error!void {
    const s = isValidExternalIdValue(raw) orelse return;
    if (!seen.contains(s)) {
        try seen.put(a, s, {});
        try out.append(a, s);
    }
}

/// Extracts deduplicated cloud external identifiers for `node_external_ids` using the
/// centralized 3-tier contract (`docs/OBSERVE_IDENTITY_CONTRACT.md` / `spec/observe_identity_contract.json`):
/// 1. Authoritative provider `ResourceIdentity` (`identity_json`, excluding scope keys).
/// 2. Strict top-level primary-key allowlist on `live_state_json` (fail-closed, no deep walk).
/// 3. Value sanity bounds (4..256 chars, non-JSON, non-generic enum literals).
pub fn extractNodeExternalIds(
    alloc: Allocator,
    live_state_json: ?[]const u8,
    identity_json: ?[]const u8,
) Allocator.Error![][]const u8 {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    var seen: std.StringHashMapUnmanaged(void) = .{};
    var tmp: std.ArrayList([]const u8) = .empty;

    // Tier 1: Provider-declared ResourceIdentity (`identity_json`).
    if (identity_json) |id_raw| {
        if (std.json.parseFromSlice(std.json.Value, a, id_raw, .{})) |parsed_id| {
            if (parsed_id.value == .object) {
                var it = parsed_id.value.object.iterator();
                while (it.next()) |e| {
                    if (isIdentityExcludedKey(e.key_ptr.*)) continue;
                    if (e.value_ptr.* == .string) {
                        try appendUniqueExternalId(a, e.value_ptr.string, &seen, &tmp);
                    }
                }
            }
        } else |_| {}
    }

    // Tier 2: Strict top-level primary-key allowlist on `live_state_json`.
    if (live_state_json) |live_raw| {
        if (std.json.parseFromSlice(std.json.Value, a, live_raw, .{})) |parsed_live| {
            if (parsed_live.value == .object) {
                var it = parsed_live.value.object.iterator();
                while (it.next()) |e| {
                    if (e.value_ptr.* == .string and isExternalIdKey(e.key_ptr.*)) {
                        try appendUniqueExternalId(a, e.value_ptr.string, &seen, &tmp);
                    }
                }
            }
        } else |_| {}
    }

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

/// Convenience wrapper for callers that only have `live_state_json`.
pub fn extractExternalIds(alloc: Allocator, live_state_json: []const u8) Allocator.Error![][]const u8 {
    return extractNodeExternalIds(alloc, live_state_json, null);
}

test "extractNodeExternalIds uses provider identity_json + strict top-level allowlist" {
    const alloc = std.testing.allocator;
    const sample_state =
        \\{
        \\  "id": "my-app-bucket",
        \\  "bucket": "my-app-bucket",
        \\  "arn": "arn:aws:s3:::my-app-bucket",
        \\  "bucket_domain_name": "my-app-bucket.s3.amazonaws.com",
        \\  "bucket_region": "eu-north-1",
        \\  "bucket_namespace": "global",
        \\  "hosted_zone_id": "Z3BAZG2TWCNX0D",
        \\  "owner_id": "111122223333",
        \\  "vpc_id": "vpc-01234567",
        \\  "instance_type": "t4g.nano",
        \\  "volume_type": "gp3",
        \\  "future_aws_v7_computed_bucket_meta": "shared-v7-value",
        \\  "grant": [{"id": "canonical-acct-id-9999"}],
        \\  "environment": [{"variables": {"SUBSTATE_OBSERVER_ID": "lambda-sqs"}}],
        \\  "tags": {"name": "noisy-tag-value"}
        \\}
    ;
    const sample_identity =
        \\{
        \\  "account_id": "111122223333",
        \\  "region": "eu-north-1",
        \\  "custom_provider_identity_token": "prov-id-7890"
        \\}
    ;
    const ids = try extractNodeExternalIds(alloc, sample_state, sample_identity);
    defer {
        for (ids) |s| alloc.free(s);
        alloc.free(ids);
    }

    var found_bucket = false;
    var found_arn = false;
    var found_domain = false;
    var found_prov_id = false;
    for (ids) |s| {
        if (std.mem.eql(u8, s, "my-app-bucket")) found_bucket = true;
        if (std.mem.eql(u8, s, "arn:aws:s3:::my-app-bucket")) found_arn = true;
        if (std.mem.eql(u8, s, "my-app-bucket.s3.amazonaws.com")) found_domain = true;
        if (std.mem.eql(u8, s, "prov-id-7890")) found_prov_id = true;
        // None of these shared/metadata/nested/scope values may ever be indexed:
        try std.testing.expect(!std.mem.eql(u8, s, "eu-north-1"));
        try std.testing.expect(!std.mem.eql(u8, s, "global"));
        try std.testing.expect(!std.mem.eql(u8, s, "Z3BAZG2TWCNX0D"));
        try std.testing.expect(!std.mem.eql(u8, s, "111122223333"));
        try std.testing.expect(!std.mem.eql(u8, s, "vpc-01234567"));
        try std.testing.expect(!std.mem.eql(u8, s, "t4g.nano"));
        try std.testing.expect(!std.mem.eql(u8, s, "gp3"));
        try std.testing.expect(!std.mem.eql(u8, s, "shared-v7-value"));
        try std.testing.expect(!std.mem.eql(u8, s, "canonical-acct-id-9999"));
        try std.testing.expect(!std.mem.eql(u8, s, "lambda-sqs"));
        try std.testing.expect(!std.mem.eql(u8, s, "noisy-tag-value"));
    }
    try std.testing.expect(found_bucket and found_arn and found_domain and found_prov_id);
}

test "graph_store identity allowlist matches spec/observe_identity_contract.json" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const raw = try std.Io.Dir.cwd().readFileAlloc(io, "spec/observe_identity_contract.json", alloc, .limited(1024 * 1024));
    defer alloc.free(raw);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;

    const spec_id_excl = obj.get("identity_excluded_keys").?.array.items;
    try std.testing.expectEqual(identity_excluded_keys.len, spec_id_excl.len);
    for (identity_excluded_keys, spec_id_excl) |code_k, spec_v| {
        try std.testing.expectEqualStrings(spec_v.string, code_k);
    }

    const spec_primary = obj.get("state_primary_keys").?.array.items;
    try std.testing.expectEqual(state_primary_keys.len, spec_primary.len);
    for (state_primary_keys, spec_primary) |code_k, spec_v| {
        try std.testing.expectEqualStrings(spec_v.string, code_k);
    }

    const spec_rej = obj.get("rejected_generic_values").?.array.items;
    try std.testing.expectEqual(rejected_generic_values.len, spec_rej.len);
    for (rejected_generic_values, spec_rej) |code_v, spec_v| {
        try std.testing.expectEqualStrings(spec_v.string, code_v);
    }
}
