const std = @import("std");
const Allocator = std.mem.Allocator;
const c = @import("sqlite3");
const gs = @import("graph_store.zig");

const GraphStore = gs.GraphStore;
const NodeRecord = gs.NodeRecord;
const EdgeRecord = gs.EdgeRecord;
const InFlightRecord = gs.InFlightRecord;
const LeaseResult = gs.LeaseResult;
const NodeStatus = gs.NodeStatus;
const WalOperation = gs.WalOperation;
const StoreError = gs.StoreError;

/// Exact 4-table DDL shared identically across SQLite (Phases 1-3) and Postgres (Phase 4).
pub const SCHEMA_SQL: [:0]const u8 =
    \\PRAGMA journal_mode = WAL;
    \\PRAGMA synchronous = FULL;
    \\PRAGMA foreign_keys = OFF;
    \\PRAGMA busy_timeout = 5000;
    \\
    \\CREATE TABLE IF NOT EXISTS nodes (
    \\    node_id TEXT PRIMARY KEY,
    \\    account_id TEXT NOT NULL,
    \\    region TEXT NOT NULL,
    \\    provider_key TEXT NOT NULL,
    \\    provider_version TEXT,
    \\    type_name TEXT NOT NULL,
    \\    schema_version INTEGER NOT NULL DEFAULT 0,
    \\    desired_config_json TEXT,
    \\    live_state_json TEXT,
    \\    private_state_blob BLOB,
    \\    identity_json TEXT,
    \\    status TEXT NOT NULL DEFAULT 'CLEAN',
    \\    fencing_token INTEGER NOT NULL DEFAULT 0,
    \\    last_observed_at INTEGER NOT NULL DEFAULT 0
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_account ON nodes(account_id);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_acct_status ON nodes(account_id, status);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_acct_region_status ON nodes(account_id, region, status);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_status_obs ON nodes(status, last_observed_at);
    \\
    \\CREATE TABLE IF NOT EXISTS edges (
    \\    from_node_id TEXT NOT NULL,
    \\    to_node_id TEXT NOT NULL,
    \\    edge_kind TEXT NOT NULL,
    \\    ref_path TEXT NOT NULL DEFAULT '',
    \\    PRIMARY KEY (from_node_id, to_node_id, edge_kind, ref_path)
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_edges_from ON edges(from_node_id);
    \\CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_node_id);
    \\
    \\CREATE TABLE IF NOT EXISTS wal_intents (
    \\    intent_id TEXT PRIMARY KEY,
    \\    run_id TEXT NOT NULL,
    \\    node_id TEXT NOT NULL,
    \\    operation TEXT NOT NULL,
    \\    planned_state_json TEXT,
    \\    started_at INTEGER NOT NULL,
    \\    completed_at INTEGER
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_wal_node_open ON wal_intents(node_id, completed_at);
    \\CREATE INDEX IF NOT EXISTS idx_wal_node_comp_start ON wal_intents(node_id, completed_at, started_at DESC);
    \\
    \\CREATE TABLE IF NOT EXISTS leases (
    \\    node_id TEXT PRIMARY KEY,
    \\    run_id TEXT NOT NULL,
    \\    fencing_token INTEGER NOT NULL,
    \\    expires_at INTEGER NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_leases_run ON leases(run_id);
    \\CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at);
    \\CREATE INDEX IF NOT EXISTS idx_leases_run_fence_exp ON leases(run_id, fencing_token, expires_at);
    \\
    \\CREATE TABLE IF NOT EXISTS idempotency_keys (
    \\    idempotency_key TEXT PRIMARY KEY,
    \\    request_fingerprint TEXT NOT NULL,
    \\    status TEXT NOT NULL,
    \\    recovery_point TEXT NOT NULL,
    \\    run_id TEXT NOT NULL,
    \\    response_json TEXT,
    \\    created_at INTEGER NOT NULL,
    \\    expires_at INTEGER NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_idem_expires ON idempotency_keys(expires_at);
    \\CREATE INDEX IF NOT EXISTS idx_idem_status_exp ON idempotency_keys(status, expires_at);
    \\CREATE TABLE IF NOT EXISTS observer_heartbeats (
    \\    observer_id TEXT PRIMARY KEY,
    \\    mode TEXT NOT NULL,
    \\    sqs_enabled INTEGER NOT NULL DEFAULT 0,
    \\    last_heartbeat_at INTEGER NOT NULL,
    \\    last_sweep_at INTEGER NOT NULL DEFAULT 0,
    \\    expires_at INTEGER NOT NULL,
    \\    scope_provider TEXT NOT NULL DEFAULT '',
    \\    scope_account TEXT NOT NULL DEFAULT '',
    \\    scope_region TEXT NOT NULL DEFAULT ''
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_observer_expires ON observer_heartbeats(expires_at);
    \\CREATE TABLE IF NOT EXISTS reconcile_pauses (
    \\    prefix TEXT PRIMARY KEY,
    \\    reason TEXT NOT NULL DEFAULT '',
    \\    created_at INTEGER NOT NULL,
    \\    expires_at INTEGER NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_reconcile_pauses_exp ON reconcile_pauses(expires_at);
    \\CREATE TABLE IF NOT EXISTS node_external_ids (
    \\    account_id TEXT NOT NULL,
    \\    external_id TEXT NOT NULL,
    \\    node_id TEXT NOT NULL,
    \\    PRIMARY KEY (account_id, external_id, node_id)
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_node_ext_ids_node ON node_external_ids(node_id);
;

const SQLITE_TRANSIENT: c.sqlite3_destructor_type = @ptrFromInt(std.math.maxInt(usize));

pub const SqliteStore = struct {
    alloc: Allocator,
    db: *c.sqlite3,
    io: std.Io,
    mu: std.Io.Mutex = .init,

    pub fn open(alloc: Allocator, io: std.Io, path: []const u8) !*SqliteStore {
        const zpath = try alloc.allocSentinel(u8, path.len, 0);
        defer alloc.free(zpath);
        @memcpy(zpath, path);

        var db_ptr: ?*c.sqlite3 = null;
        const flags = c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE | c.SQLITE_OPEN_FULLMUTEX;
        const rc = c.sqlite3_open_v2(zpath.ptr, &db_ptr, flags, null);
        if (rc != c.SQLITE_OK or db_ptr == null) {
            if (db_ptr) |d| _ = c.sqlite3_close(d);
            return error.DatabaseError;
        }
        const db = db_ptr.?;
        errdefer _ = c.sqlite3_close(db);

        try execSimple(db, SCHEMA_SQL);
        // Checked migrations for pre-existing SQLite databases.
        if (!(try hasColumn(db, "nodes", "provider_version"))) {
            try execSimple(db, "ALTER TABLE nodes ADD COLUMN provider_version TEXT;");
        }
        if (!(try hasColumn(db, "observer_heartbeats", "scope_provider"))) {
            try execSimple(db, "ALTER TABLE observer_heartbeats ADD COLUMN scope_provider TEXT NOT NULL DEFAULT '';");
        }
        if (!(try hasColumn(db, "observer_heartbeats", "scope_account"))) {
            try execSimple(db, "ALTER TABLE observer_heartbeats ADD COLUMN scope_account TEXT NOT NULL DEFAULT '';");
        }
        if (!(try hasColumn(db, "observer_heartbeats", "scope_region"))) {
            try execSimple(db, "ALTER TABLE observer_heartbeats ADD COLUMN scope_region TEXT NOT NULL DEFAULT '';");
        }

        const self = try alloc.create(SqliteStore);
        self.* = .{
            .alloc = alloc,
            .db = db,
            .io = io,
        };
        return self;
    }

    pub fn graphStore(self: *SqliteStore) GraphStore {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = GraphStore.VTable{
        .deinit = deinitImpl,
        .upsertNode = upsertNodeImpl,
        .upsertNodesBatch = upsertNodesBatchImpl,
        .getNode = getNodeImpl,
        .getNodesByIds = getNodesByIdsImpl,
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
        .renewIdempotencyKey = renewIdempotencyKeyImpl,
        .completeIdempotencyKey = completeIdempotencyKeyImpl,
        .hasActiveLeases = hasActiveLeasesImpl,
        .listActiveLeases = listActiveLeasesImpl,
        .listWalIntents = listWalIntentsImpl,
        .upsertWalIntentsBatch = upsertWalIntentsBatchImpl,
        .listIdempotencyKeys = listIdempotencyKeysImpl,
        .upsertIdempotencyKeysBatch = upsertIdempotencyKeysBatchImpl,
        .recordObserverHeartbeat = recordObserverHeartbeatImpl,
        .recordObserverHeartbeatScoped = recordObserverHeartbeatScopedImpl,
        .hasActiveObserver = hasActiveObserverImpl,
        .listObserverHeartbeats = listObserverHeartbeatsImpl,
        .setReconcilePause = setReconcilePauseImpl,
        .clearReconcilePause = clearReconcilePauseImpl,
        .listActiveReconcilePauses = listActiveReconcilePausesImpl,
        .moveNode = moveNodeImpl,
        .forgetNode = forgetNodeImpl,
        .findNodeIdsByExternalIds = findNodeIdsByExternalIdsImpl,
    };

    fn fromPtr(ptr: *anyopaque) *SqliteStore {
        return @ptrCast(@alignCast(ptr));
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self = fromPtr(ptr);
        _ = c.sqlite3_close(self.db);
        self.alloc.destroy(self);
    }

    fn syncExternalIdsLocked(
        self: *SqliteStore,
        node_id: []const u8,
        account_id_opt: ?[]const u8,
        live_state_json: ?[]const u8,
        identity_json: ?[]const u8,
    ) StoreError!void {
        {
            const del = try prepare(self.db, "DELETE FROM node_external_ids WHERE node_id = ?1;");
            defer _ = c.sqlite3_finalize(del);
            try bindText(del, 1, node_id);
            if (c.sqlite3_step(del) != c.SQLITE_DONE) return error.DatabaseError;
        }
        if (live_state_json == null and identity_json == null) return;
        const ext_ids = try gs.extractNodeExternalIds(self.alloc, live_state_json, identity_json);
        defer {
            for (ext_ids) |s| self.alloc.free(s);
            self.alloc.free(ext_ids);
        }
        if (ext_ids.len == 0) return;

        var owned_acc: ?[]u8 = null;
        defer if (owned_acc) |oa| self.alloc.free(oa);
        const acc: []const u8 = if (account_id_opt) |a| a else blk: {
            const sel = try prepare(self.db, "SELECT account_id FROM nodes WHERE node_id = ?1;");
            defer _ = c.sqlite3_finalize(sel);
            try bindText(sel, 1, node_id);
            if (c.sqlite3_step(sel) != c.SQLITE_ROW) return;
            const raw = c.sqlite3_column_text(sel, 0) orelse return;
            const len: usize = @intCast(c.sqlite3_column_bytes(sel, 0));
            owned_acc = try self.alloc.dupe(u8, raw[0..len]);
            break :blk owned_acc.?;
        };

        const ins = try prepare(
            self.db,
            "INSERT OR IGNORE INTO node_external_ids (account_id, external_id, node_id) VALUES (?1, ?2, ?3);",
        );
        defer _ = c.sqlite3_finalize(ins);
        for (ext_ids) |eid| {
            _ = c.sqlite3_reset(ins);
            try bindText(ins, 1, acc);
            try bindText(ins, 2, eid);
            try bindText(ins, 3, node_id);
            if (c.sqlite3_step(ins) != c.SQLITE_DONE) return error.DatabaseError;
        }
    }

    fn execSimple(db: *c.sqlite3, sql: [:0]const u8) StoreError!void {
        var errmsg: [*c]u8 = null;
        const rc = c.sqlite3_exec(db, sql.ptr, null, null, &errmsg);
        if (errmsg != null) {
            c.sqlite3_free(errmsg);
        }
        if (rc != c.SQLITE_OK) return error.DatabaseError;
    }

    fn prepare(db: *c.sqlite3, sql: []const u8) StoreError!*c.sqlite3_stmt {
        var stmt: ?*c.sqlite3_stmt = null;
        const rc = c.sqlite3_prepare_v2(db, sql.ptr, @intCast(sql.len), &stmt, null);
        if (rc != c.SQLITE_OK or stmt == null) {
            return error.DatabaseError;
        }
        return stmt.?;
    }

    fn hasColumn(db: *c.sqlite3, comptime table_name: []const u8, col_name: []const u8) StoreError!bool {
        const stmt = try prepare(db, "PRAGMA table_info(" ++ table_name ++ ");");
        defer _ = c.sqlite3_finalize(stmt);
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) return false;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            const raw_ptr = c.sqlite3_column_text(stmt, 1) orelse continue;
            const len: usize = @intCast(c.sqlite3_column_bytes(stmt, 1));
            if (std.mem.eql(u8, raw_ptr[0..len], col_name)) return true;
        }
    }

    fn bindText(stmt: *c.sqlite3_stmt, idx: c_int, val: ?[]const u8) StoreError!void {
        const rc = if (val) |s|
            c.sqlite3_bind_text(stmt, idx, s.ptr, @intCast(s.len), SQLITE_TRANSIENT)
        else
            c.sqlite3_bind_null(stmt, idx);
        if (rc != c.SQLITE_OK) return error.DatabaseError;
    }

    fn bindBlob(stmt: *c.sqlite3_stmt, idx: c_int, val: ?[]const u8) StoreError!void {
        const rc = if (val) |s|
            c.sqlite3_bind_blob(stmt, idx, s.ptr, @intCast(s.len), SQLITE_TRANSIENT)
        else
            c.sqlite3_bind_null(stmt, idx);
        if (rc != c.SQLITE_OK) return error.DatabaseError;
    }

    fn colText(alloc: Allocator, stmt: *c.sqlite3_stmt, col: c_int) StoreError![]const u8 {
        const ptr = c.sqlite3_column_text(stmt, col);
        const len: usize = @intCast(c.sqlite3_column_bytes(stmt, col));
        if (ptr == null or len == 0) return alloc.dupe(u8, "");
        return alloc.dupe(u8, ptr[0..len]);
    }

    fn colOptText(alloc: Allocator, stmt: *c.sqlite3_stmt, col: c_int) StoreError!?[]const u8 {
        if (c.sqlite3_column_type(stmt, col) == c.SQLITE_NULL) return null;
        return try colText(alloc, stmt, col);
    }

    fn colOptBlob(alloc: Allocator, stmt: *c.sqlite3_stmt, col: c_int) StoreError!?[]const u8 {
        if (c.sqlite3_column_type(stmt, col) == c.SQLITE_NULL) return null;
        const ptr: ?[*]const u8 = @ptrCast(c.sqlite3_column_blob(stmt, col));
        const len: usize = @intCast(c.sqlite3_column_bytes(stmt, col));
        if (ptr == null or len == 0) return null;
        return try alloc.dupe(u8, ptr.?[0..len]);
    }

    fn readNodeRow(alloc: Allocator, stmt: *c.sqlite3_stmt, offset: c_int) StoreError!NodeRecord {
        const node_id = try colText(alloc, stmt, offset + 0);
        errdefer alloc.free(node_id);
        const account_id = try colText(alloc, stmt, offset + 1);
        errdefer alloc.free(account_id);
        const region = try colText(alloc, stmt, offset + 2);
        errdefer alloc.free(region);
        const provider_key = try colText(alloc, stmt, offset + 3);
        errdefer alloc.free(provider_key);
        const type_name = try colText(alloc, stmt, offset + 4);
        errdefer alloc.free(type_name);
        const schema_version = c.sqlite3_column_int64(stmt, offset + 5);
        const desired_config_json = try colOptText(alloc, stmt, offset + 6);
        errdefer if (desired_config_json) |s| alloc.free(s);
        const live_state_json = try colOptText(alloc, stmt, offset + 7);
        errdefer if (live_state_json) |s| alloc.free(s);
        const private_state_blob = try colOptBlob(alloc, stmt, offset + 8);
        errdefer if (private_state_blob) |s| alloc.free(s);
        const identity_json = try colOptText(alloc, stmt, offset + 9);
        errdefer if (identity_json) |s| alloc.free(s);
        const status_str = try colText(alloc, stmt, offset + 10);
        defer alloc.free(status_str);
        const fencing_token = c.sqlite3_column_int64(stmt, offset + 11);
        const last_observed_at = c.sqlite3_column_int64(stmt, offset + 12);
        const provider_version = try colOptText(alloc, stmt, offset + 13);
        errdefer if (provider_version) |s| alloc.free(s);

        return .{
            .node_id = node_id,
            .account_id = account_id,
            .region = region,
            .provider_key = provider_key,
            .provider_version = provider_version,
            .type_name = type_name,
            .schema_version = schema_version,
            .desired_config_json = desired_config_json,
            .live_state_json = live_state_json,
            .private_state_blob = private_state_blob,
            .identity_json = identity_json,
            .status = try NodeStatus.fromString(status_str),
            .fencing_token = fencing_token,
            .last_observed_at = last_observed_at,
        };
    }

    fn upsertNodeImpl(ptr: *anyopaque, node: NodeRecord) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\INSERT INTO nodes (
            \\  node_id, account_id, region, provider_key, type_name, schema_version,
            \\  desired_config_json, live_state_json, private_state_blob, identity_json,
            \\  status, fencing_token, last_observed_at, provider_version
            \\) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
            \\ON CONFLICT(node_id) DO UPDATE SET
            \\  account_id = excluded.account_id,
            \\  region = excluded.region,
            \\  provider_key = excluded.provider_key,
            \\  type_name = excluded.type_name,
            \\  schema_version = CASE WHEN excluded.schema_version > 0 THEN excluded.schema_version ELSE nodes.schema_version END,
            \\  desired_config_json = COALESCE(excluded.desired_config_json, nodes.desired_config_json),
            \\  live_state_json = COALESCE(excluded.live_state_json, nodes.live_state_json),
            \\  private_state_blob = COALESCE(excluded.private_state_blob, nodes.private_state_blob),
            \\  identity_json = COALESCE(excluded.identity_json, nodes.identity_json),
            \\  status = CASE WHEN nodes.status = 'IN_FLIGHT' THEN nodes.status ELSE excluded.status END,
            \\  fencing_token = MAX(nodes.fencing_token, excluded.fencing_token),
            \\  last_observed_at = CASE WHEN excluded.last_observed_at > 0 THEN excluded.last_observed_at ELSE nodes.last_observed_at END,
            \\  provider_version = COALESCE(excluded.provider_version, nodes.provider_version);
        ;
        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);

        try bindText(stmt, 1, node.node_id);
        try bindText(stmt, 2, node.account_id);
        try bindText(stmt, 3, node.region);
        try bindText(stmt, 4, node.provider_key);
        try bindText(stmt, 5, node.type_name);
        _ = c.sqlite3_bind_int64(stmt, 6, node.schema_version);
        try bindText(stmt, 7, node.desired_config_json);
        try bindText(stmt, 8, node.live_state_json);
        try bindBlob(stmt, 9, node.private_state_blob);
        try bindText(stmt, 10, node.identity_json);
        try bindText(stmt, 11, node.status.toString());
        _ = c.sqlite3_bind_int64(stmt, 12, node.fencing_token);
        _ = c.sqlite3_bind_int64(stmt, 13, node.last_observed_at);
        try bindText(stmt, 14, node.provider_version);

        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        if (node.live_state_json != null or node.identity_json != null) {
            try self.syncExternalIdsLocked(node.node_id, node.account_id, node.live_state_json, node.identity_json);
        }
    }

    fn upsertNodesBatchImpl(ptr: *anyopaque, nodes: []const NodeRecord) StoreError!void {
        if (nodes.len == 0) return;
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\INSERT INTO nodes (
            \\  node_id, account_id, region, provider_key, type_name, schema_version,
            \\  desired_config_json, live_state_json, private_state_blob, identity_json,
            \\  status, fencing_token, last_observed_at, provider_version
            \\) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
            \\ON CONFLICT(node_id) DO UPDATE SET
            \\  account_id = excluded.account_id,
            \\  region = excluded.region,
            \\  provider_key = excluded.provider_key,
            \\  type_name = excluded.type_name,
            \\  schema_version = CASE WHEN excluded.schema_version > 0 THEN excluded.schema_version ELSE nodes.schema_version END,
            \\  desired_config_json = COALESCE(excluded.desired_config_json, nodes.desired_config_json),
            \\  live_state_json = COALESCE(excluded.live_state_json, nodes.live_state_json),
            \\  private_state_blob = COALESCE(excluded.private_state_blob, nodes.private_state_blob),
            \\  identity_json = COALESCE(excluded.identity_json, nodes.identity_json),
            \\  status = CASE WHEN nodes.status = 'IN_FLIGHT' THEN nodes.status ELSE excluded.status END,
            \\  fencing_token = MAX(nodes.fencing_token, excluded.fencing_token),
            \\  last_observed_at = CASE WHEN excluded.last_observed_at > 0 THEN excluded.last_observed_at ELSE nodes.last_observed_at END,
            \\  provider_version = COALESCE(excluded.provider_version, nodes.provider_version);
        ;

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);

        for (nodes) |node| {
            _ = c.sqlite3_reset(stmt);
            try bindText(stmt, 1, node.node_id);
            try bindText(stmt, 2, node.account_id);
            try bindText(stmt, 3, node.region);
            try bindText(stmt, 4, node.provider_key);
            try bindText(stmt, 5, node.type_name);
            _ = c.sqlite3_bind_int64(stmt, 6, node.schema_version);
            try bindText(stmt, 7, node.desired_config_json);
            try bindText(stmt, 8, node.live_state_json);
            try bindBlob(stmt, 9, node.private_state_blob);
            try bindText(stmt, 10, node.identity_json);
            try bindText(stmt, 11, node.status.toString());
            _ = c.sqlite3_bind_int64(stmt, 12, node.fencing_token);
            _ = c.sqlite3_bind_int64(stmt, 13, node.last_observed_at);
            try bindText(stmt, 14, node.provider_version);
            if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
            if (node.live_state_json != null or node.identity_json != null) {
                try self.syncExternalIdsLocked(node.node_id, node.account_id, node.live_state_json, node.identity_json);
            }
        }

        try execSimple(self.db, "COMMIT;");
    }

    fn getNodeImpl(ptr: *anyopaque, alloc: Allocator, node_id: []const u8) StoreError!?NodeRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes WHERE node_id = ?1;
        ;
        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, node_id);

        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) return null;
        if (rc != c.SQLITE_ROW) return error.DatabaseError;
        return try readNodeRow(alloc, stmt, 0);
    }

    fn listNodesImpl(ptr: *anyopaque, alloc: Allocator) StoreError![]NodeRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes ORDER BY node_id;
        ;
        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);

        var list: std.ArrayList(NodeRecord) = .empty;
        errdefer {
            for (list.items) |*item| item.deinit(alloc);
            list.deinit(alloc);
        }

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            try list.append(alloc, try readNodeRow(alloc, stmt, 0));
        }
        return try list.toOwnedSlice(alloc);
    }

    fn listNodesByAccountImpl(ptr: *anyopaque, alloc: Allocator, account_id: []const u8) StoreError![]NodeRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes WHERE account_id = ?1 ORDER BY node_id;
        ;
        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, account_id);

        var list: std.ArrayList(NodeRecord) = .empty;
        errdefer {
            for (list.items) |*item| item.deinit(alloc);
            list.deinit(alloc);
        }

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            try list.append(alloc, try readNodeRow(alloc, stmt, 0));
        }
        return try list.toOwnedSlice(alloc);
    }

    fn replaceEdgesForNodeImpl(ptr: *anyopaque, to_node_id: []const u8, edges: []const EdgeRecord) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        {
            const del_stmt = try prepare(self.db, "DELETE FROM edges WHERE to_node_id = ?1;");
            defer _ = c.sqlite3_finalize(del_stmt);
            try bindText(del_stmt, 1, to_node_id);
            if (c.sqlite3_step(del_stmt) != c.SQLITE_DONE) return error.DatabaseError;
        }

        const ins_stmt = try prepare(self.db, "INSERT OR REPLACE INTO edges (from_node_id, to_node_id, edge_kind, ref_path) VALUES (?1, ?2, ?3, ?4);");
        defer _ = c.sqlite3_finalize(ins_stmt);

        for (edges) |e| {
            _ = c.sqlite3_reset(ins_stmt);
            try bindText(ins_stmt, 1, e.from_node_id);
            try bindText(ins_stmt, 2, e.to_node_id);
            try bindText(ins_stmt, 3, e.edge_kind);
            try bindText(ins_stmt, 4, e.ref_path);
            if (c.sqlite3_step(ins_stmt) != c.SQLITE_DONE) return error.DatabaseError;
        }

        try execSimple(self.db, "COMMIT;");
    }

    fn replaceEdgesBatchImpl(ptr: *anyopaque, to_node_ids: []const []const u8, edges: []const EdgeRecord) StoreError!void {
        if (to_node_ids.len == 0 and edges.len == 0) return;
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        if (to_node_ids.len > 0) {
            const del_stmt = try prepare(self.db, "DELETE FROM edges WHERE to_node_id = ?1;");
            defer _ = c.sqlite3_finalize(del_stmt);
            for (to_node_ids) |nid| {
                _ = c.sqlite3_reset(del_stmt);
                try bindText(del_stmt, 1, nid);
                if (c.sqlite3_step(del_stmt) != c.SQLITE_DONE) return error.DatabaseError;
            }
        }

        if (edges.len > 0) {
            const ins_stmt = try prepare(self.db, "INSERT OR REPLACE INTO edges (from_node_id, to_node_id, edge_kind, ref_path) VALUES (?1, ?2, ?3, ?4);");
            defer _ = c.sqlite3_finalize(ins_stmt);
            for (edges) |e| {
                _ = c.sqlite3_reset(ins_stmt);
                try bindText(ins_stmt, 1, e.from_node_id);
                try bindText(ins_stmt, 2, e.to_node_id);
                try bindText(ins_stmt, 3, e.edge_kind);
                try bindText(ins_stmt, 4, e.ref_path);
                if (c.sqlite3_step(ins_stmt) != c.SQLITE_DONE) return error.DatabaseError;
            }
        }

        try execSimple(self.db, "COMMIT;");
    }

    fn listEdgesImpl(ptr: *anyopaque, alloc: Allocator) StoreError![]EdgeRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(self.db, "SELECT from_node_id, to_node_id, edge_kind, ref_path FROM edges ORDER BY from_node_id, to_node_id;");
        defer _ = c.sqlite3_finalize(stmt);

        var list: std.ArrayList(EdgeRecord) = .empty;
        errdefer {
            for (list.items) |*e| e.deinit(alloc);
            list.deinit(alloc);
        }

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            const from_id = try colText(alloc, stmt, 0);
            errdefer alloc.free(from_id);
            const to_id = try colText(alloc, stmt, 1);
            errdefer alloc.free(to_id);
            const kind = try colText(alloc, stmt, 2);
            errdefer alloc.free(kind);
            const ref_path = try colText(alloc, stmt, 3);
            try list.append(alloc, .{
                .from_node_id = from_id,
                .to_node_id = to_id,
                .edge_kind = kind,
                .ref_path = ref_path,
            });
        }
        return try list.toOwnedSlice(alloc);
    }

    /// Computes dirty seed nodes PLUS all transitive downstream dependents in a SINGLE
    /// SQL recursive CTE query (Contract A).
    fn computeSubgraphUnlocked(self: *SqliteStore, alloc: Allocator, seed_node_ids: []const []const u8) StoreError![][]const u8 {
        if (seed_node_ids.len == 0) {
            return try alloc.alloc([]const u8, 0);
        }

        var sql_buf: std.Io.Writer.Allocating = .init(alloc);
        defer sql_buf.deinit();
        const w = &sql_buf.writer;
        w.writeAll("WITH RECURSIVE sub(node_id) AS (VALUES ") catch return error.OutOfMemory;
        for (seed_node_ids, 0..) |_, i| {
            if (i > 0) w.writeByte(',') catch return error.OutOfMemory;
            w.print("(?{d})", .{i + 1}) catch return error.OutOfMemory;
        }
        w.writeAll(
            \\ UNION
            \\ SELECT e.to_node_id FROM edges e INNER JOIN sub s ON e.from_node_id = s.node_id
            \\) SELECT DISTINCT node_id FROM sub ORDER BY node_id;
        ) catch return error.OutOfMemory;

        const stmt = try prepare(self.db, sql_buf.written());
        defer _ = c.sqlite3_finalize(stmt);

        for (seed_node_ids, 0..) |id, i| {
            try bindText(stmt, @intCast(i + 1), id);
        }

        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |s| alloc.free(s);
            out.deinit(alloc);
        }

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            try out.append(alloc, try colText(alloc, stmt, 0));
        }
        return try out.toOwnedSlice(alloc);
    }

    fn computeSubgraphImpl(ptr: *anyopaque, alloc: Allocator, seed_node_ids: []const []const u8) StoreError![][]const u8 {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.computeSubgraphUnlocked(alloc, seed_node_ids);
    }

    /// Acquires leases atomically across the entire dirty subgraph + transitive dependents
    /// inside ONE `BEGIN IMMEDIATE` transaction with monotonic fencing tokens.
    fn acquireSubgraphLeaseImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        seed_node_ids: []const []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) StoreError!LeaseResult {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        const subgraph = try self.computeSubgraphUnlocked(alloc, seed_node_ids);
        errdefer {
            for (subgraph) |s| alloc.free(s);
            alloc.free(subgraph);
        }

        const expires_at = now_sec + ttl_sec;
        var max_token: i64 = 0;

        // 1. Prune expired leases & check for active conflicting leases across the subgraph.
        const check_stmt = try prepare(self.db, "SELECT run_id, fencing_token, expires_at FROM leases WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(check_stmt);
        const node_tok_stmt = try prepare(self.db, "SELECT fencing_token FROM nodes WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(node_tok_stmt);

        for (subgraph) |nid| {
            _ = c.sqlite3_reset(check_stmt);
            try bindText(check_stmt, 1, nid);
            if (c.sqlite3_step(check_stmt) == c.SQLITE_ROW) {
                const holder = try colText(alloc, check_stmt, 0);
                defer alloc.free(holder);
                const tok = c.sqlite3_column_int64(check_stmt, 1);
                const exp = c.sqlite3_column_int64(check_stmt, 2);
                if (tok > max_token) max_token = tok;
                if (exp > now_sec and !std.mem.eql(u8, holder, run_id)) {
                    return error.SubgraphLocked;
                }
            }

            _ = c.sqlite3_reset(node_tok_stmt);
            try bindText(node_tok_stmt, 1, nid);
            if (c.sqlite3_step(node_tok_stmt) == c.SQLITE_ROW) {
                const ntok = c.sqlite3_column_int64(node_tok_stmt, 0);
                if (ntok > max_token) max_token = ntok;
            }
        }

        const new_token = max_token + 1;

        // 2. Atomically acquire leases and bump nodes.fencing_token for every node in subgraph.
        const lease_stmt = try prepare(
            self.db,
            "INSERT INTO leases (node_id, run_id, fencing_token, expires_at) VALUES (?1, ?2, ?3, ?4) " ++
                "ON CONFLICT(node_id) DO UPDATE SET run_id = excluded.run_id, fencing_token = excluded.fencing_token, expires_at = excluded.expires_at;",
        );
        defer _ = c.sqlite3_finalize(lease_stmt);

        const bump_stmt = try prepare(self.db, "UPDATE nodes SET fencing_token = ?1 WHERE node_id = ?2;");
        defer _ = c.sqlite3_finalize(bump_stmt);

        for (subgraph) |nid| {
            _ = c.sqlite3_reset(lease_stmt);
            try bindText(lease_stmt, 1, nid);
            try bindText(lease_stmt, 2, run_id);
            _ = c.sqlite3_bind_int64(lease_stmt, 3, new_token);
            _ = c.sqlite3_bind_int64(lease_stmt, 4, expires_at);
            if (c.sqlite3_step(lease_stmt) != c.SQLITE_DONE) return error.DatabaseError;

            _ = c.sqlite3_reset(bump_stmt);
            _ = c.sqlite3_bind_int64(bump_stmt, 1, new_token);
            try bindText(bump_stmt, 2, nid);
            if (c.sqlite3_step(bump_stmt) != c.SQLITE_DONE) return error.DatabaseError;
        }

        try execSimple(self.db, "COMMIT;");
        return .{
            .fencing_token = new_token,
            .locked_node_ids = subgraph,
            .expires_at = expires_at,
        };
    }

    fn renewLeaseImpl(ptr: *anyopaque, run_id: []const u8, fencing_token: i64, now_sec: i64, ttl_sec: i64) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "UPDATE leases SET expires_at = ?1 WHERE run_id = ?2 AND fencing_token = ?3 AND expires_at > ?4;",
        );
        defer _ = c.sqlite3_finalize(stmt);

        _ = c.sqlite3_bind_int64(stmt, 1, now_sec + ttl_sec);
        try bindText(stmt, 2, run_id);
        _ = c.sqlite3_bind_int64(stmt, 3, fencing_token);
        _ = c.sqlite3_bind_int64(stmt, 4, now_sec);

        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        if (c.sqlite3_changes(self.db) == 0) return error.LeaseExpiredOrMissing;
    }

    fn releaseLeaseImpl(ptr: *anyopaque, run_id: []const u8) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(self.db, "DELETE FROM leases WHERE run_id = ?1;");
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, run_id);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
    }

    /// Crash-Safe Step 1: Verify active lease & fencing_token match, insert wal_intents row,
    /// and set nodes.status = 'IN_FLIGHT' atomically BEFORE calling tfshim resource.apply.
    fn beginApplyIntentImpl(
        ptr: *anyopaque,
        intent_id: []const u8,
        run_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        operation: WalOperation,
        planned_state_json: ?[]const u8,
        now_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        // Verify lease is still active and fencing_token matches.
        {
            const chk = try prepare(
                self.db,
                "SELECT 1 FROM leases WHERE node_id = ?1 AND run_id = ?2 AND fencing_token = ?3 AND expires_at > ?4;",
            );
            defer _ = c.sqlite3_finalize(chk);
            try bindText(chk, 1, node_id);
            try bindText(chk, 2, run_id);
            _ = c.sqlite3_bind_int64(chk, 3, fencing_token);
            _ = c.sqlite3_bind_int64(chk, 4, now_sec);
            if (c.sqlite3_step(chk) != c.SQLITE_ROW) {
                return error.LeaseExpiredOrMissing;
            }
        }

        // Update node status = 'IN_FLIGHT' guarded by fencing_token.
        {
            const upd = try prepare(
                self.db,
                "UPDATE nodes SET status = 'IN_FLIGHT' WHERE node_id = ?1 AND fencing_token = ?2;",
            );
            defer _ = c.sqlite3_finalize(upd);
            try bindText(upd, 1, node_id);
            _ = c.sqlite3_bind_int64(upd, 2, fencing_token);
            if (c.sqlite3_step(upd) != c.SQLITE_DONE) return error.DatabaseError;
            if (c.sqlite3_changes(self.db) == 0) return error.FencingTokenMismatch;
        }

        // Insert WAL intent row.
        {
            const ins = try prepare(
                self.db,
                "INSERT INTO wal_intents (intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at) " ++
                    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL);",
            );
            defer _ = c.sqlite3_finalize(ins);
            try bindText(ins, 1, intent_id);
            try bindText(ins, 2, run_id);
            try bindText(ins, 3, node_id);
            try bindText(ins, 4, operation.toString());
            try bindText(ins, 5, planned_state_json);
            _ = c.sqlite3_bind_int64(ins, 6, now_sec);
            if (c.sqlite3_step(ins) != c.SQLITE_DONE) return error.DatabaseError;
        }

        try execSimple(self.db, "COMMIT;");
    }

    /// Crash-Safe Step 3: In ONE DB transaction guarded by `WHERE fencing_token = $token`,
    /// write live_state_json, private_state_blob, identity_json, set status = 'CLEAN',
    /// and mark the WAL intent completed. Rejects zombie writers with FencingTokenMismatch.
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
        provider_version: ?[]const u8,
        now_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        {
            const upd = try prepare(
                self.db,
                "UPDATE nodes SET desired_config_json = ?1, live_state_json = ?2, private_state_blob = ?3, identity_json = ?4, " ++
                    "schema_version = CASE WHEN ?5 > 0 THEN ?5 ELSE schema_version END, " ++
                    "provider_version = COALESCE(?6, provider_version), " ++
                    "status = 'CLEAN', last_observed_at = ?7 " ++
                    "WHERE node_id = ?8 AND fencing_token = ?9;",
            );
            defer _ = c.sqlite3_finalize(upd);
            try bindText(upd, 1, applied_config_json);
            try bindText(upd, 2, new_state_json);
            try bindBlob(upd, 3, private_state_blob);
            try bindText(upd, 4, identity_json);
            _ = c.sqlite3_bind_int64(upd, 5, schema_version);
            try bindText(upd, 6, provider_version);
            _ = c.sqlite3_bind_int64(upd, 7, now_sec);
            try bindText(upd, 8, node_id);
            _ = c.sqlite3_bind_int64(upd, 9, fencing_token);

            if (c.sqlite3_step(upd) != c.SQLITE_DONE) return error.DatabaseError;
            if (c.sqlite3_changes(self.db) == 0) return error.FencingTokenMismatch;
        }

        {
            const wal = try prepare(self.db, "UPDATE wal_intents SET completed_at = ?1 WHERE intent_id = ?2;");
            defer _ = c.sqlite3_finalize(wal);
            _ = c.sqlite3_bind_int64(wal, 1, now_sec);
            try bindText(wal, 2, intent_id);
            if (c.sqlite3_step(wal) != c.SQLITE_DONE) return error.DatabaseError;
        }

        try self.syncExternalIdsLocked(node_id, null, new_state_json, identity_json);

        try execSimple(self.db, "COMMIT;");
    }

    fn listExpiredInFlightImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]InFlightRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT n.node_id, n.account_id, n.region, n.provider_key, n.type_name, n.schema_version,
            \\       n.desired_config_json, n.live_state_json, n.private_state_blob, n.identity_json,
            \\       n.status, n.fencing_token, n.last_observed_at, n.provider_version,
            \\       w.intent_id, w.run_id, w.operation, w.planned_state_json, COALESCE(w.started_at, 0)
            \\FROM nodes n
            \\LEFT JOIN leases l ON l.node_id = n.node_id
            \\LEFT JOIN wal_intents w ON w.intent_id = (
            \\    SELECT w2.intent_id FROM wal_intents w2
            \\    WHERE w2.node_id = n.node_id AND w2.completed_at IS NULL
            \\    ORDER BY w2.started_at DESC LIMIT 1
            \\)
            \\WHERE n.status IN ('IN_FLIGHT', 'RECONCILE_NEEDED')
            \\  AND (l.node_id IS NULL OR l.expires_at <= ?1)
            \\ORDER BY n.node_id;
        ;
        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_int64(stmt, 1, now_sec);

        var out: std.ArrayList(InFlightRecord) = .empty;
        errdefer {
            for (out.items) |*item| item.deinit(alloc);
            out.deinit(alloc);
        }

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;

            var node = try readNodeRow(alloc, stmt, 0);
            errdefer node.deinit(alloc);
            const intent_id = try colOptText(alloc, stmt, 14);
            errdefer if (intent_id) |s| alloc.free(s);
            const run_id = try colOptText(alloc, stmt, 15);
            errdefer if (run_id) |s| alloc.free(s);
            const op_str = try colOptText(alloc, stmt, 16);
            defer if (op_str) |s| alloc.free(s);
            const planned_state_json = try colOptText(alloc, stmt, 17);
            errdefer if (planned_state_json) |s| alloc.free(s);
            const started_at = c.sqlite3_column_int64(stmt, 18);

            try out.append(alloc, .{
                .node = node,
                .intent_id = intent_id,
                .run_id = run_id,
                .operation = if (op_str) |s| try WalOperation.fromString(s) else .CREATE,
                .planned_state_json = planned_state_json,
                .started_at = started_at,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn reconcileNodeStateImpl(
        ptr: *anyopaque,
        node_id: []const u8,
        intent_id: ?[]const u8,
        owner_run_id: ?[]const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: NodeStatus,
        now_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        // Refuse to reconcile if another active runner currently holds a lease on this node.
        {
            const chk = try prepare(
                self.db,
                "SELECT 1 FROM leases WHERE node_id = ?1 AND expires_at > ?2 AND (?3 IS NULL OR run_id <> ?3) LIMIT 1;",
            );
            defer _ = c.sqlite3_finalize(chk);
            try bindText(chk, 1, node_id);
            _ = c.sqlite3_bind_int64(chk, 2, now_sec);
            try bindText(chk, 3, owner_run_id);
            const rc = c.sqlite3_step(chk);
            if (rc == c.SQLITE_ROW) return error.SubgraphLocked;
            if (rc != c.SQLITE_DONE) return error.DatabaseError;
        }

        {
            const upd = try prepare(
                self.db,
                "UPDATE nodes SET live_state_json = ?1, private_state_blob = COALESCE(?2, private_state_blob), " ++
                    "identity_json = COALESCE(?3, identity_json), status = ?4, last_observed_at = ?5 " ++
                    "WHERE node_id = ?6 AND (status IN ('IN_FLIGHT', 'RECONCILE_NEEDED') " ++
                    "OR (?7 IS NOT NULL AND EXISTS (SELECT 1 FROM leases WHERE node_id = ?6 AND run_id = ?7 AND expires_at > ?5)));",
            );
            defer _ = c.sqlite3_finalize(upd);
            try bindText(upd, 1, live_state_json);
            try bindBlob(upd, 2, private_state_blob);
            try bindText(upd, 3, identity_json);
            try bindText(upd, 4, status.toString());
            _ = c.sqlite3_bind_int64(upd, 5, now_sec);
            try bindText(upd, 6, node_id);
            try bindText(upd, 7, owner_run_id);
            if (c.sqlite3_step(upd) != c.SQLITE_DONE) return error.DatabaseError;
        }

        if (intent_id) |iid| {
            const wal = try prepare(self.db, "UPDATE wal_intents SET completed_at = ?1 WHERE intent_id = ?2;");
            defer _ = c.sqlite3_finalize(wal);
            _ = c.sqlite3_bind_int64(wal, 1, now_sec);
            try bindText(wal, 2, iid);
            if (c.sqlite3_step(wal) != c.SQLITE_DONE) return error.DatabaseError;
        } else {
            const wal = try prepare(self.db, "UPDATE wal_intents SET completed_at = ?1 WHERE node_id = ?2 AND completed_at IS NULL;");
            defer _ = c.sqlite3_finalize(wal);
            _ = c.sqlite3_bind_int64(wal, 1, now_sec);
            try bindText(wal, 2, node_id);
            if (c.sqlite3_step(wal) != c.SQLITE_DONE) return error.DatabaseError;
        }

        // Clear only expired leases for the reconciled node (active owner leases are released via releaseLease).
        {
            const del = try prepare(self.db, "DELETE FROM leases WHERE node_id = ?1 AND expires_at <= ?2;");
            defer _ = c.sqlite3_finalize(del);
            try bindText(del, 1, node_id);
            _ = c.sqlite3_bind_int64(del, 2, now_sec);
            if (c.sqlite3_step(del) != c.SQLITE_DONE) return error.DatabaseError;
        }

        try self.syncExternalIdsLocked(node_id, null, live_state_json, identity_json);

        try execSimple(self.db, "COMMIT;");
    }

    fn markNodeStatusImpl(ptr: *anyopaque, node_id: []const u8, status: NodeStatus, now_sec: i64) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        // Guard against clobbering IN_FLIGHT or actively leased nodes from background observers.
        const stmt = try prepare(
            self.db,
            "UPDATE nodes SET status = ?1, last_observed_at = ?2 " ++
                "WHERE node_id = ?3 AND status <> 'IN_FLIGHT' " ++
                "AND NOT EXISTS (SELECT 1 FROM leases WHERE node_id = ?3 AND expires_at > ?2);",
        );
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, status.toString());
        _ = c.sqlite3_bind_int64(stmt, 2, now_sec);
        try bindText(stmt, 3, node_id);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
    }

    fn updateObservedStateImpl(
        ptr: *anyopaque,
        node_id: []const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: NodeStatus,
        now_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        // Guard against background observers clobbering IN_FLIGHT or actively leased nodes.
        const stmt = try prepare(
            self.db,
            "UPDATE nodes SET live_state_json = ?1, private_state_blob = COALESCE(?2, private_state_blob), " ++
                "identity_json = COALESCE(?3, identity_json), status = ?4, last_observed_at = ?5 " ++
                "WHERE node_id = ?6 AND status <> 'IN_FLIGHT' " ++
                "AND NOT EXISTS (SELECT 1 FROM leases WHERE node_id = ?6 AND expires_at > ?5);",
        );
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, live_state_json);
        try bindBlob(stmt, 2, private_state_blob);
        try bindText(stmt, 3, identity_json);
        try bindText(stmt, 4, status.toString());
        _ = c.sqlite3_bind_int64(stmt, 5, now_sec);
        try bindText(stmt, 6, node_id);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        if (c.sqlite3_changes(self.db) > 0) {
            try self.syncExternalIdsLocked(node_id, null, live_state_json, identity_json);
        }
    }

    fn beginIdempotencyKeyImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        key: []const u8,
        fingerprint: []const u8,
        run_id: []const u8,
        now_sec: i64,
        in_progress_ttl_sec: i64,
    ) StoreError!gs.IdempotencyBeginResult {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const expires_at = now_sec + in_progress_ttl_sec;
        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        const sel = try prepare(
            self.db,
            "SELECT request_fingerprint, status, response_json, expires_at FROM idempotency_keys WHERE idempotency_key = ?1;",
        );
        defer _ = c.sqlite3_finalize(sel);
        try bindText(sel, 1, key);

        if (c.sqlite3_step(sel) == c.SQLITE_ROW) {
            const existing_fp = try colText(self.alloc, sel, 0);
            defer self.alloc.free(existing_fp);
            const existing_status = try colText(self.alloc, sel, 1);
            defer self.alloc.free(existing_status);
            const existing_resp = try colOptText(self.alloc, sel, 2);
            defer if (existing_resp) |s| self.alloc.free(s);
            const existing_exp = c.sqlite3_column_int64(sel, 3);

            if (existing_exp > now_sec) {
                if (!std.mem.eql(u8, existing_fp, fingerprint)) {
                    return error.IdempotencyKeyConflict;
                }
                if (std.mem.eql(u8, existing_status, "COMPLETED")) {
                    const duped = try alloc.dupe(u8, existing_resp orelse "{}");
                    errdefer alloc.free(duped);
                    try execSimple(self.db, "COMMIT;");
                    return .{ .replayed = duped };
                }
                if (std.mem.eql(u8, existing_status, "IN_PROGRESS")) {
                    return error.IdempotencyKeyInProgress;
                }
            }
            // Expired or FAILED: overwrite to resume atomically.
            const upd = try prepare(
                self.db,
                "UPDATE idempotency_keys SET request_fingerprint = ?1, status = 'IN_PROGRESS', recovery_point = 'STARTED', " ++
                    "run_id = ?2, response_json = NULL, created_at = ?3, expires_at = ?4 WHERE idempotency_key = ?5;",
            );
            defer _ = c.sqlite3_finalize(upd);
            try bindText(upd, 1, fingerprint);
            try bindText(upd, 2, run_id);
            _ = c.sqlite3_bind_int64(upd, 3, now_sec);
            _ = c.sqlite3_bind_int64(upd, 4, expires_at);
            try bindText(upd, 5, key);
            if (c.sqlite3_step(upd) != c.SQLITE_DONE) return error.DatabaseError;
            try execSimple(self.db, "COMMIT;");
            return .{ .acquired = {} };
        }

        const ins = try prepare(
            self.db,
            "INSERT INTO idempotency_keys (idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at) " ++
                "VALUES (?1, ?2, 'IN_PROGRESS', 'STARTED', ?3, NULL, ?4, ?5);",
        );
        defer _ = c.sqlite3_finalize(ins);
        try bindText(ins, 1, key);
        try bindText(ins, 2, fingerprint);
        try bindText(ins, 3, run_id);
        _ = c.sqlite3_bind_int64(ins, 4, now_sec);
        _ = c.sqlite3_bind_int64(ins, 5, expires_at);
        if (c.sqlite3_step(ins) != c.SQLITE_DONE) return error.DatabaseError;

        try execSimple(self.db, "COMMIT;");
        return .{ .acquired = {} };
    }

    fn renewIdempotencyKeyImpl(
        ptr: *anyopaque,
        key: []const u8,
        run_id: []const u8,
        now_sec: i64,
        in_progress_ttl_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "UPDATE idempotency_keys SET expires_at = ?1 " ++
                "WHERE idempotency_key = ?2 AND run_id = ?3 AND status = 'IN_PROGRESS' AND expires_at > ?4;",
        );
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_int64(stmt, 1, now_sec + in_progress_ttl_sec);
        try bindText(stmt, 2, key);
        try bindText(stmt, 3, run_id);
        _ = c.sqlite3_bind_int64(stmt, 4, now_sec);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        if (c.sqlite3_changes(self.db) == 0) return error.LeaseExpiredOrMissing;
    }

    fn completeIdempotencyKeyImpl(
        ptr: *anyopaque,
        key: []const u8,
        run_id: []const u8,
        status: []const u8,
        recovery_point: []const u8,
        response_json: ?[]const u8,
        now_sec: i64,
        retention_ttl_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const exp = if (std.mem.eql(u8, status, "FAILED")) now_sec else now_sec + retention_ttl_sec;
        const stmt = try prepare(
            self.db,
            "UPDATE idempotency_keys SET status = ?1, recovery_point = ?2, response_json = ?3, " ++
                "expires_at = ?4 WHERE idempotency_key = ?5 AND run_id = ?6;",
        );
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, status);
        try bindText(stmt, 2, recovery_point);
        try bindText(stmt, 3, response_json);
        _ = c.sqlite3_bind_int64(stmt, 4, exp);
        try bindText(stmt, 5, key);
        try bindText(stmt, 6, run_id);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
    }

    fn hasActiveLeasesImpl(ptr: *anyopaque, now_sec: i64) StoreError!bool {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(self.db, "SELECT 1 FROM leases WHERE expires_at > ?1 LIMIT 1;");
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_int64(stmt, 1, now_sec);
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_ROW) return true;
        if (rc == c.SQLITE_DONE) return false;
        return error.DatabaseError;
    }

    fn listActiveLeasesImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]gs.LeaseRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "SELECT node_id, run_id, fencing_token, expires_at FROM leases WHERE expires_at > ?1 ORDER BY run_id, node_id;",
        );
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_int64(stmt, 1, now_sec);

        var out: std.ArrayList(gs.LeaseRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            const nid = try colText(alloc, stmt, 0);
            errdefer alloc.free(nid);
            const rid = try colText(alloc, stmt, 1);
            errdefer alloc.free(rid);
            const fence = c.sqlite3_column_int64(stmt, 2);
            const exp = c.sqlite3_column_int64(stmt, 3);
            try out.append(alloc, .{
                .node_id = nid,
                .run_id = rid,
                .fencing_token = fence,
                .expires_at = exp,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn recordObserverHeartbeatImpl(
        ptr: *anyopaque,
        observer_id: []const u8,
        mode: []const u8,
        sqs_enabled: bool,
        now_sec: i64,
        last_sweep_sec: i64,
        ttl_sec: i64,
    ) StoreError!void {
        return recordObserverHeartbeatScopedImpl(ptr, observer_id, mode, sqs_enabled, now_sec, last_sweep_sec, ttl_sec, "", "", "");
    }

    fn recordObserverHeartbeatScopedImpl(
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
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const expires_at: i64 = if (ttl_sec > 0) now_sec + ttl_sec else 0;
        const stmt = try prepare(
            self.db,
            "INSERT INTO observer_heartbeats(observer_id, mode, sqs_enabled, last_heartbeat_at, last_sweep_at, expires_at, scope_provider, scope_account, scope_region) " ++
                "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) " ++
                "ON CONFLICT(observer_id) DO UPDATE SET " ++
                "mode = excluded.mode, " ++
                "sqs_enabled = excluded.sqs_enabled, " ++
                "last_heartbeat_at = CASE WHEN excluded.last_heartbeat_at > 0 THEN excluded.last_heartbeat_at ELSE observer_heartbeats.last_heartbeat_at END, " ++
                "last_sweep_at = CASE WHEN excluded.last_sweep_at > 0 THEN excluded.last_sweep_at ELSE observer_heartbeats.last_sweep_at END, " ++
                "expires_at = excluded.expires_at, " ++
                "scope_provider = CASE WHEN excluded.scope_provider != '' THEN excluded.scope_provider ELSE observer_heartbeats.scope_provider END, " ++
                "scope_account = CASE WHEN excluded.scope_account != '' THEN excluded.scope_account ELSE observer_heartbeats.scope_account END, " ++
                "scope_region = CASE WHEN excluded.scope_region != '' THEN excluded.scope_region ELSE observer_heartbeats.scope_region END;",
        );
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, observer_id);
        try bindText(stmt, 2, mode);
        _ = c.sqlite3_bind_int64(stmt, 3, if (sqs_enabled) 1 else 0);
        _ = c.sqlite3_bind_int64(stmt, 4, now_sec);
        _ = c.sqlite3_bind_int64(stmt, 5, last_sweep_sec);
        _ = c.sqlite3_bind_int64(stmt, 6, expires_at);
        try bindText(stmt, 7, scope_provider);
        try bindText(stmt, 8, scope_account);
        try bindText(stmt, 9, scope_region);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
    }

    fn hasActiveObserverImpl(ptr: *anyopaque, now_sec: i64) StoreError!bool {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(self.db, "SELECT 1 FROM observer_heartbeats WHERE expires_at > ?1 LIMIT 1;");
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_int64(stmt, 1, now_sec);
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_ROW) return true;
        if (rc == c.SQLITE_DONE) return false;
        return error.DatabaseError;
    }

    fn listObserverHeartbeatsImpl(ptr: *anyopaque, alloc: Allocator) StoreError![]gs.ObserverHeartbeatRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "SELECT observer_id, mode, sqs_enabled, last_heartbeat_at, last_sweep_at, expires_at, " ++
                "COALESCE(scope_provider, ''), COALESCE(scope_account, ''), COALESCE(scope_region, '') " ++
                "FROM observer_heartbeats ORDER BY observer_id;",
        );
        defer _ = c.sqlite3_finalize(stmt);

        var out: std.ArrayList(gs.ObserverHeartbeatRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            const obs_id = try colText(alloc, stmt, 0);
            errdefer alloc.free(obs_id);
            const mode_s = try colText(alloc, stmt, 1);
            errdefer alloc.free(mode_s);
            const sqs_i = c.sqlite3_column_int64(stmt, 2);
            const last_hb = c.sqlite3_column_int64(stmt, 3);
            const last_sw = c.sqlite3_column_int64(stmt, 4);
            const exp = c.sqlite3_column_int64(stmt, 5);
            const sp = try colText(alloc, stmt, 6);
            errdefer if (sp.len > 0) alloc.free(sp);
            const sa = try colText(alloc, stmt, 7);
            errdefer if (sa.len > 0) alloc.free(sa);
            const sr = try colText(alloc, stmt, 8);
            errdefer if (sr.len > 0) alloc.free(sr);
            try out.append(alloc, .{
                .observer_id = obs_id,
                .mode = mode_s,
                .sqs_enabled = sqs_i != 0,
                .last_heartbeat_at = last_hb,
                .last_sweep_at = last_sw,
                .expires_at = exp,
                .scope_provider = sp,
                .scope_account = sa,
                .scope_region = sr,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn setReconcilePauseImpl(
        ptr: *anyopaque,
        prefix: []const u8,
        reason: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "INSERT INTO reconcile_pauses(prefix, reason, created_at, expires_at) VALUES(?1, ?2, ?3, ?4) " ++
                "ON CONFLICT(prefix) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at, expires_at = excluded.expires_at;",
        );
        defer _ = c.sqlite3_finalize(stmt);
        try bindText(stmt, 1, prefix);
        try bindText(stmt, 2, reason);
        _ = c.sqlite3_bind_int64(stmt, 3, now_sec);
        _ = c.sqlite3_bind_int64(stmt, 4, now_sec + @max(ttl_sec, 1));
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
    }

    fn clearReconcilePauseImpl(ptr: *anyopaque, prefix: ?[]const u8) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        if (prefix) |p| {
            const stmt = try prepare(self.db, "DELETE FROM reconcile_pauses WHERE prefix = ?1;");
            defer _ = c.sqlite3_finalize(stmt);
            try bindText(stmt, 1, p);
            if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        } else {
            try execSimple(self.db, "DELETE FROM reconcile_pauses;");
        }
    }

    fn listActiveReconcilePausesImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) StoreError![]gs.ReconcilePauseRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "SELECT prefix, reason, created_at, expires_at FROM reconcile_pauses WHERE expires_at > ?1 ORDER BY prefix;",
        );
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_int64(stmt, 1, now_sec);

        var out: std.ArrayList(gs.ReconcilePauseRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;
            const pref = try colText(alloc, stmt, 0);
            errdefer alloc.free(pref);
            const reason = try colText(alloc, stmt, 1);
            errdefer alloc.free(reason);
            const created = c.sqlite3_column_int64(stmt, 2);
            const expires = c.sqlite3_column_int64(stmt, 3);
            try out.append(alloc, .{
                .prefix = pref,
                .reason = reason,
                .created_at = created,
                .expires_at = expires,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn moveNodeImpl(ptr: *anyopaque, from_id: []const u8, to_id: []const u8) StoreError!bool {
        if (std.mem.eql(u8, from_id, to_id)) return false;
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        execSimple(self.db, "BEGIN IMMEDIATE;") catch return error.DatabaseError;
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        // Check `from_id` exists.
        {
            const chk = try prepare(self.db, "SELECT 1 FROM nodes WHERE node_id = ?1;");
            defer _ = c.sqlite3_finalize(chk);
            try bindText(chk, 1, from_id);
            if (c.sqlite3_step(chk) != c.SQLITE_ROW) {
                execSimple(self.db, "ROLLBACK;") catch {};
                return false;
            }
        }
        // Check `to_id` does not already have live state.
        {
            const chk_to = try prepare(self.db, "SELECT live_state_json FROM nodes WHERE node_id = ?1;");
            defer _ = c.sqlite3_finalize(chk_to);
            try bindText(chk_to, 1, to_id);
            if (c.sqlite3_step(chk_to) == c.SQLITE_ROW) {
                if (c.sqlite3_column_type(chk_to, 0) != c.SQLITE_NULL) {
                    execSimple(self.db, "ROLLBACK;") catch {};
                    return false;
                }
                const del_skel = try prepare(self.db, "DELETE FROM nodes WHERE node_id = ?1;");
                defer _ = c.sqlite3_finalize(del_skel);
                try bindText(del_skel, 1, to_id);
                if (c.sqlite3_step(del_skel) != c.SQLITE_DONE) return error.DatabaseError;
            }
        }

        const upd_node = try prepare(self.db, "UPDATE nodes SET node_id = ?2 WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(upd_node);
        try bindText(upd_node, 1, from_id);
        try bindText(upd_node, 2, to_id);
        if (c.sqlite3_step(upd_node) != c.SQLITE_DONE) return error.DatabaseError;

        const upd_e1 = try prepare(self.db, "UPDATE OR IGNORE edges SET from_node_id = ?2 WHERE from_node_id = ?1;");
        defer _ = c.sqlite3_finalize(upd_e1);
        try bindText(upd_e1, 1, from_id);
        try bindText(upd_e1, 2, to_id);
        if (c.sqlite3_step(upd_e1) != c.SQLITE_DONE) return error.DatabaseError;

        const upd_e2 = try prepare(self.db, "UPDATE OR IGNORE edges SET to_node_id = ?2 WHERE to_node_id = ?1;");
        defer _ = c.sqlite3_finalize(upd_e2);
        try bindText(upd_e2, 1, from_id);
        try bindText(upd_e2, 2, to_id);
        if (c.sqlite3_step(upd_e2) != c.SQLITE_DONE) return error.DatabaseError;

        const del_old_e = try prepare(self.db, "DELETE FROM edges WHERE from_node_id = ?1 OR to_node_id = ?1;");
        defer _ = c.sqlite3_finalize(del_old_e);
        try bindText(del_old_e, 1, from_id);
        if (c.sqlite3_step(del_old_e) != c.SQLITE_DONE) return error.DatabaseError;

        const upd_l = try prepare(self.db, "UPDATE OR IGNORE leases SET node_id = ?2 WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(upd_l);
        try bindText(upd_l, 1, from_id);
        try bindText(upd_l, 2, to_id);
        if (c.sqlite3_step(upd_l) != c.SQLITE_DONE) return error.DatabaseError;

        const upd_ext = try prepare(self.db, "UPDATE OR IGNORE node_external_ids SET node_id = ?2 WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(upd_ext);
        try bindText(upd_ext, 1, from_id);
        try bindText(upd_ext, 2, to_id);
        if (c.sqlite3_step(upd_ext) != c.SQLITE_DONE) return error.DatabaseError;

        const del_old_ext = try prepare(self.db, "DELETE FROM node_external_ids WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(del_old_ext);
        try bindText(del_old_ext, 1, from_id);
        if (c.sqlite3_step(del_old_ext) != c.SQLITE_DONE) return error.DatabaseError;

        execSimple(self.db, "COMMIT;") catch return error.DatabaseError;
        return true;
    }

    fn forgetNodeImpl(ptr: *anyopaque, node_id: []const u8) StoreError!void {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        execSimple(self.db, "BEGIN IMMEDIATE;") catch return error.DatabaseError;
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        const d1 = try prepare(self.db, "DELETE FROM edges WHERE from_node_id = ?1 OR to_node_id = ?1;");
        defer _ = c.sqlite3_finalize(d1);
        try bindText(d1, 1, node_id);
        if (c.sqlite3_step(d1) != c.SQLITE_DONE) return error.DatabaseError;

        const d2 = try prepare(self.db, "DELETE FROM leases WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(d2);
        try bindText(d2, 1, node_id);
        if (c.sqlite3_step(d2) != c.SQLITE_DONE) return error.DatabaseError;

        const d_ext = try prepare(self.db, "DELETE FROM node_external_ids WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(d_ext);
        try bindText(d_ext, 1, node_id);
        if (c.sqlite3_step(d_ext) != c.SQLITE_DONE) return error.DatabaseError;

        const d3 = try prepare(self.db, "DELETE FROM nodes WHERE node_id = ?1;");
        defer _ = c.sqlite3_finalize(d3);
        try bindText(d3, 1, node_id);
        if (c.sqlite3_step(d3) != c.SQLITE_DONE) return error.DatabaseError;

        execSimple(self.db, "COMMIT;") catch return error.DatabaseError;
    }

    fn findNodeIdsByExternalIdsImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        account_id: ?[]const u8,
        external_ids: []const []const u8,
    ) StoreError![][]const u8 {
        if (external_ids.len == 0) return try alloc.alloc([]const u8, 0);
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var seen: std.StringHashMapUnmanaged(void) = .{};
        defer seen.deinit(alloc);
        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |s| alloc.free(s);
            out.deinit(alloc);
        }

        const chunk_size: usize = 400;
        var offset: usize = 0;
        while (offset < external_ids.len) : (offset += chunk_size) {
            const chunk = external_ids[offset..@min(offset + chunk_size, external_ids.len)];
            var sql_buf: std.ArrayList(u8) = .empty;
            defer sql_buf.deinit(self.alloc);

            if (account_id != null) {
                try sql_buf.appendSlice(self.alloc, "SELECT DISTINCT node_id FROM node_external_ids WHERE account_id = ?1 AND external_id IN (");
            } else {
                try sql_buf.appendSlice(self.alloc, "SELECT DISTINCT node_id FROM node_external_ids WHERE external_id IN (");
            }
            const base_idx: usize = if (account_id != null) 2 else 1;
            for (0..chunk.len) |i| {
                if (i > 0) try sql_buf.append(self.alloc, ',');
                var num_buf: [16]u8 = undefined;
                const ph = std.fmt.bufPrint(&num_buf, "?{d}", .{base_idx + i}) catch unreachable;
                try sql_buf.appendSlice(self.alloc, ph);
            }
            try sql_buf.appendSlice(self.alloc, ") ORDER BY node_id;");
            try sql_buf.append(self.alloc, 0);

            const stmt = try prepare(self.db, sql_buf.items[0 .. sql_buf.items.len - 1 :0]);
            defer _ = c.sqlite3_finalize(stmt);
            if (account_id) |acc| try bindText(stmt, 1, acc);
            for (chunk, 0..) |eid, i| {
                try bindText(stmt, @intCast(base_idx + i), eid);
            }
            while (true) {
                const rc = c.sqlite3_step(stmt);
                if (rc == c.SQLITE_ROW) {
                    const raw = c.sqlite3_column_text(stmt, 0) orelse continue;
                    const len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
                    const nid = raw[0..len];
                    if (!seen.contains(nid)) {
                        const dup = try alloc.dupe(u8, nid);
                        errdefer alloc.free(dup);
                        try seen.put(alloc, dup, {});
                        try out.append(alloc, dup);
                    }
                } else if (rc == c.SQLITE_DONE) {
                    break;
                } else {
                    return error.DatabaseError;
                }
            }
        }
        return try out.toOwnedSlice(alloc);
    }

    fn getNodesByIdsImpl(ptr: *anyopaque, alloc: Allocator, node_ids: []const []const u8) StoreError![]NodeRecord {
        if (node_ids.len == 0) return try alloc.alloc(NodeRecord, 0);
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var list: std.ArrayList(NodeRecord) = .empty;
        errdefer {
            for (list.items) |*n| n.deinit(alloc);
            list.deinit(alloc);
        }

        const chunk_size: usize = 500;
        var offset: usize = 0;
        while (offset < node_ids.len) : (offset += chunk_size) {
            const chunk = node_ids[offset..@min(offset + chunk_size, node_ids.len)];
            var sql_buf: std.ArrayList(u8) = .empty;
            defer sql_buf.deinit(self.alloc);
            try sql_buf.appendSlice(
                self.alloc,
                "SELECT node_id, account_id, region, provider_key, type_name, schema_version, " ++
                    "desired_config_json, live_state_json, private_state_blob, identity_json, " ++
                    "status, fencing_token, last_observed_at, provider_version FROM nodes WHERE node_id IN (",
            );
            for (0..chunk.len) |idx| {
                if (idx > 0) try sql_buf.append(self.alloc, ',');
                try sql_buf.append(self.alloc, '?');
            }
            try sql_buf.appendSlice(self.alloc, ") ORDER BY node_id;");

            const stmt = try prepare(self.db, sql_buf.items);
            defer _ = c.sqlite3_finalize(stmt);
            for (chunk, 0..) |id, idx| {
                try bindText(stmt, @intCast(idx + 1), id);
            }
            while (true) {
                const rc = c.sqlite3_step(stmt);
                if (rc == c.SQLITE_DONE) break;
                if (rc != c.SQLITE_ROW) return error.DatabaseError;
                try list.append(alloc, try readNodeRow(alloc, stmt, 0));
            }
        }
        return try list.toOwnedSlice(alloc);
    }

    fn listWalIntentsImpl(ptr: *anyopaque, alloc: Allocator) StoreError![]gs.WalIntentRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "SELECT intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at " ++
                "FROM wal_intents ORDER BY intent_id;",
        );
        defer _ = c.sqlite3_finalize(stmt);

        var out: std.ArrayList(gs.WalIntentRecord) = .empty;
        errdefer {
            for (out.items) |*w| w.deinit(alloc);
            out.deinit(alloc);
        }
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;

            const intent_id = try colText(alloc, stmt, 0);
            errdefer alloc.free(intent_id);
            const run_id = try colText(alloc, stmt, 1);
            errdefer alloc.free(run_id);
            const node_id = try colText(alloc, stmt, 2);
            errdefer alloc.free(node_id);
            const op_s = try colText(self.alloc, stmt, 3);
            defer self.alloc.free(op_s);
            const planned = try colOptText(alloc, stmt, 4);
            errdefer if (planned) |s| alloc.free(s);
            const started_at = c.sqlite3_column_int64(stmt, 5);
            const completed_at: ?i64 = if (c.sqlite3_column_type(stmt, 6) == c.SQLITE_NULL)
                null
            else
                c.sqlite3_column_int64(stmt, 6);

            try out.append(alloc, .{
                .intent_id = intent_id,
                .run_id = run_id,
                .node_id = node_id,
                .operation = try WalOperation.fromString(op_s),
                .planned_state_json = planned,
                .started_at = started_at,
                .completed_at = completed_at,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn upsertWalIntentsBatchImpl(ptr: *anyopaque, intents: []const gs.WalIntentRecord) StoreError!void {
        if (intents.len == 0) return;
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\INSERT INTO wal_intents (intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at)
            \\VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            \\ON CONFLICT(intent_id) DO UPDATE SET
            \\  run_id = excluded.run_id,
            \\  node_id = excluded.node_id,
            \\  operation = excluded.operation,
            \\  planned_state_json = excluded.planned_state_json,
            \\  started_at = excluded.started_at,
            \\  completed_at = excluded.completed_at;
        ;

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);

        for (intents) |w| {
            _ = c.sqlite3_reset(stmt);
            try bindText(stmt, 1, w.intent_id);
            try bindText(stmt, 2, w.run_id);
            try bindText(stmt, 3, w.node_id);
            try bindText(stmt, 4, w.operation.toString());
            try bindText(stmt, 5, w.planned_state_json);
            _ = c.sqlite3_bind_int64(stmt, 6, w.started_at);
            if (w.completed_at) |comp| {
                _ = c.sqlite3_bind_int64(stmt, 7, comp);
            } else {
                _ = c.sqlite3_bind_null(stmt, 7);
            }
            if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        }
        try execSimple(self.db, "COMMIT;");
    }

    fn listIdempotencyKeysImpl(ptr: *anyopaque, alloc: Allocator) StoreError![]gs.IdempotencyRecord {
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const stmt = try prepare(
            self.db,
            "SELECT idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at " ++
                "FROM idempotency_keys ORDER BY idempotency_key;",
        );
        defer _ = c.sqlite3_finalize(stmt);

        var out: std.ArrayList(gs.IdempotencyRecord) = .empty;
        errdefer {
            for (out.items) |*k| k.deinit(alloc);
            out.deinit(alloc);
        }
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return error.DatabaseError;

            const key = try colText(alloc, stmt, 0);
            errdefer alloc.free(key);
            const fp = try colText(alloc, stmt, 1);
            errdefer alloc.free(fp);
            const status = try colText(alloc, stmt, 2);
            errdefer alloc.free(status);
            const rp = try colText(alloc, stmt, 3);
            errdefer alloc.free(rp);
            const run_id = try colText(alloc, stmt, 4);
            errdefer alloc.free(run_id);
            const resp = try colOptText(alloc, stmt, 5);
            errdefer if (resp) |s| alloc.free(s);
            const created_at = c.sqlite3_column_int64(stmt, 6);
            const expires_at = c.sqlite3_column_int64(stmt, 7);

            try out.append(alloc, .{
                .idempotency_key = key,
                .request_fingerprint = fp,
                .status = status,
                .recovery_point = rp,
                .run_id = run_id,
                .response_json = resp,
                .created_at = created_at,
                .expires_at = expires_at,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn upsertIdempotencyKeysBatchImpl(ptr: *anyopaque, keys: []const gs.IdempotencyRecord) StoreError!void {
        if (keys.len == 0) return;
        const self = fromPtr(ptr);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\INSERT INTO idempotency_keys (idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at)
            \\VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            \\ON CONFLICT(idempotency_key) DO UPDATE SET
            \\  request_fingerprint = excluded.request_fingerprint,
            \\  status = excluded.status,
            \\  recovery_point = excluded.recovery_point,
            \\  run_id = excluded.run_id,
            \\  response_json = excluded.response_json,
            \\  created_at = excluded.created_at,
            \\  expires_at = excluded.expires_at;
        ;

        try execSimple(self.db, "BEGIN IMMEDIATE;");
        errdefer execSimple(self.db, "ROLLBACK;") catch {};

        const stmt = try prepare(self.db, sql);
        defer _ = c.sqlite3_finalize(stmt);

        for (keys) |k| {
            _ = c.sqlite3_reset(stmt);
            try bindText(stmt, 1, k.idempotency_key);
            try bindText(stmt, 2, k.request_fingerprint);
            try bindText(stmt, 3, k.status);
            try bindText(stmt, 4, k.recovery_point);
            try bindText(stmt, 5, k.run_id);
            try bindText(stmt, 6, k.response_json);
            _ = c.sqlite3_bind_int64(stmt, 7, k.created_at);
            _ = c.sqlite3_bind_int64(stmt, 8, k.expires_at);
            if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.DatabaseError;
        }
        try execSimple(self.db, "COMMIT;");
    }
};

test "sqlite GraphStore recursive CTE subgraph locking and fencing tokens" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const sqlite = try SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    // Build A -> B -> C and disjoint D.
    for ([_][]const u8{ "A", "B", "C", "D" }) |id| {
        try store.upsertNode(.{
            .node_id = id,
            .account_id = if (std.mem.eql(u8, id, "D")) "222233334444" else "111122223333",
            .region = "eu-north-1",
            .provider_key = "aws:test",
            .type_name = "aws_s3_bucket",
            .desired_config_json = "{}",
        });
    }
    try store.replaceEdgesForNode("B", &.{.{ .from_node_id = "A", .to_node_id = "B", .edge_kind = "REF_ATTR", .ref_path = "id" }});
    try store.replaceEdgesForNode("C", &.{.{ .from_node_id = "B", .to_node_id = "C", .edge_kind = "REF_ATTR", .ref_path = "id" }});

    // Runner 1 locks seed ["A"] -> locks transitive subgraph {A, B, C}.
    var lease1 = try store.acquireSubgraphLease(alloc, &.{"A"}, "run-1", 1000, 30);
    defer lease1.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 3), lease1.locked_node_ids.len);
    try std.testing.expectEqual(@as(i64, 1), lease1.fencing_token);

    // Runner 2 can concurrently lock disjoint node D with zero lock wait!
    var lease2 = try store.acquireSubgraphLease(alloc, &.{"D"}, "run-2", 1000, 30);
    defer lease2.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), lease2.locked_node_ids.len);

    // Runner 3 attempting to lock C collides with Runner 1's active subgraph lease!
    try std.testing.expectError(error.SubgraphLocked, store.acquireSubgraphLease(alloc, &.{"C"}, "run-3", 1010, 30));

    // After lease expires (t = 1031), Runner 3 acquires with fencing_token = 2.
    var lease3 = try store.acquireSubgraphLease(alloc, &.{"A"}, "run-3", 1031, 30);
    defer lease3.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 2), lease3.fencing_token);

    // Zombie Runner 1 attempting to commit with stale token 1 MUST be rejected!
    try std.testing.expectError(
        error.FencingTokenMismatch,
        store.commitApplyIntent("intent-stale", "A", lease1.fencing_token, "{}", "{\"id\":\"stale\"}", null, null, 1, null, 1032),
    );
}
