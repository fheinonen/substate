const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const pq = @import("libpq");
const gs = @import("graph_store.zig");

const schema_sql: [:0]const u8 =
    \\CREATE TABLE IF NOT EXISTS nodes (
    \\    node_id TEXT PRIMARY KEY,
    \\    account_id TEXT NOT NULL,
    \\    region TEXT NOT NULL,
    \\    provider_key TEXT NOT NULL,
    \\    provider_version TEXT,
    \\    type_name TEXT NOT NULL,
    \\    schema_version BIGINT NOT NULL DEFAULT 0,
    \\    desired_config_json TEXT,
    \\    live_state_json TEXT,
    \\    private_state_blob TEXT,
    \\    identity_json TEXT,
    \\    status TEXT NOT NULL DEFAULT 'CLEAN',
    \\    fencing_token BIGINT NOT NULL DEFAULT 0,
    \\    last_observed_at BIGINT NOT NULL DEFAULT 0
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_account ON nodes(account_id);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_acct_status ON nodes(account_id, status);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_acct_region_status ON nodes(account_id, region, status);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_status_obs ON nodes(status, last_observed_at);
    \\CREATE TABLE IF NOT EXISTS edges (
    \\    from_node_id TEXT NOT NULL,
    \\    to_node_id TEXT NOT NULL,
    \\    edge_kind TEXT NOT NULL,
    \\    ref_path TEXT NOT NULL DEFAULT '',
    \\    PRIMARY KEY (from_node_id, to_node_id, edge_kind, ref_path)
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_edges_from ON edges(from_node_id);
    \\CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_node_id);
    \\CREATE TABLE IF NOT EXISTS wal_intents (
    \\    intent_id TEXT PRIMARY KEY,
    \\    run_id TEXT NOT NULL,
    \\    node_id TEXT NOT NULL,
    \\    operation TEXT NOT NULL,
    \\    planned_state_json TEXT,
    \\    started_at BIGINT NOT NULL,
    \\    completed_at BIGINT
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_wal_node_open ON wal_intents(node_id) WHERE completed_at IS NULL;
    \\CREATE INDEX IF NOT EXISTS idx_wal_node_comp_start ON wal_intents(node_id, completed_at, started_at DESC);
    \\CREATE TABLE IF NOT EXISTS leases (
    \\    node_id TEXT PRIMARY KEY,
    \\    run_id TEXT NOT NULL,
    \\    fencing_token BIGINT NOT NULL,
    \\    expires_at BIGINT NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_leases_run ON leases(run_id);
    \\CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at);
    \\CREATE INDEX IF NOT EXISTS idx_leases_run_fence_exp ON leases(run_id, fencing_token, expires_at);
    \\CREATE SEQUENCE IF NOT EXISTS substate_fencing_seq;
    \\CREATE TABLE IF NOT EXISTS idempotency_keys (
    \\    idempotency_key TEXT PRIMARY KEY,
    \\    request_fingerprint TEXT NOT NULL,
    \\    status TEXT NOT NULL,
    \\    recovery_point TEXT NOT NULL,
    \\    run_id TEXT NOT NULL,
    \\    response_json TEXT,
    \\    created_at BIGINT NOT NULL,
    \\    expires_at BIGINT NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_idem_expires ON idempotency_keys(expires_at);
    \\CREATE INDEX IF NOT EXISTS idx_idem_status_exp ON idempotency_keys(status, expires_at);
    \\CREATE TABLE IF NOT EXISTS observer_heartbeats (
    \\    observer_id TEXT PRIMARY KEY,
    \\    mode TEXT NOT NULL,
    \\    sqs_enabled INTEGER NOT NULL DEFAULT 0,
    \\    last_heartbeat_at BIGINT NOT NULL,
    \\    last_sweep_at BIGINT NOT NULL DEFAULT 0,
    \\    expires_at BIGINT NOT NULL,
    \\    scope_provider TEXT NOT NULL DEFAULT '',
    \\    scope_account TEXT NOT NULL DEFAULT '',
    \\    scope_region TEXT NOT NULL DEFAULT ''
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_observer_expires ON observer_heartbeats(expires_at);
    \\CREATE TABLE IF NOT EXISTS reconcile_pauses (
    \\    prefix TEXT PRIMARY KEY,
    \\    reason TEXT NOT NULL DEFAULT '',
    \\    created_at BIGINT NOT NULL,
    \\    expires_at BIGINT NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_reconcile_pauses_exp ON reconcile_pauses(expires_at);
    \\CREATE TABLE IF NOT EXISTS node_external_ids (
    \\    account_id TEXT NOT NULL,
    \\    external_id TEXT NOT NULL,
    \\    node_id TEXT NOT NULL,
    \\    PRIMARY KEY (account_id, external_id, node_id)
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_node_ext_ids_node ON node_external_ids(node_id);
    \\ALTER TABLE nodes ADD COLUMN IF NOT EXISTS provider_version TEXT;
    \\ALTER TABLE observer_heartbeats ADD COLUMN IF NOT EXISTS scope_provider TEXT NOT NULL DEFAULT '';
    \\ALTER TABLE observer_heartbeats ADD COLUMN IF NOT EXISTS scope_account TEXT NOT NULL DEFAULT '';
    \\ALTER TABLE observer_heartbeats ADD COLUMN IF NOT EXISTS scope_region TEXT NOT NULL DEFAULT '';
;

const ParsedUrl = struct {
    /// libpq-ready null-terminated conninfo URI (with `pool_max` stripped and keepalive/connect_timeout defaults added).
    conninfo_z: [:0]u8,
    pool_max: usize,

    fn deinit(self: *ParsedUrl, alloc: Allocator) void {
        alloc.free(self.conninfo_z);
    }
};

/// Validates a PostgreSQL URL, extracts `pool_max` (or `$SUBSTATE_PG_POOL_MAX`, clamped to 1..16),
/// strips `pool_max` before handing off to `libpq`, and injects sensible `connect_timeout` /
/// TCP `keepalives` defaults if not already specified.
fn prepareLibpqConninfo(alloc: Allocator, url: []const u8) !ParsedUrl {
    if (!std.mem.startsWith(u8, url, "postgres://") and !std.mem.startsWith(u8, url, "postgresql://")) {
        return error.InvalidPostgresUrl;
    }

    var pool_max: usize = 4;
    if (std.c.getenv("SUBSTATE_PG_POOL_MAX")) |env_p| {
        if (std.fmt.parseInt(usize, std.mem.span(env_p), 10)) |v| {
            pool_max = @min(@max(v, 1), 16);
        } else |_| {}
    }

    var base = url;
    var query: []const u8 = "";
    if (std.mem.indexOfScalar(u8, url, '?')) |q| {
        base = url[0..q];
        query = url[q + 1 ..];
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.appendSlice(alloc, base);

    var has_query = false;
    var has_connect_timeout = false;
    var has_keepalives = false;

    if (query.len > 0) {
        var it = std.mem.splitScalar(u8, query, '&');
        while (it.next()) |kv| {
            if (kv.len == 0) continue;
            if (std.mem.indexOfScalar(u8, kv, '=')) |eq| {
                const k = kv[0..eq];
                const v = kv[eq + 1 ..];
                if (std.mem.eql(u8, k, "pool_max")) {
                    if (std.fmt.parseInt(usize, v, 10)) |pm| {
                        pool_max = @min(@max(pm, 1), 16);
                    } else |_| {}
                    continue; // strip custom pool_max before passing to libpq
                }
                if (std.mem.eql(u8, k, "connect_timeout")) has_connect_timeout = true;
                if (std.mem.eql(u8, k, "keepalives")) has_keepalives = true;
            }
            try out.append(alloc, if (has_query) '&' else '?');
            try out.appendSlice(alloc, kv);
            has_query = true;
        }
    }

    if (!has_connect_timeout) {
        try out.appendSlice(alloc, if (has_query) "&connect_timeout=10" else "?connect_timeout=10");
        has_query = true;
    }
    if (!has_keepalives) {
        try out.appendSlice(alloc, if (has_query) "&keepalives=1&keepalives_idle=30" else "?keepalives=1&keepalives_idle=30");
        has_query = true;
    }

    return .{
        .conninfo_z = try out.toOwnedSliceSentinel(alloc, 0),
        .pool_max = pool_max,
    };
}

const PgResult = struct {
    res: *pq.PGresult,

    fn deinit(self: *PgResult) void {
        pq.PQclear(self.res);
    }

    fn status(self: *const PgResult) pq.ExecStatusType {
        return pq.PQresultStatus(self.res);
    }

    fn isOk(self: *const PgResult) bool {
        const st = self.status();
        return st == pq.PGRES_COMMAND_OK or st == pq.PGRES_TUPLES_OK;
    }

    fn sqlstate(self: *const PgResult) ?[]const u8 {
        const ptr = pq.PQresultErrorField(self.res, pq.PG_DIAG_SQLSTATE) orelse return null;
        return std.mem.span(ptr);
    }

    fn isSerializationRetry(self: *const PgResult) bool {
        const st = self.sqlstate() orelse return false;
        return std.mem.eql(u8, st, "40001") or std.mem.eql(u8, st, "40P01");
    }

    fn isUniqueViolation(self: *const PgResult) bool {
        const st = self.sqlstate() orelse return false;
        return std.mem.eql(u8, st, "23505");
    }

    fn rowsAffected(self: *const PgResult) i64 {
        const ptr = pq.PQcmdTuples(self.res) orelse return 0;
        const s = std.mem.span(ptr);
        if (s.len == 0) return 0;
        return std.fmt.parseInt(i64, s, 10) catch 0;
    }

    fn numRows(self: *const PgResult) usize {
        const n = pq.PQntuples(self.res);
        return if (n > 0) @intCast(n) else 0;
    }

    fn numCols(self: *const PgResult) usize {
        const n = pq.PQnfields(self.res);
        return if (n > 0) @intCast(n) else 0;
    }

    fn getOpt(self: *const PgResult, row: usize, col: usize) ?[]const u8 {
        const r: c_int = @intCast(row);
        const c: c_int = @intCast(col);
        if (pq.PQgetisnull(self.res, r, c) != 0) return null;
        const ptr = pq.PQgetvalue(self.res, r, c) orelse return null;
        const len = pq.PQgetlength(self.res, r, c);
        if (len <= 0) return "";
        return ptr[0..@intCast(len)];
    }
};

const PgConn = struct {
    raw: *pq.PGconn,

    fn connect(conninfo_z: [:0]const u8) !PgConn {
        const raw = pq.PQconnectdb(conninfo_z.ptr) orelse return error.OutOfMemory;
        if (pq.PQstatus(raw) != pq.CONNECTION_OK) {
            pq.PQfinish(raw);
            return error.DatabaseError;
        }
        return .{ .raw = raw };
    }

    fn deinit(self: *PgConn) void {
        pq.PQfinish(self.raw);
    }

    fn isConnBroken(self: *const PgConn) bool {
        return pq.PQstatus(self.raw) != pq.CONNECTION_OK;
    }

    fn execSimple(self: *PgConn, sql: [:0]const u8) !PgResult {
        const r = pq.PQexec(self.raw, sql.ptr) orelse return error.DatabaseError;
        return .{ .res = r };
    }

    fn queryParams(self: *PgConn, alloc: Allocator, sql: [:0]const u8, params: []const ?[]const u8) !PgResult {
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const a = arena.allocator();

        const c_vals = try a.alloc([*c]const u8, params.len);
        for (params, 0..) |p, idx| {
            if (p) |slice| {
                const z = try a.dupeSentinel(u8, slice, 0);
                c_vals[idx] = z.ptr;
            } else {
                c_vals[idx] = null;
            }
        }
        const r = pq.PQexecParams(
            self.raw,
            sql.ptr,
            @intCast(params.len),
            null,
            if (params.len > 0) c_vals.ptr else null,
            null,
            null,
            0,
        ) orelse return error.DatabaseError;
        return .{ .res = r };
    }
};

/// Production PostgreSQL GraphStore backend powered by official C `libpq` bindings (`zig translate-c`).
/// Provides full production TLS/mTLS (`sslmode`, `sslrootcert`, `sslcert`, `sslkey`),
/// `SCRAM-SHA-256` / `SCRAM-SHA-256-PLUS` channel binding, bounded connection pooling,
/// server clock-skew calibration, recursive CTE subgraph locking in SERIALIZABLE transactions,
/// and monotonic fencing tokens.
pub const PostgresStore = struct {
    alloc: Allocator,
    io: Io,
    conninfo_z: [:0]u8,
    max_conns: usize = 4,
    total_conns: usize = 0,
    idle_conns: std.ArrayList(*PgConn) = .empty,
    pool_mu: Io.Mutex = .init,
    pool_cond: Io.Condition = .init,
    clock_skew_sec: std.atomic.Value(i64) = .init(0),

    const PooledConn = struct {
        store: *PostgresStore,
        conn: *PgConn,
        healthy: bool = true,

        fn release(self: *PooledConn) void {
            self.store.releaseConn(self.conn, self.healthy and !self.conn.isConnBroken());
        }

        fn execSimple(self: *PooledConn, sql: [:0]const u8) !PgResult {
            const res = self.conn.execSimple(sql) catch |err| {
                self.healthy = false;
                return err;
            };
            if (self.conn.isConnBroken()) self.healthy = false;
            return res;
        }

        fn queryParams(self: *PooledConn, sql: [:0]const u8, params: []const ?[]const u8) !PgResult {
            const res = self.conn.queryParams(self.store.alloc, sql, params) catch |err| {
                self.healthy = false;
                return err;
            };
            if (self.conn.isConnBroken()) self.healthy = false;
            return res;
        }

        fn execSimpleRetry(self: *PooledConn, sql: [:0]const u8) !PgResult {
            var res = self.conn.execSimple(sql) catch {
                self.store.reconnectConn(self.conn) catch |err| {
                    self.healthy = false;
                    return err;
                };
                return self.execSimple(sql);
            };
            if (!res.isOk() and self.conn.isConnBroken()) {
                res.deinit();
                self.store.reconnectConn(self.conn) catch |err| {
                    self.healthy = false;
                    return err;
                };
                return self.execSimple(sql);
            }
            return res;
        }

        fn queryParamsRetry(self: *PooledConn, sql: [:0]const u8, params: []const ?[]const u8) !PgResult {
            var res = self.conn.queryParams(self.store.alloc, sql, params) catch {
                self.store.reconnectConn(self.conn) catch |err| {
                    self.healthy = false;
                    return err;
                };
                return self.queryParams(sql, params);
            };
            if (!res.isOk() and self.conn.isConnBroken()) {
                res.deinit();
                self.store.reconnectConn(self.conn) catch |err| {
                    self.healthy = false;
                    return err;
                };
                return self.queryParams(sql, params);
            }
            return res;
        }

        fn rollbackQuiet(self: *PooledConn) void {
            var r = self.conn.execSimple("ROLLBACK") catch {
                self.healthy = false;
                return;
            };
            r.deinit();
            if (self.conn.isConnBroken()) self.healthy = false;
        }

        fn execChecked(self: *PooledConn, sql: [:0]const u8) gs.StoreError!void {
            var r = self.execSimple(sql) catch return error.DatabaseError;
            defer r.deinit();
            if (!r.isOk()) return error.DatabaseError;
        }

        fn queryChecked(self: *PooledConn, sql: [:0]const u8, params: []const ?[]const u8) gs.StoreError!void {
            var r = self.queryParams(sql, params) catch return error.DatabaseError;
            defer r.deinit();
            if (!r.isOk()) return error.DatabaseError;
        }
    };

    pub fn init(alloc: Allocator, io: Io, url: []const u8) !*PostgresStore {
        var parsed = try prepareLibpqConninfo(alloc, url);
        errdefer parsed.deinit(alloc);

        const self = try alloc.create(PostgresStore);
        errdefer alloc.destroy(self);

        self.* = .{
            .alloc = alloc,
            .io = io,
            .conninfo_z = parsed.conninfo_z,
            .max_conns = parsed.pool_max,
        };
        errdefer self.closeAllIdle();

        // Eagerly establish the first connection so auth/TLS/network errors fail fast,
        // and bootstrap schema + composite indexes safely under concurrent multi-runner startup.
        var pc = try self.acquirePooled();
        defer pc.release();

        // Fast lock-free check: skip DDL entirely when all tables and migrated columns already exist.
        var need_bootstrap = true;
        {
            var chk = try pc.execSimple(
                "SELECT 1 FROM information_schema.columns " ++
                    "WHERE table_schema = current_schema() AND table_name = 'nodes' AND column_name = 'provider_version' " ++
                    "AND to_regclass('reconcile_pauses') IS NOT NULL " ++
                    "AND to_regclass('observer_heartbeats') IS NOT NULL",
            );
            defer chk.deinit();
            if (chk.isOk() and chk.numRows() > 0) {
                need_bootstrap = false;
            }
        }

        if (need_bootstrap) {
            try pc.execChecked("BEGIN");
            errdefer pc.rollbackQuiet();
            // Serialize concurrent cold schema initialization across parallel runners so
            // CREATE TABLE IF NOT EXISTS / ALTER TABLE never deadlock or collide on pg_type.
            try pc.execChecked("SELECT pg_advisory_xact_lock(738291401)");
            var res = try pc.execSimple(schema_sql);
            defer res.deinit();
            if (!res.isOk()) return error.DatabaseError;
            try pc.execChecked("COMMIT");
        }

        return self;
    }

    fn closeAllIdle(self: *PostgresStore) void {
        for (self.idle_conns.items) |c| {
            c.deinit();
            self.alloc.destroy(c);
        }
        self.idle_conns.deinit(self.alloc);
        self.idle_conns = .empty;
        self.total_conns = 0;
    }

    pub fn deinit(self: *PostgresStore) void {
        self.pool_mu.lockUncancelable(self.io);
        self.closeAllIdle();
        self.pool_mu.unlock(self.io);
        self.alloc.free(self.conninfo_z);
        self.alloc.destroy(self);
    }

    fn localNowSeconds(io: Io) i64 {
        const ts = Io.Clock.real.now(io);
        return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_s));
    }

    fn configureConnAndClock(self: *PostgresStore, conn: *PgConn) !void {
        // Bound lock waits and query execution time so a single slow query or lock pile-up
        // never exhausts connection capacity.
        {
            var rto = try conn.execSimple("SET lock_timeout = '5s'; SET statement_timeout = '30s'; SET client_min_messages = warning;");
            defer rto.deinit();
            if (!rto.isOk()) return error.DatabaseError;
        }
        // Calibrate server-vs-client clock skew so leases and idempotency expiries follow
        // PostgreSQL's authoritative clock even if a runner host drifts.
        if (conn.execSimple("SELECT EXTRACT(EPOCH FROM clock_timestamp())::bigint")) |res_val| {
            var rclk = res_val;
            defer rclk.deinit();
            if (rclk.isOk() and rclk.numRows() > 0) {
                if (rclk.getOpt(0, 0)) |srv_s| {
                    const srv_now = std.fmt.parseInt(i64, srv_s, 10) catch 0;
                    if (srv_now >= 1_000_000_000) {
                        const loc_now = localNowSeconds(self.io);
                        self.clock_skew_sec.store(srv_now - loc_now, .release);
                    }
                }
            }
        } else |_| {}
    }

    /// Compensates client-clock skew for real epoch timestamps while preserving synthetic test timestamps.
    fn adjustNow(self: *const PostgresStore, now_sec: i64) i64 {
        if (now_sec >= 1_000_000_000) return now_sec + self.clock_skew_sec.load(.acquire);
        return now_sec;
    }

    fn acquirePooled(self: *PostgresStore) !PooledConn {
        self.pool_mu.lockUncancelable(self.io);
        while (self.idle_conns.items.len == 0 and self.total_conns >= self.max_conns) {
            self.pool_cond.waitUncancelable(self.io, &self.pool_mu);
        }
        if (self.idle_conns.items.len > 0) {
            const c = self.idle_conns.pop().?;
            self.pool_mu.unlock(self.io);
            return .{ .store = self, .conn = c };
        }
        self.total_conns += 1;
        self.pool_mu.unlock(self.io);

        const c = self.alloc.create(PgConn) catch |err| {
            self.pool_mu.lockUncancelable(self.io);
            self.total_conns -= 1;
            self.pool_cond.signal(self.io);
            self.pool_mu.unlock(self.io);
            return err;
        };
        c.* = PgConn.connect(self.conninfo_z) catch |err| {
            self.alloc.destroy(c);
            self.pool_mu.lockUncancelable(self.io);
            self.total_conns -= 1;
            self.pool_cond.signal(self.io);
            self.pool_mu.unlock(self.io);
            return err;
        };
        self.configureConnAndClock(c) catch |err| {
            c.deinit();
            self.alloc.destroy(c);
            self.pool_mu.lockUncancelable(self.io);
            self.total_conns -= 1;
            self.pool_cond.signal(self.io);
            self.pool_mu.unlock(self.io);
            return err;
        };
        return .{ .store = self, .conn = c };
    }

    fn releaseConn(self: *PostgresStore, conn: *PgConn, healthy: bool) void {
        // Never return a broken or mid-transaction (PQTRANS_INTRANS / PQTRANS_INERROR / PQTRANS_ACTIVE)
        // connection to the idle pool; closing it rolls back any uncommitted server-side transaction.
        const reusable = healthy and
            !conn.isConnBroken() and
            pq.PQtransactionStatus(conn.raw) == pq.PQTRANS_IDLE;
        if (!reusable) {
            conn.deinit();
            self.alloc.destroy(conn);
            self.pool_mu.lockUncancelable(self.io);
            if (self.total_conns > 0) self.total_conns -= 1;
            self.pool_cond.signal(self.io);
            self.pool_mu.unlock(self.io);
            return;
        }
        self.pool_mu.lockUncancelable(self.io);
        self.idle_conns.append(self.alloc, conn) catch {
            if (self.total_conns > 0) self.total_conns -= 1;
            self.pool_cond.signal(self.io);
            self.pool_mu.unlock(self.io);
            conn.deinit();
            self.alloc.destroy(conn);
            return;
        };
        self.pool_cond.signal(self.io);
        self.pool_mu.unlock(self.io);
    }

    fn reconnectConn(self: *PostgresStore, conn: *PgConn) !void {
        // Connect & configure replacement BEFORE finishing old conn so a failed reconnect
        // never double-frees or leaves a dangling PGconn handle.
        var next = try PgConn.connect(self.conninfo_z);
        errdefer next.deinit();
        try self.configureConnAndClock(&next);
        conn.deinit();
        conn.* = next;
    }

    pub fn execAdminSimple(self: *PostgresStore, sql: [:0]const u8) !void {
        var pc = try self.acquirePooled();
        defer pc.release();
        var res = try pc.execSimpleRetry(sql);
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
    }

    pub fn graphStore(self: *PostgresStore) gs.GraphStore {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = gs.GraphStore.VTable{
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

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn fmtInt(buf: *[32]u8, v: i64) []const u8 {
        return std.fmt.bufPrint(buf, "{d}", .{v}) catch "0";
    }

    fn buildPgTextArrayLiteral(alloc: Allocator, items: []const []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        try out.append(alloc, '{');
        for (items, 0..) |s, i| {
            if (i > 0) try out.append(alloc, ',');
            try out.append(alloc, '"');
            for (s) |ch| {
                if (ch == '"' or ch == '\\') try out.append(alloc, '\\');
                try out.append(alloc, ch);
            }
            try out.append(alloc, '"');
        }
        try out.append(alloc, '}');
        return try out.toOwnedSlice(alloc);
    }

    fn syncExternalIdsOn(
        alloc: Allocator,
        pc: *PooledConn,
        node_id: []const u8,
        account_id_opt: ?[]const u8,
        live_state_json: ?[]const u8,
        identity_json: ?[]const u8,
    ) gs.StoreError!void {
        {
            const p = [_]?[]const u8{node_id};
            var rdel = pc.queryParams("DELETE FROM node_external_ids WHERE node_id = $1", &p) catch return error.DatabaseError;
            defer rdel.deinit();
            if (!rdel.isOk()) return error.DatabaseError;
        }
        if (live_state_json == null and identity_json == null) return;
        const ext_ids = try gs.extractNodeExternalIds(alloc, live_state_json, identity_json);
        defer {
            for (ext_ids) |s| alloc.free(s);
            alloc.free(ext_ids);
        }
        if (ext_ids.len == 0) return;

        const arr_lit = try buildPgTextArrayLiteral(alloc, ext_ids);
        defer alloc.free(arr_lit);

        if (account_id_opt) |acc| {
            const p = [_]?[]const u8{ acc, arr_lit, node_id };
            var rins = pc.queryParams(
                "INSERT INTO node_external_ids (account_id, external_id, node_id) " ++
                    "SELECT $1, u.eid, $3 FROM UNNEST($2::text[]) AS u(eid) " ++
                    "ON CONFLICT DO NOTHING",
                &p,
            ) catch return error.DatabaseError;
            defer rins.deinit();
            if (!rins.isOk()) return error.DatabaseError;
        } else {
            const p = [_]?[]const u8{ node_id, arr_lit };
            var rins = pc.queryParams(
                "INSERT INTO node_external_ids (account_id, external_id, node_id) " ++
                    "SELECT n.account_id, u.eid, n.node_id FROM nodes n, UNNEST($2::text[]) AS u(eid) " ++
                    "WHERE n.node_id = $1 ON CONFLICT DO NOTHING",
                &p,
            ) catch return error.DatabaseError;
            defer rins.deinit();
            if (!rins.isOk()) return error.DatabaseError;
        }
    }

    fn rowToNode(alloc: Allocator, res: *const PgResult, row: usize, offset: usize) gs.StoreError!gs.NodeRecord {
        if (res.numCols() < offset + 14) return error.DatabaseError;
        const node_id = try alloc.dupe(u8, res.getOpt(row, offset + 0) orelse "");
        errdefer alloc.free(node_id);
        const account_id = try alloc.dupe(u8, res.getOpt(row, offset + 1) orelse "");
        errdefer alloc.free(account_id);
        const region = try alloc.dupe(u8, res.getOpt(row, offset + 2) orelse "");
        errdefer alloc.free(region);
        const provider_key = try alloc.dupe(u8, res.getOpt(row, offset + 3) orelse "");
        errdefer alloc.free(provider_key);
        const type_name = try alloc.dupe(u8, res.getOpt(row, offset + 4) orelse "");
        errdefer alloc.free(type_name);
        const schema_ver = std.fmt.parseInt(i64, res.getOpt(row, offset + 5) orelse "0", 10) catch 0;
        const desired_cfg = if (res.getOpt(row, offset + 6)) |s| try alloc.dupe(u8, s) else null;
        errdefer if (desired_cfg) |s| alloc.free(s);
        const live_state = if (res.getOpt(row, offset + 7)) |s| try alloc.dupe(u8, s) else null;
        errdefer if (live_state) |s| alloc.free(s);
        const priv_blob = if (res.getOpt(row, offset + 8)) |s| try alloc.dupe(u8, s) else null;
        errdefer if (priv_blob) |s| alloc.free(s);
        const ident_json = if (res.getOpt(row, offset + 9)) |s| try alloc.dupe(u8, s) else null;
        errdefer if (ident_json) |s| alloc.free(s);
        const status = try gs.NodeStatus.fromString(res.getOpt(row, offset + 10) orelse "CLEAN");
        const fence = std.fmt.parseInt(i64, res.getOpt(row, offset + 11) orelse "0", 10) catch 0;
        const last_obs = std.fmt.parseInt(i64, res.getOpt(row, offset + 12) orelse "0", 10) catch 0;
        const prov_ver = if (res.getOpt(row, offset + 13)) |s| try alloc.dupe(u8, s) else null;
        errdefer if (prov_ver) |s| alloc.free(s);

        return .{
            .node_id = node_id,
            .account_id = account_id,
            .region = region,
            .provider_key = provider_key,
            .provider_version = prov_ver,
            .type_name = type_name,
            .schema_version = schema_ver,
            .desired_config_json = desired_cfg,
            .live_state_json = live_state,
            .private_state_blob = priv_blob,
            .identity_json = ident_json,
            .status = status,
            .fencing_token = fence,
            .last_observed_at = last_obs,
        };
    }

    const upsert_node_sql: [:0]const u8 =
        \\INSERT INTO nodes (
        \\  node_id, account_id, region, provider_key, type_name, schema_version,
        \\  desired_config_json, live_state_json, private_state_blob, identity_json,
        \\  status, fencing_token, last_observed_at, provider_version
        \\) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
        \\ON CONFLICT(node_id) DO UPDATE SET
        \\  account_id = EXCLUDED.account_id,
        \\  region = EXCLUDED.region,
        \\  provider_key = EXCLUDED.provider_key,
        \\  type_name = EXCLUDED.type_name,
        \\  schema_version = CASE WHEN EXCLUDED.schema_version > 0 THEN EXCLUDED.schema_version ELSE nodes.schema_version END,
        \\  desired_config_json = COALESCE(EXCLUDED.desired_config_json, nodes.desired_config_json),
        \\  live_state_json = COALESCE(EXCLUDED.live_state_json, nodes.live_state_json),
        \\  private_state_blob = COALESCE(EXCLUDED.private_state_blob, nodes.private_state_blob),
        \\  identity_json = COALESCE(EXCLUDED.identity_json, nodes.identity_json),
        \\  status = CASE WHEN nodes.status = 'IN_FLIGHT' THEN nodes.status ELSE EXCLUDED.status END,
        \\  fencing_token = GREATEST(nodes.fencing_token, EXCLUDED.fencing_token),
        \\  last_observed_at = CASE WHEN EXCLUDED.last_observed_at > 0 THEN EXCLUDED.last_observed_at ELSE nodes.last_observed_at END,
        \\  provider_version = COALESCE(EXCLUDED.provider_version, nodes.provider_version)
    ;

    fn execUpsertNodeOn(alloc: Allocator, pc: *PooledConn, node: gs.NodeRecord, allow_retry: bool) gs.StoreError!void {
        var b1: [32]u8 = undefined;
        var b2: [32]u8 = undefined;
        var b3: [32]u8 = undefined;
        const params = [_]?[]const u8{
            node.node_id,
            node.account_id,
            node.region,
            node.provider_key,
            node.type_name,
            fmtInt(&b1, node.schema_version),
            node.desired_config_json,
            node.live_state_json,
            node.private_state_blob,
            node.identity_json,
            node.status.toString(),
            fmtInt(&b2, node.fencing_token),
            fmtInt(&b3, node.last_observed_at),
            node.provider_version,
        };
        var res = (if (allow_retry)
            pc.queryParamsRetry(upsert_node_sql, &params)
        else
            pc.queryParams(upsert_node_sql, &params)) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        if (node.live_state_json != null or node.identity_json != null) {
            try syncExternalIdsOn(alloc, pc, node.node_id, node.account_id, node.live_state_json, node.identity_json);
        }
    }

    fn upsertNodeImpl(ptr: *anyopaque, node: gs.NodeRecord) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();
        return execUpsertNodeOn(self.alloc, &pc, node, true);
    }

    fn upsertNodesBatchImpl(ptr: *anyopaque, nodes: []const gs.NodeRecord) gs.StoreError!void {
        if (nodes.len == 0) return;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var rbeg = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        if (!rbeg.isOk()) return error.DatabaseError;
        errdefer pc.rollbackQuiet();

        for (nodes) |n| try execUpsertNodeOn(self.alloc, &pc, n, false);

        var rcom = pc.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (!rcom.isOk()) return error.DatabaseError;
    }

    fn getNodeImpl(ptr: *anyopaque, alloc: Allocator, node_id: []const u8) gs.StoreError!?gs.NodeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const sql: [:0]const u8 =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes WHERE node_id = $1
        ;
        const params = [_]?[]const u8{node_id};
        var res = pc.queryParamsRetry(sql, &params) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        if (res.numRows() == 0) return null;
        return try rowToNode(alloc, &res, 0, 0);
    }

    fn getNodesByIdsImpl(ptr: *anyopaque, alloc: Allocator, node_ids: []const []const u8) gs.StoreError![]gs.NodeRecord {
        if (node_ids.len == 0) return try alloc.alloc(gs.NodeRecord, 0);
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const arr = buildPgTextArrayLiteral(self.alloc, node_ids) catch return error.OutOfMemory;
        defer self.alloc.free(arr);
        const sql: [:0]const u8 =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes WHERE node_id = ANY($1::text[]) ORDER BY node_id
        ;
        const params = [_]?[]const u8{arr};
        var res = pc.queryParamsRetry(sql, &params) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var list: std.ArrayList(gs.NodeRecord) = .empty;
        errdefer {
            for (list.items) |*n| n.deinit(alloc);
            list.deinit(alloc);
        }
        for (0..res.numRows()) |r| try list.append(alloc, try rowToNode(alloc, &res, r, 0));
        return try list.toOwnedSlice(alloc);
    }

    fn listNodesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.NodeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const sql: [:0]const u8 =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes ORDER BY node_id
        ;
        var res = pc.execSimpleRetry(sql) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var list: std.ArrayList(gs.NodeRecord) = .empty;
        errdefer {
            for (list.items) |*n| n.deinit(alloc);
            list.deinit(alloc);
        }
        for (0..res.numRows()) |r| try list.append(alloc, try rowToNode(alloc, &res, r, 0));
        return try list.toOwnedSlice(alloc);
    }

    fn listNodesByAccountImpl(ptr: *anyopaque, alloc: Allocator, account_id: []const u8) gs.StoreError![]gs.NodeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const sql: [:0]const u8 =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at, provider_version
            \\FROM nodes WHERE account_id = $1 ORDER BY node_id
        ;
        const params = [_]?[]const u8{account_id};
        var res = pc.queryParamsRetry(sql, &params) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var list: std.ArrayList(gs.NodeRecord) = .empty;
        errdefer {
            for (list.items) |*n| n.deinit(alloc);
            list.deinit(alloc);
        }
        for (0..res.numRows()) |r| try list.append(alloc, try rowToNode(alloc, &res, r, 0));
        return try list.toOwnedSlice(alloc);
    }

    fn replaceEdgesForNodeImpl(ptr: *anyopaque, to_node_id: []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        const ids = [_][]const u8{to_node_id};
        return replaceEdgesBatchImpl(ptr, &ids, edges);
    }

    fn replaceEdgesBatchImpl(ptr: *anyopaque, to_node_ids: []const []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        if (to_node_ids.len == 0 and edges.len == 0) return;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var rbeg = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        if (!rbeg.isOk()) return error.DatabaseError;
        errdefer pc.rollbackQuiet();

        if (to_node_ids.len > 0) {
            const arr = buildPgTextArrayLiteral(self.alloc, to_node_ids) catch return error.OutOfMemory;
            defer self.alloc.free(arr);
            const p = [_]?[]const u8{arr};
            var rdel = pc.queryParams("DELETE FROM edges WHERE to_node_id = ANY($1::text[])", &p) catch return error.DatabaseError;
            defer rdel.deinit();
            if (!rdel.isOk()) return error.DatabaseError;
        }
        for (edges) |e| {
            const p = [_]?[]const u8{ e.from_node_id, e.to_node_id, e.edge_kind, e.ref_path };
            var rins = pc.queryParams(
                "INSERT INTO edges (from_node_id, to_node_id, edge_kind, ref_path) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &p,
            ) catch return error.DatabaseError;
            defer rins.deinit();
            if (!rins.isOk()) return error.DatabaseError;
        }
        var rcom = pc.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (!rcom.isOk()) return error.DatabaseError;
    }

    fn listEdgesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.EdgeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var res = pc.execSimpleRetry("SELECT from_node_id, to_node_id, edge_kind, ref_path FROM edges ORDER BY from_node_id, to_node_id") catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var list: std.ArrayList(gs.EdgeRecord) = .empty;
        errdefer {
            for (list.items) |*e| e.deinit(alloc);
            list.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 4) continue;
            const from_id = try alloc.dupe(u8, res.getOpt(r, 0) orelse "");
            errdefer alloc.free(from_id);
            const to_id = try alloc.dupe(u8, res.getOpt(r, 1) orelse "");
            errdefer alloc.free(to_id);
            const kind = try alloc.dupe(u8, res.getOpt(r, 2) orelse "");
            errdefer alloc.free(kind);
            const rpath = try alloc.dupe(u8, res.getOpt(r, 3) orelse "");
            try list.append(alloc, .{
                .from_node_id = from_id,
                .to_node_id = to_id,
                .edge_kind = kind,
                .ref_path = rpath,
            });
        }
        return try list.toOwnedSlice(alloc);
    }

    fn computeSubgraphOn(self: *PostgresStore, pc: *PooledConn, alloc: Allocator, seed_node_ids: []const []const u8, allow_retry: bool) gs.StoreError![][]const u8 {
        if (seed_node_ids.len == 0) return try alloc.alloc([]const u8, 0);
        const arr = buildPgTextArrayLiteral(self.alloc, seed_node_ids) catch return error.OutOfMemory;
        defer self.alloc.free(arr);
        const sql: [:0]const u8 =
            \\WITH RECURSIVE sub(node_id) AS (
            \\  SELECT unnest($1::text[])
            \\  UNION
            \\  SELECT e.to_node_id FROM edges e INNER JOIN sub s ON e.from_node_id = s.node_id
            \\)
            \\SELECT DISTINCT node_id FROM sub ORDER BY node_id
        ;
        const p = [_]?[]const u8{arr};
        var res = (if (allow_retry)
            pc.queryParamsRetry(sql, &p)
        else
            pc.queryParams(sql, &p)) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |s| alloc.free(s);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.getOpt(r, 0)) |v| {
                try out.append(alloc, try alloc.dupe(u8, v));
            }
        }
        return try out.toOwnedSlice(alloc);
    }

    fn computeSubgraphImpl(ptr: *anyopaque, alloc: Allocator, seed_node_ids: []const []const u8) gs.StoreError![][]const u8 {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();
        return self.computeSubgraphOn(&pc, alloc, seed_node_ids, true);
    }

    fn acquireSubgraphLeaseImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        seed_node_ids: []const []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) gs.StoreError!gs.LeaseResult {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        const expires_at = eff_now + ttl_sec;
        var now_buf: [32]u8 = undefined;
        var exp_buf: [32]u8 = undefined;
        const now_s = fmtInt(&now_buf, eff_now);
        const exp_s = fmtInt(&exp_buf, expires_at);

        var attempt: usize = 0;
        while (attempt < 6) : (attempt += 1) {
            var rbeg = pc.execSimpleRetry("BEGIN ISOLATION LEVEL SERIALIZABLE") catch return error.DatabaseError;
            defer rbeg.deinit();
            if (!rbeg.isOk()) return error.DatabaseError;

            const subgraph = self.computeSubgraphOn(&pc, alloc, seed_node_ids, false) catch |err| {
                pc.rollbackQuiet();
                return err;
            };
            errdefer {
                for (subgraph) |id| alloc.free(id);
                alloc.free(subgraph);
            }

            if (subgraph.len == 0) {
                var rc = pc.execSimple("COMMIT") catch return error.DatabaseError;
                defer rc.deinit();
                return .{ .fencing_token = 0, .locked_node_ids = subgraph, .expires_at = expires_at };
            }

            const sub_arr = buildPgTextArrayLiteral(self.alloc, subgraph) catch {
                pc.rollbackQuiet();
                return error.OutOfMemory;
            };
            defer self.alloc.free(sub_arr);

            // 1. Prune expired leases scoped ONLY to our subgraph
            {
                const p = [_]?[]const u8{ sub_arr, now_s };
                var rdel = pc.queryParams(
                    "DELETE FROM leases WHERE node_id = ANY($1::text[]) AND expires_at <= $2::bigint",
                    &p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rdel.deinit();
                if (rdel.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (!rdel.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            // 2. Check for active conflicting leases across dirty subgraph + dependents
            {
                const p = [_]?[]const u8{ sub_arr, now_s, run_id };
                var rchk = pc.queryParams(
                    "SELECT node_id FROM leases WHERE node_id = ANY($1::text[]) AND expires_at > $2::bigint AND run_id <> $3 LIMIT 1",
                    &p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rchk.deinit();
                if (rchk.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (!rchk.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
                if (rchk.numRows() > 0) {
                    pc.rollbackQuiet();
                    return error.SubgraphLocked;
                }
            }

            // 3. Strictly monotonic fencing token
            var new_tok: i64 = 1;
            {
                const p = [_]?[]const u8{sub_arr};
                var rmax = pc.queryParams(
                    \\SELECT GREATEST(
                    \\  nextval('substate_fencing_seq'),
                    \\  COALESCE((SELECT MAX(fencing_token) FROM nodes WHERE node_id = ANY($1::text[])), 0) + 1,
                    \\  COALESCE((SELECT MAX(fencing_token) FROM leases WHERE node_id = ANY($1::text[])), 0) + 1
                    \\)
                , &p) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rmax.deinit();
                if (rmax.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (!rmax.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
                if (rmax.numRows() > 0) {
                    if (rmax.getOpt(0, 0)) |v| {
                        new_tok = std.fmt.parseInt(i64, v, 10) catch 1;
                    }
                }
            }
            var tok_buf: [32]u8 = undefined;
            const tok_s = fmtInt(&tok_buf, new_tok);

            // 4. Acquire leases & advance fencing_token atomically
            {
                const p = [_]?[]const u8{ sub_arr, run_id, tok_s, exp_s };
                var rins = pc.queryParams(
                    \\INSERT INTO leases (node_id, run_id, fencing_token, expires_at)
                    \\SELECT u, $2, $3::bigint, $4::bigint FROM unnest($1::text[]) AS u
                    \\ON CONFLICT(node_id) DO UPDATE SET run_id = EXCLUDED.run_id, fencing_token = EXCLUDED.fencing_token, expires_at = EXCLUDED.expires_at
                , &p) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rins.deinit();
                if (rins.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (!rins.isOk()) {
                    const is_dup = rins.isUniqueViolation();
                    pc.rollbackQuiet();
                    return if (is_dup) error.SubgraphLocked else error.DatabaseError;
                }
            }
            {
                const p = [_]?[]const u8{ tok_s, sub_arr };
                var rupd = pc.queryParams(
                    "UPDATE nodes SET fencing_token = $1::bigint WHERE node_id = ANY($2::text[])",
                    &p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rupd.deinit();
                if (rupd.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (!rupd.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            var rcom = pc.execSimple("COMMIT") catch {
                pc.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rcom.deinit();
            if (rcom.isSerializationRetry()) {
                for (subgraph) |id| alloc.free(id);
                alloc.free(subgraph);
                continue;
            }
            if (!rcom.isOk()) return error.DatabaseError;

            return .{
                .fencing_token = new_tok,
                .locked_node_ids = subgraph,
                .expires_at = expires_at,
            };
        }
        return error.SubgraphLocked;
    }

    fn renewLeaseImpl(ptr: *anyopaque, run_id: []const u8, fencing_token: i64, now_sec: i64, ttl_sec: i64) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var exp_b: [32]u8 = undefined;
        var tok_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ fmtInt(&exp_b, eff_now + ttl_sec), run_id, fmtInt(&tok_b, fencing_token), fmtInt(&now_b, eff_now) };
        var res = pc.queryParamsRetry(
            "UPDATE leases SET expires_at = $1::bigint WHERE run_id = $2 AND fencing_token = $3::bigint AND expires_at > $4::bigint",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        if (res.rowsAffected() == 0) return error.LeaseExpiredOrMissing;
    }

    fn releaseLeaseImpl(ptr: *anyopaque, run_id: []const u8) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const p = [_]?[]const u8{run_id};
        var res = pc.queryParamsRetry("DELETE FROM leases WHERE run_id = $1", &p) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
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
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var tok_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const tok_s = fmtInt(&tok_b, fencing_token);
        const now_s = fmtInt(&now_b, eff_now);

        var rbeg = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        if (!rbeg.isOk()) return error.DatabaseError;
        errdefer pc.rollbackQuiet();

        {
            const p = [_]?[]const u8{ node_id, run_id, tok_s, now_s };
            var rchk = pc.queryParams(
                "SELECT 1 FROM leases WHERE node_id = $1 AND run_id = $2 AND fencing_token = $3::bigint AND expires_at > $4::bigint",
                &p,
            ) catch return error.DatabaseError;
            defer rchk.deinit();
            if (!rchk.isOk()) return error.DatabaseError;
            if (rchk.numRows() == 0) {
                pc.rollbackQuiet();
                return error.LeaseExpiredOrMissing;
            }
        }
        {
            const p = [_]?[]const u8{ node_id, tok_s };
            var rupd = pc.queryParams(
                "UPDATE nodes SET status = 'IN_FLIGHT' WHERE node_id = $1 AND fencing_token = $2::bigint",
                &p,
            ) catch return error.DatabaseError;
            defer rupd.deinit();
            if (!rupd.isOk()) return error.DatabaseError;
            if (rupd.rowsAffected() == 0) {
                pc.rollbackQuiet();
                return error.FencingTokenMismatch;
            }
        }
        {
            const p = [_]?[]const u8{ intent_id, run_id, node_id, operation.toString(), planned_state_json, now_s };
            var rins = pc.queryParams(
                "INSERT INTO wal_intents (intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at) VALUES ($1,$2,$3,$4,$5,$6::bigint,NULL)",
                &p,
            ) catch return error.DatabaseError;
            defer rins.deinit();
            if (!rins.isOk()) return error.DatabaseError;
        }

        var rcom = pc.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (!rcom.isOk()) return error.DatabaseError;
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
        provider_version: ?[]const u8,
        now_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var tok_b: [32]u8 = undefined;
        var sv_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const tok_s = fmtInt(&tok_b, fencing_token);
        const sv_s = fmtInt(&sv_b, schema_version);
        const now_s = fmtInt(&now_b, eff_now);

        var rbeg = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        if (!rbeg.isOk()) return error.DatabaseError;
        errdefer pc.rollbackQuiet();

        {
            const p = [_]?[]const u8{
                applied_config_json,
                new_state_json,
                private_state_blob,
                identity_json,
                sv_s,
                provider_version,
                now_s,
                node_id,
                tok_s,
            };
            var rupd = pc.queryParams(
                \\UPDATE nodes
                \\SET desired_config_json = $1, live_state_json = $2, private_state_blob = $3,
                \\    identity_json = $4, schema_version = $5::bigint,
                \\    provider_version = COALESCE($6, provider_version),
                \\    status = 'CLEAN', last_observed_at = $7::bigint
                \\WHERE node_id = $8 AND fencing_token = $9::bigint
            , &p) catch return error.DatabaseError;
            defer rupd.deinit();
            if (!rupd.isOk()) return error.DatabaseError;
            if (rupd.rowsAffected() == 0) {
                pc.rollbackQuiet();
                return error.FencingTokenMismatch;
            }
        }
        {
            const p = [_]?[]const u8{ now_s, intent_id };
            var rwal = pc.queryParams(
                "UPDATE wal_intents SET completed_at = $1::bigint WHERE intent_id = $2",
                &p,
            ) catch return error.DatabaseError;
            defer rwal.deinit();
            if (!rwal.isOk()) return error.DatabaseError;
        }

        try syncExternalIdsOn(self.alloc, &pc, node_id, null, new_state_json, identity_json);

        var rcom = pc.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (!rcom.isOk()) return error.DatabaseError;
    }

    fn listExpiredInFlightImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) gs.StoreError![]gs.InFlightRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        const sql: [:0]const u8 =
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
            \\  AND (l.expires_at IS NULL OR l.expires_at <= $1::bigint)
            \\ORDER BY n.node_id
        ;
        var res = pc.queryParamsRetry(sql, &p) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList(gs.InFlightRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 19) continue;
            var node = try rowToNode(alloc, &res, r, 0);
            errdefer node.deinit(alloc);
            const intent_id = if (res.getOpt(r, 14)) |s| try alloc.dupe(u8, s) else null;
            errdefer if (intent_id) |s| alloc.free(s);
            const run_id = if (res.getOpt(r, 15)) |s| try alloc.dupe(u8, s) else null;
            errdefer if (run_id) |s| alloc.free(s);
            const op = try gs.WalOperation.fromString(res.getOpt(r, 16) orelse "CREATE");
            const planned = if (res.getOpt(r, 17)) |s| try alloc.dupe(u8, s) else null;
            errdefer if (planned) |s| alloc.free(s);
            const started = std.fmt.parseInt(i64, res.getOpt(r, 18) orelse "0", 10) catch 0;

            try out.append(alloc, .{
                .node = node,
                .intent_id = intent_id,
                .run_id = run_id,
                .operation = op,
                .planned_state_json = planned,
                .started_at = started,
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
        status: gs.NodeStatus,
        now_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const now_s = fmtInt(&now_b, eff_now);

        var attempt: usize = 0;
        while (attempt < 6) : (attempt += 1) {
            var rbeg = pc.execSimpleRetry("BEGIN ISOLATION LEVEL SERIALIZABLE") catch return error.DatabaseError;
            defer rbeg.deinit();
            if (!rbeg.isOk()) return error.DatabaseError;

            {
                const p = [_]?[]const u8{ node_id, now_s, owner_run_id };
                var rchk = pc.queryParams(
                    "SELECT 1 FROM leases WHERE node_id = $1 AND expires_at > $2::bigint AND ($3::text IS NULL OR run_id <> $3) LIMIT 1",
                    &p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rchk.deinit();
                if (rchk.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rchk.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
                if (rchk.numRows() > 0) {
                    pc.rollbackQuiet();
                    return error.SubgraphLocked;
                }
            }
            {
                const p = [_]?[]const u8{ live_state_json, private_state_blob, identity_json, status.toString(), now_s, node_id, owner_run_id };
                var rupd = pc.queryParams(
                    "UPDATE nodes SET live_state_json = $1, private_state_blob = COALESCE($2, private_state_blob), " ++
                        "identity_json = COALESCE($3, identity_json), status = $4, last_observed_at = $5::bigint " ++
                        "WHERE node_id = $6 AND (status IN ('IN_FLIGHT', 'RECONCILE_NEEDED') " ++
                        "OR ($7::text IS NOT NULL AND EXISTS (SELECT 1 FROM leases WHERE node_id = $6 AND run_id = $7 AND expires_at > $5::bigint)))",
                    &p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rupd.deinit();
                if (rupd.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rupd.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            }
            if (intent_id) |iid| {
                const p = [_]?[]const u8{ now_s, iid };
                var rwal = pc.queryParams("UPDATE wal_intents SET completed_at = $1::bigint WHERE intent_id = $2", &p) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rwal.deinit();
                if (rwal.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rwal.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            } else {
                const p = [_]?[]const u8{ now_s, node_id };
                var rwal = pc.queryParams("UPDATE wal_intents SET completed_at = $1::bigint WHERE node_id = $2 AND completed_at IS NULL", &p) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rwal.deinit();
                if (rwal.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rwal.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            }
            {
                const p = [_]?[]const u8{ node_id, now_s };
                var rl = pc.queryParams("DELETE FROM leases WHERE node_id = $1 AND expires_at <= $2::bigint", &p) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rl.deinit();
                if (rl.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rl.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            syncExternalIdsOn(self.alloc, &pc, node_id, null, live_state_json, identity_json) catch |err| {
                pc.rollbackQuiet();
                return err;
            };

            var rcom = pc.execSimple("COMMIT") catch {
                pc.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rcom.deinit();
            if (rcom.isSerializationRetry()) continue;
            if (!rcom.isOk()) return error.DatabaseError;
            return;
        }
        return error.SubgraphLocked;
    }

    fn markNodeStatusImpl(ptr: *anyopaque, node_id: []const u8, status: gs.NodeStatus, now_sec: i64) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ status.toString(), fmtInt(&now_b, eff_now), node_id };
        var res = pc.queryParamsRetry(
            "UPDATE nodes SET status = $1, last_observed_at = $2::bigint " ++
                "WHERE node_id = $3 AND status <> 'IN_FLIGHT' " ++
                "AND NOT EXISTS (SELECT 1 FROM leases WHERE node_id = $3 AND expires_at > $2::bigint)",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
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
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ live_state_json, private_state_blob, identity_json, status.toString(), fmtInt(&now_b, eff_now), node_id };
        var res = pc.queryParamsRetry(
            "UPDATE nodes SET live_state_json = $1, private_state_blob = COALESCE($2, private_state_blob), " ++
                "identity_json = COALESCE($3, identity_json), status = $4, last_observed_at = $5::bigint " ++
                "WHERE node_id = $6 AND status <> 'IN_FLIGHT' " ++
                "AND NOT EXISTS (SELECT 1 FROM leases WHERE node_id = $6 AND expires_at > $5::bigint)",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        if (res.rowsAffected() > 0) {
            try syncExternalIdsOn(self.alloc, &pc, node_id, null, live_state_json, identity_json);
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
    ) gs.StoreError!gs.IdempotencyBeginResult {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        var exp_b: [32]u8 = undefined;
        const now_s = fmtInt(&now_b, eff_now);
        const exp_s = fmtInt(&exp_b, eff_now + in_progress_ttl_sec);

        var attempt: usize = 0;
        while (attempt < 16) : (attempt += 1) {
            var rbeg = pc.execSimpleRetry("BEGIN ISOLATION LEVEL SERIALIZABLE") catch return error.DatabaseError;
            defer rbeg.deinit();
            if (!rbeg.isOk()) return error.DatabaseError;

            const sel_p = [_]?[]const u8{key};
            var rsel = pc.queryParams(
                "SELECT request_fingerprint, status, response_json, expires_at FROM idempotency_keys WHERE idempotency_key = $1",
                &sel_p,
            ) catch {
                pc.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rsel.deinit();
            if (rsel.isSerializationRetry()) {
                pc.rollbackQuiet();
                continue;
            }
            if (!rsel.isOk()) {
                pc.rollbackQuiet();
                return error.DatabaseError;
            }

            if (rsel.numRows() > 0) {
                const existing_fp = rsel.getOpt(0, 0) orelse "";
                const existing_status = rsel.getOpt(0, 1) orelse "";
                const existing_resp = rsel.getOpt(0, 2);
                const existing_exp = std.fmt.parseInt(i64, rsel.getOpt(0, 3) orelse "0", 10) catch 0;

                if (existing_exp > eff_now) {
                    if (!std.mem.eql(u8, existing_fp, fingerprint)) {
                        pc.rollbackQuiet();
                        return error.IdempotencyKeyConflict;
                    }
                    if (std.mem.eql(u8, existing_status, "COMPLETED")) {
                        const duped = try alloc.dupe(u8, existing_resp orelse "{}");
                        errdefer alloc.free(duped);
                        var rc = pc.execSimple("COMMIT") catch {
                            pc.rollbackQuiet();
                            return error.DatabaseError;
                        };
                        defer rc.deinit();
                        return .{ .replayed = duped };
                    }
                    if (std.mem.eql(u8, existing_status, "IN_PROGRESS")) {
                        pc.rollbackQuiet();
                        return error.IdempotencyKeyInProgress;
                    }
                }
                const upd_p = [_]?[]const u8{ fingerprint, run_id, now_s, exp_s, key };
                var rupd = pc.queryParams(
                    "UPDATE idempotency_keys SET request_fingerprint = $1, status = 'IN_PROGRESS', recovery_point = 'STARTED', " ++
                        "run_id = $2, response_json = NULL, created_at = $3::bigint, expires_at = $4::bigint WHERE idempotency_key = $5",
                    &upd_p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rupd.deinit();
                if (rupd.isSerializationRetry()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rupd.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            } else {
                const ins_p = [_]?[]const u8{ key, fingerprint, run_id, now_s, exp_s };
                var rins = pc.queryParams(
                    "INSERT INTO idempotency_keys (idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at) " ++
                        "VALUES ($1, $2, 'IN_PROGRESS', 'STARTED', $3, NULL, $4::bigint, $5::bigint)",
                    &ins_p,
                ) catch {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rins.deinit();
                if (rins.isSerializationRetry() or rins.isUniqueViolation()) {
                    pc.rollbackQuiet();
                    continue;
                }
                if (!rins.isOk()) {
                    pc.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            var rcom = pc.execSimple("COMMIT") catch {
                pc.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rcom.deinit();
            if (rcom.isSerializationRetry()) continue;
            if (!rcom.isOk()) return error.DatabaseError;
            return .{ .acquired = {} };
        }
        return error.DatabaseError;
    }

    fn renewIdempotencyKeyImpl(
        ptr: *anyopaque,
        key: []const u8,
        run_id: []const u8,
        now_sec: i64,
        in_progress_ttl_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var exp_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ fmtInt(&exp_b, eff_now + in_progress_ttl_sec), key, run_id, fmtInt(&now_b, eff_now) };
        var res = pc.queryParamsRetry(
            "UPDATE idempotency_keys SET expires_at = $1::bigint " ++
                "WHERE idempotency_key = $2 AND run_id = $3 AND status = 'IN_PROGRESS' AND expires_at > $4::bigint",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        if (res.rowsAffected() == 0) return error.LeaseExpiredOrMissing;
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
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        const exp = if (std.mem.eql(u8, status, "FAILED")) eff_now else eff_now + retention_ttl_sec;
        var exp_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ status, recovery_point, response_json, fmtInt(&exp_b, exp), key, run_id };
        var res = pc.queryParamsRetry(
            "UPDATE idempotency_keys SET status = $1, recovery_point = $2, response_json = $3, " ++
                "expires_at = $4::bigint WHERE idempotency_key = $5 AND run_id = $6",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
    }

    fn hasActiveLeasesImpl(ptr: *anyopaque, now_sec: i64) gs.StoreError!bool {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        var res = pc.queryParamsRetry("SELECT 1 FROM leases WHERE expires_at > $1::bigint LIMIT 1", &p) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        return res.numRows() > 0;
    }

    fn listActiveLeasesImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) gs.StoreError![]gs.LeaseRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        var res = pc.queryParamsRetry(
            "SELECT node_id, run_id, fencing_token, expires_at FROM leases WHERE expires_at > $1::bigint ORDER BY run_id, node_id",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList(gs.LeaseRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 4) continue;
            const nid = try alloc.dupe(u8, res.getOpt(r, 0) orelse "");
            errdefer alloc.free(nid);
            const rid = try alloc.dupe(u8, res.getOpt(r, 1) orelse "");
            errdefer alloc.free(rid);
            const fence = std.fmt.parseInt(i64, res.getOpt(r, 2) orelse "0", 10) catch 0;
            const exp = std.fmt.parseInt(i64, res.getOpt(r, 3) orelse "0", 10) catch 0;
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
    ) gs.StoreError!void {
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
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = if (now_sec > 0) self.adjustNow(now_sec) else 0;
        const eff_sweep = if (last_sweep_sec > 0) self.adjustNow(last_sweep_sec) else 0;
        const eff_exp = if (ttl_sec > 0) self.adjustNow(now_sec) + ttl_sec else 0;
        var sqs_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        var sweep_b: [32]u8 = undefined;
        var exp_b: [32]u8 = undefined;
        const p = [_]?[]const u8{
            observer_id,
            mode,
            fmtInt(&sqs_b, if (sqs_enabled) 1 else 0),
            fmtInt(&now_b, eff_now),
            fmtInt(&sweep_b, eff_sweep),
            fmtInt(&exp_b, eff_exp),
            scope_provider,
            scope_account,
            scope_region,
        };
        var res = pc.queryParamsRetry(
            "INSERT INTO observer_heartbeats(observer_id, mode, sqs_enabled, last_heartbeat_at, last_sweep_at, expires_at, scope_provider, scope_account, scope_region) " ++
                "VALUES($1, $2, $3::integer, $4::bigint, $5::bigint, $6::bigint, $7, $8, $9) " ++
                "ON CONFLICT(observer_id) DO UPDATE SET " ++
                "mode = EXCLUDED.mode, " ++
                "sqs_enabled = EXCLUDED.sqs_enabled, " ++
                "last_heartbeat_at = CASE WHEN EXCLUDED.last_heartbeat_at > 0 THEN EXCLUDED.last_heartbeat_at ELSE observer_heartbeats.last_heartbeat_at END, " ++
                "last_sweep_at = CASE WHEN EXCLUDED.last_sweep_at > 0 THEN EXCLUDED.last_sweep_at ELSE observer_heartbeats.last_sweep_at END, " ++
                "expires_at = EXCLUDED.expires_at, " ++
                "scope_provider = CASE WHEN EXCLUDED.scope_provider != '' THEN EXCLUDED.scope_provider ELSE observer_heartbeats.scope_provider END, " ++
                "scope_account = CASE WHEN EXCLUDED.scope_account != '' THEN EXCLUDED.scope_account ELSE observer_heartbeats.scope_account END, " ++
                "scope_region = CASE WHEN EXCLUDED.scope_region != '' THEN EXCLUDED.scope_region ELSE observer_heartbeats.scope_region END",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
    }

    fn hasActiveObserverImpl(ptr: *anyopaque, now_sec: i64) gs.StoreError!bool {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        var res = pc.queryParamsRetry("SELECT 1 FROM observer_heartbeats WHERE expires_at > $1::bigint LIMIT 1", &p) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
        return res.numRows() > 0;
    }

    fn listObserverHeartbeatsImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.ObserverHeartbeatRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var res = pc.execSimpleRetry(
            "SELECT observer_id, mode, sqs_enabled, last_heartbeat_at, last_sweep_at, expires_at, " ++
                "COALESCE(scope_provider, ''), COALESCE(scope_account, ''), COALESCE(scope_region, '') " ++
                "FROM observer_heartbeats ORDER BY observer_id",
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList(gs.ObserverHeartbeatRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 9) continue;
            const obs_id = try alloc.dupe(u8, res.getOpt(r, 0) orelse "");
            errdefer alloc.free(obs_id);
            const mode_s = try alloc.dupe(u8, res.getOpt(r, 1) orelse "");
            errdefer alloc.free(mode_s);
            const sqs_i = std.fmt.parseInt(i64, res.getOpt(r, 2) orelse "0", 10) catch 0;
            const last_hb = std.fmt.parseInt(i64, res.getOpt(r, 3) orelse "0", 10) catch 0;
            const last_sw = std.fmt.parseInt(i64, res.getOpt(r, 4) orelse "0", 10) catch 0;
            const exp = std.fmt.parseInt(i64, res.getOpt(r, 5) orelse "0", 10) catch 0;
            const sp_raw = res.getOpt(r, 6) orelse "";
            const sp: []const u8 = if (sp_raw.len > 0) try alloc.dupe(u8, sp_raw) else "";
            errdefer if (sp.len > 0) alloc.free(sp);
            const sa_raw = res.getOpt(r, 7) orelse "";
            const sa: []const u8 = if (sa_raw.len > 0) try alloc.dupe(u8, sa_raw) else "";
            errdefer if (sa.len > 0) alloc.free(sa);
            const sr_raw = res.getOpt(r, 8) orelse "";
            const sr: []const u8 = if (sr_raw.len > 0) try alloc.dupe(u8, sr_raw) else "";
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
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        var exp_b: [32]u8 = undefined;
        const p = [_]?[]const u8{
            prefix,
            reason,
            fmtInt(&now_b, eff_now),
            fmtInt(&exp_b, eff_now + @max(ttl_sec, 1)),
        };
        var res = pc.queryParamsRetry(
            "INSERT INTO reconcile_pauses(prefix, reason, created_at, expires_at) VALUES($1, $2, $3::bigint, $4::bigint) " ++
                "ON CONFLICT(prefix) DO UPDATE SET reason = EXCLUDED.reason, created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;
    }

    fn clearReconcilePauseImpl(ptr: *anyopaque, prefix: ?[]const u8) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        if (prefix) |pref| {
            const p = [_]?[]const u8{pref};
            var res = pc.queryParamsRetry("DELETE FROM reconcile_pauses WHERE prefix = $1", &p) catch return error.DatabaseError;
            defer res.deinit();
            if (!res.isOk()) return error.DatabaseError;
        } else {
            var res = pc.execSimpleRetry("DELETE FROM reconcile_pauses") catch return error.DatabaseError;
            defer res.deinit();
            if (!res.isOk()) return error.DatabaseError;
        }
    }

    fn listActiveReconcilePausesImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) gs.StoreError![]gs.ReconcilePauseRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        var res = pc.queryParamsRetry(
            "SELECT prefix, reason, created_at, expires_at FROM reconcile_pauses WHERE expires_at > $1::bigint ORDER BY prefix",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList(gs.ReconcilePauseRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 4) continue;
            const pref = try alloc.dupe(u8, res.getOpt(r, 0) orelse "");
            errdefer alloc.free(pref);
            const reason = try alloc.dupe(u8, res.getOpt(r, 1) orelse "");
            errdefer alloc.free(reason);
            const created = std.fmt.parseInt(i64, res.getOpt(r, 2) orelse "0", 10) catch 0;
            const expires = std.fmt.parseInt(i64, res.getOpt(r, 3) orelse "0", 10) catch 0;
            try out.append(alloc, .{
                .prefix = pref,
                .reason = reason,
                .created_at = created,
                .expires_at = expires,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn moveNodeImpl(ptr: *anyopaque, from_id: []const u8, to_id: []const u8) gs.StoreError!bool {
        if (std.mem.eql(u8, from_id, to_id)) return false;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        {
            var b = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
            defer b.deinit();
            if (!b.isOk()) return error.DatabaseError;
        }
        errdefer pc.rollbackQuiet();

        const p_from = [_]?[]const u8{from_id};
        {
            var chk = pc.queryParams("SELECT 1 FROM nodes WHERE node_id = $1", &p_from) catch return error.DatabaseError;
            defer chk.deinit();
            if (!chk.isOk()) return error.DatabaseError;
            if (chk.numRows() == 0) {
                pc.rollbackQuiet();
                return false;
            }
        }
        const p_to = [_]?[]const u8{to_id};
        {
            var chk_to = pc.queryParams("SELECT live_state_json FROM nodes WHERE node_id = $1", &p_to) catch return error.DatabaseError;
            defer chk_to.deinit();
            if (!chk_to.isOk()) return error.DatabaseError;
            if (chk_to.numRows() > 0) {
                if (chk_to.getOpt(0, 0) != null) {
                    pc.rollbackQuiet();
                    return false;
                }
                try pc.queryChecked("DELETE FROM nodes WHERE node_id = $1", &p_to);
            }
        }

        const p_both = [_]?[]const u8{ from_id, to_id };
        try pc.queryChecked("UPDATE nodes SET node_id = $2 WHERE node_id = $1", &p_both);
        // Preserve dependency edges across node rename (matching SqliteStore UPDATE OR IGNORE semantics).
        try pc.queryChecked(
            "INSERT INTO edges(from_node_id, to_node_id, edge_kind, ref_path) " ++
                "SELECT CASE WHEN from_node_id = $1 THEN $2 ELSE from_node_id END, " ++
                "       CASE WHEN to_node_id = $1 THEN $2 ELSE to_node_id END, " ++
                "       edge_kind, ref_path " ++
                "FROM edges WHERE from_node_id = $1 OR to_node_id = $1 " ++
                "ON CONFLICT DO NOTHING",
            &p_both,
        );
        try pc.queryChecked("DELETE FROM edges WHERE from_node_id = $1 OR to_node_id = $1", &p_from);
        try pc.queryChecked(
            "INSERT INTO leases(node_id, run_id, fencing_token, expires_at) " ++
                "SELECT $2, run_id, fencing_token, expires_at FROM leases WHERE node_id = $1 " ++
                "ON CONFLICT (node_id) DO NOTHING",
            &p_both,
        );
        try pc.queryChecked("DELETE FROM leases WHERE node_id = $1", &p_from);
        try pc.queryChecked(
            "INSERT INTO node_external_ids(account_id, external_id, node_id) " ++
                "SELECT account_id, external_id, $2 FROM node_external_ids WHERE node_id = $1 " ++
                "ON CONFLICT DO NOTHING",
            &p_both,
        );
        try pc.queryChecked("DELETE FROM node_external_ids WHERE node_id = $1", &p_from);
        try pc.execChecked("COMMIT");
        return true;
    }

    fn forgetNodeImpl(ptr: *anyopaque, node_id: []const u8) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        {
            var b = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
            defer b.deinit();
            if (!b.isOk()) return error.DatabaseError;
        }
        errdefer {
            if (pc.execSimple("ROLLBACK")) |rb_val| {
                var rb = rb_val;
                rb.deinit();
            } else |_| {}
        }

        const p = [_]?[]const u8{node_id};
        {
            var r1 = pc.queryParams("DELETE FROM edges WHERE from_node_id = $1 OR to_node_id = $1", &p) catch return error.DatabaseError;
            defer r1.deinit();
            if (!r1.isOk()) return error.DatabaseError;
        }
        {
            var r2 = pc.queryParams("DELETE FROM leases WHERE node_id = $1", &p) catch return error.DatabaseError;
            defer r2.deinit();
            if (!r2.isOk()) return error.DatabaseError;
        }
        {
            var r_ext = pc.queryParams("DELETE FROM node_external_ids WHERE node_id = $1", &p) catch return error.DatabaseError;
            defer r_ext.deinit();
            if (!r_ext.isOk()) return error.DatabaseError;
        }
        {
            var r3 = pc.queryParams("DELETE FROM nodes WHERE node_id = $1", &p) catch return error.DatabaseError;
            defer r3.deinit();
            if (!r3.isOk()) return error.DatabaseError;
        }
        {
            var c = pc.execSimple("COMMIT") catch return error.DatabaseError;
            defer c.deinit();
            if (!c.isOk()) return error.DatabaseError;
        }
    }

    fn findNodeIdsByExternalIdsImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        account_id: ?[]const u8,
        external_ids: []const []const u8,
    ) gs.StoreError![][]const u8 {
        if (external_ids.len == 0) return try alloc.alloc([]const u8, 0);
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        const arr_lit = try buildPgTextArrayLiteral(self.alloc, external_ids);
        defer self.alloc.free(arr_lit);

        var res = if (account_id) |acc| blk: {
            const p = [_]?[]const u8{ acc, arr_lit };
            break :blk pc.queryParamsRetry(
                "SELECT DISTINCT node_id FROM node_external_ids WHERE account_id = $1 AND external_id = ANY($2::text[]) ORDER BY node_id",
                &p,
            ) catch return error.DatabaseError;
        } else blk: {
            const p = [_]?[]const u8{arr_lit};
            break :blk pc.queryParamsRetry(
                "SELECT DISTINCT node_id FROM node_external_ids WHERE external_id = ANY($1::text[]) ORDER BY node_id",
                &p,
            ) catch return error.DatabaseError;
        };
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        const n = res.numRows();
        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |s| alloc.free(s);
            out.deinit(alloc);
        }
        for (0..n) |i| {
            if (res.getOpt(i, 0)) |nid| {
                try out.append(alloc, try alloc.dupe(u8, nid));
            }
        }
        return try out.toOwnedSlice(alloc);
    }

    fn listWalIntentsImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.WalIntentRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var res = pc.execSimpleRetry(
            "SELECT intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at " ++
                "FROM wal_intents ORDER BY intent_id",
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList(gs.WalIntentRecord) = .empty;
        errdefer {
            for (out.items) |*w| w.deinit(alloc);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 7) continue;
            const intent_id = try alloc.dupe(u8, res.getOpt(r, 0) orelse "");
            errdefer alloc.free(intent_id);
            const run_id = try alloc.dupe(u8, res.getOpt(r, 1) orelse "");
            errdefer alloc.free(run_id);
            const node_id = try alloc.dupe(u8, res.getOpt(r, 2) orelse "");
            errdefer alloc.free(node_id);
            const op = try gs.WalOperation.fromString(res.getOpt(r, 3) orelse "CREATE");
            const planned = if (res.getOpt(r, 4)) |s| try alloc.dupe(u8, s) else null;
            errdefer if (planned) |s| alloc.free(s);
            const started = std.fmt.parseInt(i64, res.getOpt(r, 5) orelse "0", 10) catch 0;
            const completed: ?i64 = if (res.getOpt(r, 6)) |s| std.fmt.parseInt(i64, s, 10) catch null else null;

            try out.append(alloc, .{
                .intent_id = intent_id,
                .run_id = run_id,
                .node_id = node_id,
                .operation = op,
                .planned_state_json = planned,
                .started_at = started,
                .completed_at = completed,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn upsertWalIntentsBatchImpl(ptr: *anyopaque, intents: []const gs.WalIntentRecord) gs.StoreError!void {
        if (intents.len == 0) return;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var rbeg = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        if (!rbeg.isOk()) return error.DatabaseError;
        errdefer pc.rollbackQuiet();

        const sql: [:0]const u8 =
            \\INSERT INTO wal_intents (intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at)
            \\VALUES ($1, $2, $3, $4, $5, $6::bigint, $7::bigint)
            \\ON CONFLICT(intent_id) DO UPDATE SET
            \\  run_id = EXCLUDED.run_id,
            \\  node_id = EXCLUDED.node_id,
            \\  operation = EXCLUDED.operation,
            \\  planned_state_json = EXCLUDED.planned_state_json,
            \\  started_at = EXCLUDED.started_at,
            \\  completed_at = EXCLUDED.completed_at
        ;
        for (intents) |w| {
            var sb: [32]u8 = undefined;
            var cb: [32]u8 = undefined;
            const comp_s: ?[]const u8 = if (w.completed_at) |c| fmtInt(&cb, c) else null;
            const p = [_]?[]const u8{
                w.intent_id,
                w.run_id,
                w.node_id,
                w.operation.toString(),
                w.planned_state_json,
                fmtInt(&sb, w.started_at),
                comp_s,
            };
            var r = pc.queryParams(sql, &p) catch return error.DatabaseError;
            defer r.deinit();
            if (!r.isOk()) return error.DatabaseError;
        }

        var rcom = pc.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (!rcom.isOk()) return error.DatabaseError;
    }

    fn listIdempotencyKeysImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.IdempotencyRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var res = pc.execSimpleRetry(
            "SELECT idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at " ++
                "FROM idempotency_keys ORDER BY idempotency_key",
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (!res.isOk()) return error.DatabaseError;

        var out: std.ArrayList(gs.IdempotencyRecord) = .empty;
        errdefer {
            for (out.items) |*k| k.deinit(alloc);
            out.deinit(alloc);
        }
        for (0..res.numRows()) |r| {
            if (res.numCols() < 8) continue;
            const key = try alloc.dupe(u8, res.getOpt(r, 0) orelse "");
            errdefer alloc.free(key);
            const fp = try alloc.dupe(u8, res.getOpt(r, 1) orelse "");
            errdefer alloc.free(fp);
            const status = try alloc.dupe(u8, res.getOpt(r, 2) orelse "");
            errdefer alloc.free(status);
            const rp = try alloc.dupe(u8, res.getOpt(r, 3) orelse "");
            errdefer alloc.free(rp);
            const run_id = try alloc.dupe(u8, res.getOpt(r, 4) orelse "");
            errdefer alloc.free(run_id);
            const resp = if (res.getOpt(r, 5)) |s| try alloc.dupe(u8, s) else null;
            errdefer if (resp) |s| alloc.free(s);
            const created = std.fmt.parseInt(i64, res.getOpt(r, 6) orelse "0", 10) catch 0;
            const expires = std.fmt.parseInt(i64, res.getOpt(r, 7) orelse "0", 10) catch 0;

            try out.append(alloc, .{
                .idempotency_key = key,
                .request_fingerprint = fp,
                .status = status,
                .recovery_point = rp,
                .run_id = run_id,
                .response_json = resp,
                .created_at = created,
                .expires_at = expires,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn upsertIdempotencyKeysBatchImpl(ptr: *anyopaque, keys: []const gs.IdempotencyRecord) gs.StoreError!void {
        if (keys.len == 0) return;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        var pc = self.acquirePooled() catch return error.DatabaseError;
        defer pc.release();

        var rbeg = pc.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        if (!rbeg.isOk()) return error.DatabaseError;
        errdefer pc.rollbackQuiet();

        const sql: [:0]const u8 =
            \\INSERT INTO idempotency_keys (idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at)
            \\VALUES ($1, $2, $3, $4, $5, $6, $7::bigint, $8::bigint)
            \\ON CONFLICT(idempotency_key) DO UPDATE SET
            \\  request_fingerprint = EXCLUDED.request_fingerprint,
            \\  status = EXCLUDED.status,
            \\  recovery_point = EXCLUDED.recovery_point,
            \\  run_id = EXCLUDED.run_id,
            \\  response_json = EXCLUDED.response_json,
            \\  created_at = EXCLUDED.created_at,
            \\  expires_at = EXCLUDED.expires_at
        ;
        for (keys) |k| {
            var cb: [32]u8 = undefined;
            var eb: [32]u8 = undefined;
            const p = [_]?[]const u8{
                k.idempotency_key,
                k.request_fingerprint,
                k.status,
                k.recovery_point,
                k.run_id,
                k.response_json,
                fmtInt(&cb, k.created_at),
                fmtInt(&eb, k.expires_at),
            };
            var r = pc.queryParams(sql, &p) catch return error.DatabaseError;
            defer r.deinit();
            if (!r.isOk()) return error.DatabaseError;
        }

        var rcom = pc.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (!rcom.isOk()) return error.DatabaseError;
    }
};

test "prepareLibpqConninfo strips pool_max and preserves sslmode/sslrootcert" {
    const alloc = std.testing.allocator;

    var p1 = try prepareLibpqConninfo(alloc, "postgres://substate:secret@127.0.0.1:5433/substate_db?sslmode=disable&pool_max=8");
    defer p1.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 8), p1.pool_max);
    try std.testing.expect(std.mem.indexOf(u8, p1.conninfo_z, "sslmode=disable") != null);
    try std.testing.expect(std.mem.indexOf(u8, p1.conninfo_z, "pool_max=") == null);
    try std.testing.expect(std.mem.indexOf(u8, p1.conninfo_z, "connect_timeout=10") != null);
    try std.testing.expect(std.mem.indexOf(u8, p1.conninfo_z, "keepalives=1") != null);

    var p2 = try prepareLibpqConninfo(alloc, "postgresql://u:p@db.internal:5432/app?sslmode=verify-full&sslrootcert=/etc/ssl/root.crt");
    defer p2.deinit(alloc);
    try std.testing.expect(std.mem.indexOf(u8, p2.conninfo_z, "sslmode=verify-full") != null);
    try std.testing.expect(std.mem.indexOf(u8, p2.conninfo_z, "sslrootcert=/etc/ssl/root.crt") != null);

    try std.testing.expectError(error.InvalidPostgresUrl, prepareLibpqConninfo(alloc, "mysql://localhost/db"));
}

test "PostgresStore live integration (gated on SUBSTATE_TEST_PG_URL)" {
    const raw_env = std.c.getenv("SUBSTATE_TEST_PG_URL") orelse return;
    const url = std.mem.span(raw_env);
    if (url.len == 0) return;

    const alloc = std.testing.allocator;
    const io = std.testing.io;

    // Open two separate PostgreSQL pooled stores (backed by libpq) to test multi-runner concurrency & Zombie Writer!
    const pg_a = try PostgresStore.init(alloc, io, url);
    const store_a = pg_a.graphStore();
    defer store_a.deinit();

    const pg_b = try PostgresStore.init(alloc, io, url);
    const store_b = pg_b.graphStore();
    defer store_b.deinit();

    // Clean any leftover test rows from prior runs.
    try pg_a.execAdminSimple("TRUNCATE nodes, edges, wal_intents, leases, idempotency_keys, observer_heartbeats, reconcile_pauses");

    const seed_nodes = [_]gs.NodeRecord{
        .{ .node_id = "team-a/vpc", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_vpc" },
        .{ .node_id = "team-a/subnet", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_subnet" },
        .{ .node_id = "team-b/vpc", .account_id = "222233334444", .region = "us-east-1", .provider_key = "aws:2", .type_name = "aws_vpc" },
        .{ .node_id = "team-b/subnet", .account_id = "222233334444", .region = "us-east-1", .provider_key = "aws:2", .type_name = "aws_subnet" },
    };
    try store_a.upsertNodesBatch(&seed_nodes);

    // R-10: Verify batched getNodesByIds returns exact subset in one query.
    const batch_ids = [_][]const u8{ "team-a/vpc", "team-b/subnet" };
    const batch_nodes = try store_a.getNodesByIds(alloc, &batch_ids);
    defer {
        for (batch_nodes) |*n| n.deinit(alloc);
        alloc.free(batch_nodes);
    }
    try std.testing.expectEqual(@as(usize, 2), batch_nodes.len);
    try std.testing.expectEqualStrings("team-a/vpc", batch_nodes[0].node_id);
    try std.testing.expectEqualStrings("team-b/subnet", batch_nodes[1].node_id);

    const seed_to = [_][]const u8{ "team-a/subnet", "team-b/subnet" };
    const seed_edges = [_]gs.EdgeRecord{
        .{ .from_node_id = "team-a/vpc", .to_node_id = "team-a/subnet", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" },
        .{ .from_node_id = "team-b/vpc", .to_node_id = "team-b/subnet", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" },
    };
    try store_a.replaceEdgesBatch(&seed_to, &seed_edges);

    // 1. Recursive CTE subgraph discovery from team-a/vpc must include team-a/subnet (2 nodes).
    const sub_a = try store_a.computeSubgraph(alloc, &.{"team-a/vpc"});
    defer {
        for (sub_a) |s| alloc.free(s);
        alloc.free(sub_a);
    }
    try std.testing.expectEqual(@as(usize, 2), sub_a.len);

    // 2. Runner A locks team-a/vpc at t=1000..1030.
    var lease_a = try store_a.acquireSubgraphLease(alloc, &.{"team-a/vpc"}, "pg-run-a", 1000, 30);
    defer lease_a.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), lease_a.locked_node_ids.len);
    try std.testing.expect(try store_a.hasActiveLeases(1005));

    // 3. Runner B acquires disjoint team-b/vpc simultaneously -> zero lock wait!
    var lease_b = try store_b.acquireSubgraphLease(alloc, &.{"team-b/vpc"}, "pg-run-b", 1000, 30);
    defer lease_b.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), lease_b.locked_node_ids.len);
    try std.testing.expect(lease_b.fencing_token > lease_a.fencing_token);

    // 4. Runner B colliding with team-a/subnet -> SubgraphLocked!
    try std.testing.expectError(
        error.SubgraphLocked,
        store_b.acquireSubgraphLease(alloc, &.{"team-a/subnet"}, "pg-run-b-collide", 1010, 30),
    );

    // 5. Zombie Writer + Finding 1 Guards against real PostgreSQL:
    try store_a.beginApplyIntent("pg-intent-a", "pg-run-a", "team-a/vpc", lease_a.fencing_token, .UPDATE, "{}", 1005);

    try std.testing.expectError(
        error.SubgraphLocked,
        store_b.reconcileNodeState("team-a/vpc", null, null, "{\"id\":\"clobbered\"}", null, null, .CLEAN, 1010),
    );
    try store_b.updateObservedState("team-a/vpc", "{\"id\":\"observer-clobber\"}", null, null, .DRIFTED, 1010);
    try store_b.markNodeStatus("team-a/vpc", .DRIFTED, 1010);
    {
        var check_inf = (try store_b.getNode(alloc, "team-a/vpc")).?;
        defer check_inf.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.IN_FLIGHT, check_inf.status);
        try std.testing.expect(check_inf.live_state_json == null);
    }

    var lease_b2 = try store_b.acquireSubgraphLease(alloc, &.{"team-a/vpc"}, "pg-run-b2", 1035, 30);
    defer lease_b2.deinit(alloc);
    try std.testing.expect(lease_b2.fencing_token > lease_a.fencing_token);

    try store_b.beginApplyIntent("pg-intent-b2", "pg-run-b2", "team-a/vpc", lease_b2.fencing_token, .UPDATE, "{\"v\":2}", 1036);
    try store_b.commitApplyIntent("pg-intent-b2", "team-a/vpc", lease_b2.fencing_token, "{\"v\":2}", "{\"id\":\"vpc-fresh\"}", "e30=", null, 1, null, 1037);

    try std.testing.expectError(
        error.FencingTokenMismatch,
        store_a.commitApplyIntent("pg-intent-a", "team-a/vpc", lease_a.fencing_token, "{}", "{\"id\":\"vpc-stale\"}", null, null, 1, null, 1038),
    );

    var final_vpc = (try store_b.getNode(alloc, "team-a/vpc")).?;
    defer final_vpc.deinit(alloc);
    try std.testing.expectEqualStrings("{\"id\":\"vpc-fresh\"}", final_vpc.live_state_json.?);
    try std.testing.expectEqual(gs.NodeStatus.CLEAN, final_vpc.status);

    // 6. Finding 3 & 11: Short IN_PROGRESS TTL + renewal + short COMPLETED retention TTL!
    var r_idem1 = try store_a.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-1", 2000, 30);
    defer r_idem1.deinit(alloc);
    try std.testing.expect(r_idem1 == .acquired);
    try store_a.renewIdempotencyKey("pg-idem-short", "run-1", 2020, 30);
    try std.testing.expectError(error.IdempotencyKeyInProgress, store_b.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-2", 2045, 30));
    var r_idem2 = try store_b.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-2", 2055, 30);
    defer r_idem2.deinit(alloc);
    try std.testing.expect(r_idem2 == .acquired);
    try store_b.completeIdempotencyKey("pg-idem-short", "run-2", "COMPLETED", "COMPLETED", "{\"ok\":true}", 2056, 60);
    var r_rep = try store_a.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-3", 2100, 30);
    defer r_rep.deinit(alloc);
    try std.testing.expect(r_rep == .replayed);
    var r_exp = try store_a.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-4", 2120, 30);
    defer r_exp.deinit(alloc);
    try std.testing.expect(r_exp == .acquired);

    try store_b.releaseLease("pg-run-b");
    try store_b.releaseLease("pg-run-b2");
    try std.testing.expect(!(try store_b.hasActiveLeases(1040)));

    // 7. Pool hygiene: releasing a connection left mid-transaction (PQTRANS_INTRANS, e.g. after OOM)
    //    MUST discard it rather than returning it to idle_conns so the next BEGIN never fails.
    {
        var dirty = try pg_a.acquirePooled();
        var rb = try dirty.execSimple("BEGIN");
        defer rb.deinit();
        try std.testing.expect(rb.isOk());
        try std.testing.expectEqual(@as(c_uint, pq.PQTRANS_INTRANS), pq.PQtransactionStatus(dirty.conn.raw));
        dirty.release();

        var fresh = try pg_a.acquirePooled();
        defer fresh.release();
        try std.testing.expectEqual(@as(c_uint, pq.PQTRANS_IDLE), pq.PQtransactionStatus(fresh.conn.raw));
        var rb2 = try fresh.execSimple("BEGIN");
        defer rb2.deinit();
        try std.testing.expect(rb2.isOk());
        var rc2 = try fresh.execSimple("COMMIT");
        defer rc2.deinit();
        try std.testing.expect(rc2.isOk());
    }

    // 8. Backend-agnostic GraphStore contract suite (identical assertions run on SqliteStore):
    //    verifies moveNode edge preservation, reconcile_pauses, observer heartbeats, and migrateStore parity!
    try pg_a.execAdminSimple("TRUNCATE nodes, edges, wal_intents, leases, idempotency_keys, observer_heartbeats, reconcile_pauses");
    const store_contract = @import("../tests/store_contract.zig");
    try store_contract.runGraphStoreContractSuite(alloc, io, store_a, store_b);

    // 9. Stateful TLA+-mirrored WAL/lease/fencing/idempotency property fuzzer against live PostgreSQL 16!
    try pg_a.execAdminSimple("TRUNCATE nodes, edges, wal_intents, leases, idempotency_keys, observer_heartbeats, reconcile_pauses");
    const prop_wal = @import("../tests/prop_wal_lease.zig");
    try prop_wal.runWalLeasePropertyFuzzer(alloc, store_a, store_b, 0x50B57A7E, 100);
}
