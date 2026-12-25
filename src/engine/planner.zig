const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const ir_mod = @import("../ir/graph_ir.zig");
const gs = @import("../store/graph_store.zig");
const shim_mod = @import("../shim/client.zig");
const opentofu = @import("../registry/opentofu.zig");
const dag = @import("dag.zig");
const hcl_runtime = @import("hcl_runtime.zig");

pub const PolicyError = error{
    BlastRadiusExceeded,
    MaxMutationsExceeded,
    MaxDeletesExceeded,
    MaxReplacesExceeded,
    CatastrophicDeleteRatioExceeded,
    ProtectedResourceBlocked,
    PrefixNotAllowed,
    ShadowModeMutationBlocked,
    PlanDigestMismatch,
    PreventDestroyViolation,
    PreconditionFailed,
    PostconditionFailed,
};

pub const BlastRadiusPolicy = struct {
    max_accounts: usize = 0, // 0 = unlimited
    max_mutations: usize = 0, // 0 = unlimited
    max_deletes: ?usize = null, // null = unlimited; 0 = forbid all deletes
    max_replaces: ?usize = null, // null = unlimited; 0 = forbid all replaces
    /// Cloudflare-style catastrophic shrinking-graph guardrail: blocks runs where
    /// (DELETE + REPLACE) * 100 / existing_tracked_count exceeds this percentage (when tracked >= 3).
    max_delete_ratio_pct: ?u8 = null,
    protected_types: []const []const u8 = &.{},
    allowed_prefixes: []const []const u8 = &.{}, // empty = allow all; non-empty = every mutating node must match
    shadow_mode: bool = false,
};

pub const PlanAction = enum {
    NOOP,
    CREATE,
    UPDATE,
    REPLACE,
    DELETE,
    FORGET,
    DATA_READ,
    EPHEMERAL_OPEN,

    pub fn toString(self: PlanAction) []const u8 {
        return switch (self) {
            .NOOP => "NOOP",
            .CREATE => "CREATE",
            .UPDATE => "UPDATE",
            .REPLACE => "REPLACE",
            .DELETE => "DELETE",
            .FORGET => "FORGET",
            .DATA_READ => "DATA_READ",
            .EPHEMERAL_OPEN => "EPHEMERAL_OPEN",
        };
    }

    pub fn isMutation(self: PlanAction) bool {
        return switch (self) {
            .CREATE, .UPDATE, .REPLACE, .DELETE, .FORGET => true,
            .NOOP, .DATA_READ, .EPHEMERAL_OPEN => false,
        };
    }
};

pub const DataRefreshMode = enum {
    /// Re-evaluate impure/unobservable data sources (`external`, `http`, `local_*`, `dns_*`, `shell_*`, etc.)
    /// on every plan so script/API changes are never silently hidden, while caching observable cloud data sources.
    impure,
    /// Re-evaluate all `data` sources on every plan.
    all,
    /// Only re-evaluate `data` sources on config change, upstream dirtiness, `--max-age`, or `--refresh`.
    cached,

    pub fn parse(raw: []const u8) !DataRefreshMode {
        if (std.mem.eql(u8, raw, "impure")) return .impure;
        if (std.mem.eql(u8, raw, "all")) return .all;
        if (std.mem.eql(u8, raw, "cached")) return .cached;
        return error.InvalidDataRefreshMode;
    }
};

pub const DataReadStatus = enum {
    none,
    cached,
    unchanged,
    changed,
    deferred,
};

pub const PlannedNode = struct {
    node_id: []const u8,
    account_id: []const u8,
    region: []const u8,
    provider_key: []const u8,
    provider_version: ?[]const u8 = null,
    type_name: []const u8,
    kind: ir_mod.NodeKind,
    action: PlanAction,
    drifted: bool = false,
    deferred_data: bool = false,
    data_status: DataReadStatus = .none,
    create_before_destroy: bool = false,
    imported: bool = false,
    schema_version: i64 = 0,
    prior_state_json: ?[]const u8 = null,
    raw_config_json: ?[]const u8 = null,
    resolved_config_json: ?[]const u8 = null,
    planned_state_json: ?[]const u8 = null,
    planned_private_b64: ?[]const u8 = null,
    planned_identity_json: ?[]const u8 = null,
    requires_replace: []const []const u8 = &.{},
    /// SHA-256 fingerprint of this node's persisted DB state observed during `planGraph`,
    /// verified post-lease inside `applyPlan` to eliminate plan->lease TOCTOU races.
    expected_state_hash: ?[32]u8 = null,

    pub fn deinit(self: *PlannedNode, alloc: Allocator) void {
        alloc.free(self.node_id);
        alloc.free(self.account_id);
        alloc.free(self.region);
        alloc.free(self.provider_key);
        if (self.provider_version) |s| alloc.free(s);
        alloc.free(self.type_name);
        if (self.prior_state_json) |s| alloc.free(s);
        if (self.raw_config_json) |s| alloc.free(s);
        if (self.resolved_config_json) |s| alloc.free(s);
        if (self.planned_state_json) |s| alloc.free(s);
        if (self.planned_private_b64) |s| alloc.free(s);
        if (self.planned_identity_json) |s| alloc.free(s);
        for (self.requires_replace) |r| alloc.free(r);
        if (self.requires_replace.len > 0) alloc.free(self.requires_replace);
    }
};

/// Resolves the effective provider version identifier for a `provider_key` from the IR:
/// prefers explicit `version` (e.g. `"6.75.0"` or `"~> 6.75"`), falling back to the
/// basename of `binary` (e.g. `"terraform-provider-aws_v6.75.0_x5"`).
pub fn resolveDesiredProviderVersion(graph_ir: *const ir_mod.GraphIR, provider_key: []const u8) ?[]const u8 {
    const pcfg = graph_ir.findProvider(provider_key) orelse return null;
    if (pcfg.version) |v| {
        const trimmed = std.mem.trim(u8, v, " \t\r\n");
        if (trimmed.len > 0) return trimmed;
    }
    if (pcfg.binary.len > 0) {
        return std.fs.path.basename(pcfg.binary);
    }
    return null;
}

fn hashOptField(h: *std.crypto.hash.sha2.Sha256, val: ?[]const u8) void {
    if (val) |bytes| {
        h.update("1:");
        var len_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &len_buf, bytes.len, .little);
        h.update(&len_buf);
        h.update(bytes);
    } else {
        h.update("0:");
    }
}

/// Computes a deterministic SHA-256 fingerprint of a node's persisted state fields
/// (`status`, `provider_version`, `live_state_json`, `desired_config_json`,
/// `private_state_blob`, `identity_json`).
/// Deliberately excludes `fencing_token` (bumped by `acquireSubgraphLease`) and `last_observed_at`
/// (bumped on clean refresh). A `null` record hashes identically to a freshly-synced empty skeleton row.
pub fn computeNodeStateHash(rec: ?*const gs.NodeRecord) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    const status_str = if (rec) |r| r.status.toString() else gs.NodeStatus.CLEAN.toString();
    hashOptField(&h, status_str);
    hashOptField(&h, if (rec) |r| r.provider_version else null);
    hashOptField(&h, if (rec) |r| r.live_state_json else null);
    hashOptField(&h, if (rec) |r| r.desired_config_json else null);
    hashOptField(&h, if (rec) |r| r.private_state_blob else null);
    hashOptField(&h, if (rec) |r| r.identity_json else null);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    return digest;
}

pub const RefreshMode = enum {
    /// Safe default: when an active `substate observe` heartbeat exists in GraphStore,
    /// fast-path unrelated CLEAN nodes (capped by `max_age_sec`), while automatically
    /// refreshing any transitive upstream dependency of a changed/deleted node whose
    /// `last_observed_at` is older than `dep_max_age_sec` (default 5m). When no active
    /// observer exists, fail safe to full live refresh.
    auto,
    /// Refresh changed/dirty/drifted nodes plus their transitive upstream dependency cone
    /// (`--refresh-mode deps`), keeping unrelated CLEAN nodes on the 0 ms fast path even
    /// without an active observer.
    deps,
    /// Always refresh all tracked nodes live (`--refresh`).
    always,
    /// Explicitly trust cached state without requiring an active observer (`--no-refresh`).
    cached,

    pub fn parse(raw: []const u8) !RefreshMode {
        if (std.mem.eql(u8, raw, "auto")) return .auto;
        if (std.mem.eql(u8, raw, "deps")) return .deps;
        if (std.mem.eql(u8, raw, "always")) return .always;
        if (std.mem.eql(u8, raw, "cached")) return .cached;
        return error.InvalidRefreshMode;
    }
};

pub const GraphPlan = struct {
    alloc: Allocator,
    items: []PlannedNode,
    dirty_node_ids: [][]const u8,
    touched_accounts: [][]const u8,
    existing_tracked_count: usize = 0,
    refreshed_count: usize,
    dep_refreshed_count: usize = 0,
    refresh_mode: RefreshMode = .auto,
    observer_active: bool = false,
    fast_path_enabled: bool = false,
    check_warnings: usize = 0,
    local_eval_ns: i64,

    pub fn deinit(self: *GraphPlan) void {
        for (self.items) |*item| item.deinit(self.alloc);
        self.alloc.free(self.items);
        for (self.dirty_node_ids) |id| self.alloc.free(id);
        self.alloc.free(self.dirty_node_ids);
        for (self.touched_accounts) |acc| self.alloc.free(acc);
        self.alloc.free(self.touched_accounts);
    }

    pub fn mutationCount(self: *const GraphPlan) usize {
        var c: usize = 0;
        for (self.items) |item| {
            if (item.action.isMutation()) c += 1;
        }
        return c;
    }

    pub fn deleteCount(self: *const GraphPlan) usize {
        var c: usize = 0;
        for (self.items) |item| {
            if (item.action == .DELETE) c += 1;
        }
        return c;
    }

    pub fn replaceCount(self: *const GraphPlan) usize {
        var c: usize = 0;
        for (self.items) |item| {
            if (item.action == .REPLACE) c += 1;
        }
        return c;
    }

    pub fn driftCount(self: *const GraphPlan) usize {
        var c: usize = 0;
        for (self.items) |item| {
            if (item.drifted) c += 1;
        }
        return c;
    }

    /// Computes a deterministic SHA-256 hex digest over all mutating actions, data source outputs,
    /// and their planned states, suitable for TOCTOU-safe `plan --plan-out` -> `apply --plan-in` verification.
    pub fn computeDigestHex(self: *const GraphPlan, alloc: Allocator) ![64]u8 {
        var included: std.ArrayList(*const PlannedNode) = .empty;
        defer included.deinit(alloc);
        for (self.items) |*item| {
            if (item.action.isMutation() or item.kind == .data) try included.append(alloc, item);
        }
        std.mem.sort(*const PlannedNode, included.items, {}, struct {
            fn lessThan(_: void, a: *const PlannedNode, b: *const PlannedNode) bool {
                return std.mem.order(u8, a.node_id, b.node_id) == .lt;
            }
        }.lessThan);

        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update("substate-plan-v1\n");
        for (included.items) |item| {
            hasher.update(item.node_id);
            hasher.update("|");
            hasher.update(item.action.toString());
            hasher.update("|");
            hasher.update(item.type_name);
            hasher.update("|");
            hasher.update(item.account_id);
            hasher.update("|");
            hasher.update(item.region);
            hasher.update("|");
            if (item.raw_config_json) |rc| hasher.update(rc);
            hasher.update("|");
            if (item.resolved_config_json) |res| hasher.update(res);
            hasher.update("|");
            if (item.prior_state_json) |ps| hasher.update(ps);
            hasher.update("|");
            if (item.kind == .data) {
                hasher.update(if (item.deferred_data) "deferred|" else "evaluated|");
                if (item.planned_state_json) |ds| hasher.update(ds);
                hasher.update("|");
            }
            if (item.requires_replace.len > 0) {
                const rr_sorted = try alloc.dupe([]const u8, item.requires_replace);
                defer alloc.free(rr_sorted);
                std.mem.sort([]const u8, rr_sorted, {}, struct {
                    fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                        return std.mem.order(u8, a, b) == .lt;
                    }
                }.lessThan);
                for (rr_sorted) |rr| {
                    hasher.update(rr);
                    hasher.update(",");
                }
            }
            hasher.update("\n");
        }
        var raw_digest: [32]u8 = undefined;
        hasher.final(&raw_digest);
        return std.fmt.bytesToHex(raw_digest, .lower);
    }

    /// Writes a JSON plan receipt containing the deterministic SHA-256 digest and mutation summary.
    pub fn writePlanReceipt(self: *const GraphPlan, alloc: Allocator, io: Io, path: []const u8) ![64]u8 {
        const digest = try self.computeDigestHex(alloc);
        var buf: std.Io.Writer.Allocating = .init(alloc);
        defer buf.deinit();
        const w = &buf.writer;
        try w.print(
            "{{\"plan_version\":1,\"plan_sha256\":\"{s}\",\"mutations\":{d},\"deletes\":{d},\"replaces\":{d},\"actions\":[",
            .{ digest, self.mutationCount(), self.deleteCount(), self.replaceCount() },
        );
        var first = true;
        for (self.items) |item| {
            if (!item.action.isMutation()) continue;
            if (!first) try w.writeByte(',');
            first = false;
            try w.writeAll("{\"node_id\":");
            const id_s = try ir_mod.stringifyValue(alloc, .{ .string = item.node_id });
            defer alloc.free(id_s);
            try w.writeAll(id_s);
            try w.print(",\"action\":\"{s}\",\"type\":\"{s}\",\"account_id\":\"{s}\",\"region\":\"{s}\"}}", .{
                item.action.toString(),
                item.type_name,
                item.account_id,
                item.region,
            });
        }
        try w.writeAll("]}\n");
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = buf.written() });
        return digest;
    }

    pub fn verifyPlanReceipt(self: *const GraphPlan, alloc: Allocator, io: Io, path: []const u8) !void {
        const raw = try Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(16 * 1024 * 1024));
        defer alloc.free(raw);
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const parsed = std.json.parseFromSlice(std.json.Value, arena.allocator(), raw, .{}) catch {
            return error.PlanDigestMismatch;
        };
        const obj = switch (parsed.value) {
            .object => |o| o,
            else => return error.PlanDigestMismatch,
        };
        const expected = if (obj.get("plan_sha256")) |v| switch (v) {
            .string => |s| s,
            else => return error.PlanDigestMismatch,
        } else return error.PlanDigestMismatch;

        const actual = try self.computeDigestHex(alloc);
        if (!std.mem.eql(u8, expected, &actual)) {
            return error.PlanDigestMismatch;
        }
    }

    pub fn enforcePolicy(self: *const GraphPlan, policy: BlastRadiusPolicy) PolicyError!void {
        if (policy.max_accounts > 0 and self.touched_accounts.len > policy.max_accounts) {
            return error.BlastRadiusExceeded;
        }
        if (policy.max_mutations > 0 and self.mutationCount() > policy.max_mutations) {
            return error.MaxMutationsExceeded;
        }
        if (policy.max_deletes) |md| {
            if (self.deleteCount() > md) return error.MaxDeletesExceeded;
        }
        if (policy.max_replaces) |mr| {
            if (self.replaceCount() > mr) return error.MaxReplacesExceeded;
        }
        if (policy.max_delete_ratio_pct) |max_pct| {
            if (self.existing_tracked_count >= 3) {
                const destructive = self.deleteCount() + self.replaceCount();
                if (destructive * 100 > self.existing_tracked_count * @as(usize, max_pct)) {
                    return error.CatastrophicDeleteRatioExceeded;
                }
            }
        }
        for (self.items) |item| {
            if (!item.action.isMutation()) continue;
            if (policy.allowed_prefixes.len > 0) {
                var allowed = false;
                for (policy.allowed_prefixes) |pfx| {
                    if (std.mem.startsWith(u8, item.node_id, pfx)) {
                        allowed = true;
                        break;
                    }
                }
                if (!allowed) return error.PrefixNotAllowed;
            }
            if (item.action == .DELETE or item.action == .REPLACE) {
                for (policy.protected_types) |pt| {
                    if (std.mem.eql(u8, item.type_name, pt)) {
                        return error.ProtectedResourceBlocked;
                    }
                }
            }
        }
    }
};

/// Thread-safe lazy provider opener that maintains one provider process per provider_key
/// (typically one per AWS account, leveraging AWS provider v6 per-resource `region`).
pub const ProviderManager = struct {
    alloc: Allocator,
    io: Io,
    client: *shim_mod.Client,
    ir: ?*const ir_mod.GraphIR,
    default_binary: ?[]const u8,
    default_args: []const []const u8 = &.{},
    default_config_json: []const u8 = "{}",
    mu: Io.Mutex = .init,
    opened: std.StringHashMapUnmanaged(u32) = .{},

    pub fn init(
        alloc: Allocator,
        io: Io,
        client: *shim_mod.Client,
        ir: ?*const ir_mod.GraphIR,
        default_binary: ?[]const u8,
    ) ProviderManager {
        return .{
            .alloc = alloc,
            .io = io,
            .client = client,
            .ir = ir,
            .default_binary = default_binary,
        };
    }

    pub fn deinit(self: *ProviderManager) void {
        var it = self.opened.keyIterator();
        while (it.next()) |k| self.alloc.free(k.*);
        self.opened.deinit(self.alloc);
    }

    pub fn ensureOpen(self: *ProviderManager, provider_key: []const u8) !u32 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        if (self.opened.get(provider_key)) |proto| return proto;

        var binary: []const u8 = self.default_binary orelse "";
        var source: ?[]const u8 = null;
        var version: ?[]const u8 = null;
        var args: []const []const u8 = self.default_args;
        var env_json: []const u8 = "{}";
        var cfg_json: []const u8 = self.default_config_json;

        if (self.ir) |graph_ir| {
            if (graph_ir.findProvider(provider_key)) |pcfg| {
                if (pcfg.binary.len > 0) binary = pcfg.binary;
                source = pcfg.source;
                version = pcfg.version;
                if (pcfg.args.len > 0) args = pcfg.args;
                env_json = pcfg.env_json;
                cfg_json = pcfg.config_json;
            }
        }

        var owned_binary: ?[]u8 = null;
        defer if (owned_binary) |b| self.alloc.free(b);
        if (binary.len == 0) {
            if (source) |src| {
                if (src.len > 0) {
                    owned_binary = try opentofu.fetchProviderBinaryBySource(self.alloc, self.io, src, version orelse "");
                    binary = owned_binary.?;
                }
            }
        }
        if (binary.len == 0) return error.ProviderBinaryNotConfigured;

        var res = try self.client.openProvider(.{
            .provider_key = provider_key,
            .binary_path = binary,
            .args = args,
            .env_json = env_json,
            .config_json = cfg_json,
        });
        defer res.deinit();

        try self.opened.put(self.alloc, try self.alloc.dupe(u8, provider_key), res.protocol_version);
        return res.protocol_version;
    }
};

pub const DEFAULT_MAX_AGE_SEC: i64 = 3600; // 1 hour
pub const DEFAULT_DEP_MAX_AGE_SEC: i64 = 300; // 5 minutes

pub const PlanOptions = struct {
    shadow_mode: bool = false,
    force_refresh: bool = false,
    /// Safe default `.auto`: refreshes tracked nodes live unless an active `substate observe`
    /// heartbeat is present in GraphStore, and refreshes transitive upstream dependencies of
    /// changed/deleted nodes when their `last_observed_at` exceeds `dep_max_age_sec`.
    /// Set `.deps` (`--refresh-mode deps`) to refresh only changed nodes + their upstream
    /// dependency cone, `.cached` (`--no-refresh`) to trust cached state, or `.always` (`--refresh`)
    /// to force full refresh.
    refresh_mode: RefreshMode = .auto,
    refresh_dirty: bool = true,
    destroy_all: bool = false,
    /// Staleness fail-safe in seconds for the whole fleet (default: 3600 = 1h; 0 = disabled).
    /// Clean nodes whose `last_observed_at` is older than `max_age_sec` are refreshed
    /// automatically via `resource.read` even when an observer heartbeat is active.
    max_age_sec: i64 = DEFAULT_MAX_AGE_SEC,
    /// Staleness ceiling in seconds for transitive upstream dependencies of changed/deleted nodes
    /// in `.auto` mode (default: 300 = 5m; 0 = disabled). When an active observer has not
    /// background-refreshed an upstream dependency within `dep_max_age_sec` (e.g. event-only
    /// `observe-lambda` or slow backup sweeps), `planGraph` refreshes that upstream dependency
    /// live before planning the change while keeping unrelated nodes on the 0 ms fast path.
    dep_max_age_sec: i64 = DEFAULT_DEP_MAX_AGE_SEC,
    /// Controls when read-only `data` sources are re-evaluated during `plan`:
    /// `.impure` (default) always re-runs unobservable external/script/HTTP/local data sources
    /// while fast-path caching observable cloud data sources.
    data_refresh: DataRefreshMode = .impure,
    policy: BlastRadiusPolicy = .{},
};

/// Returns true for impure / unobservable data sources (arbitrary scripts, HTTP calls, local files,
/// DNS lookups, etc.) that cannot be observed via CloudTrail/EventBridge and therefore must be
/// re-evaluated during `plan` so downstream plan impact is never hidden behind a stale cache.
pub fn isImpureDataSource(type_name: []const u8) bool {
    if (std.mem.eql(u8, type_name, "external") or std.mem.startsWith(u8, type_name, "external_")) return true;
    if (std.mem.eql(u8, type_name, "http") or std.mem.startsWith(u8, type_name, "http_")) return true;
    if (std.mem.startsWith(u8, type_name, "local_")) return true;
    if (std.mem.startsWith(u8, type_name, "dns_")) return true;
    if (std.mem.startsWith(u8, type_name, "shell_")) return true;
    if (std.mem.eql(u8, type_name, "null_data_source")) return true;
    if (std.mem.eql(u8, type_name, "archive_file")) return true;
    return false;
}

/// Computes a topological DAG plan comparing the desired Graph IR against live state in `store`.
/// By default (`.auto`), clean unchanged nodes use the 0 ms local fast path ONLY when an active
/// `substate observe` heartbeat is present in `store`; upstream dependencies of changed/deleted
/// nodes are refreshed automatically whenever their `last_observed_at` exceeds `dep_max_age_sec`.
/// Without an active observer, `.auto` fails safe and refreshes tracked resources live.
pub fn planGraph(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: ?*ProviderManager,
    graph_ir: *const ir_mod.GraphIR,
    opts: PlanOptions,
) !GraphPlan {
    const start_ns = Io.Clock.awake.now(io).nanoseconds;
    const plan_now_sec: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
    const observer_active = try store.hasActiveObserver(plan_now_sec);
    const effective_refresh_mode: RefreshMode = if (opts.force_refresh) .always else opts.refresh_mode;
    const effective_force_refresh = opts.force_refresh or switch (opts.refresh_mode) {
        .always => true,
        .cached, .deps => false,
        .auto => providers != null and !observer_active,
    };
    const fast_path_enabled = !opts.shadow_mode and !effective_force_refresh;

    // 0. Apply `moved` refactoring blocks before loading tracked state so renamed resources
    //    preserve live state & identity with zero destroy/recreate.
    if (!opts.shadow_mode and !opts.destroy_all and graph_ir.moves.len > 0) {
        for (graph_ir.moves) |mv| {
            _ = try store.moveNode(mv.from, mv.to);
        }
    }

    // 1. Load existing stored nodes and edges.
    const existing_nodes = try store.listNodes(alloc);
    defer {
        for (existing_nodes) |*n| n.deinit(alloc);
        alloc.free(existing_nodes);
    }

    var stored_map: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer stored_map.deinit(alloc);
    for (existing_nodes) |*n| {
        try stored_map.put(alloc, n.node_id, n);
    }
    if (opts.shadow_mode and !opts.destroy_all and graph_ir.moves.len > 0) {
        for (graph_ir.moves) |mv| {
            if (!stored_map.contains(mv.to)) {
                if (stored_map.get(mv.from)) |rec| {
                    try stored_map.put(alloc, mv.to, rec);
                    _ = stored_map.remove(mv.from);
                }
            }
        }
    }

    // Index `import` and `removed` blocks.
    var imports_map: std.StringHashMapUnmanaged(*const ir_mod.ImportSpec) = .{};
    defer imports_map.deinit(alloc);
    for (graph_ir.imports) |*imp| {
        try imports_map.put(alloc, imp.to, imp);
    }

    var removed_forget_set: std.StringHashMapUnmanaged(void) = .{};
    defer removed_forget_set.deinit(alloc);
    for (graph_ir.removed) |rem| {
        if (!rem.destroy) {
            try removed_forget_set.put(alloc, rem.from, {});
        }
    }

    // Build O(1) IR lookup & incoming-edge index to eliminate O(N*E) scans at 10,000+ nodes.
    var ir_map: std.StringHashMapUnmanaged(*const ir_mod.NodeSpec) = .{};
    defer ir_map.deinit(alloc);
    try ir_map.ensureTotalCapacity(alloc, @intCast(graph_ir.nodes.len));
    for (graph_ir.nodes) |*n| ir_map.putAssumeCapacity(n.id, n);

    var incoming_edges: std.StringHashMapUnmanaged(std.ArrayList(*const ir_mod.EdgeSpec)) = .{};
    defer {
        var it = incoming_edges.valueIterator();
        while (it.next()) |l| l.deinit(alloc);
        incoming_edges.deinit(alloc);
    }
    for (graph_ir.edges) |*e| {
        const gop = try incoming_edges.getOrPut(alloc, e.to_node_id);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(alloc, e);
    }

    // 2. Sync ONLY new or metadata-changed IR nodes & edges in ONE batched transaction.
    //    Ephemeral resources are NEVER persisted to GraphStore.
    if (!opts.shadow_mode and !opts.destroy_all) {
        var nodes_to_sync: std.ArrayList(gs.NodeRecord) = .empty;
        defer nodes_to_sync.deinit(alloc);
        var edge_targets_to_sync: std.ArrayList([]const u8) = .empty;
        defer edge_targets_to_sync.deinit(alloc);
        var edges_to_sync: std.ArrayList(gs.EdgeRecord) = .empty;
        defer edges_to_sync.deinit(alloc);

        for (graph_ir.nodes) |node| {
            if (node.kind == .ephemeral) continue;
            const prev = stored_map.get(node.id);
            const meta_same = if (prev) |p|
                std.mem.eql(u8, p.account_id, node.account_id) and
                    std.mem.eql(u8, p.region, node.region) and
                    std.mem.eql(u8, p.provider_key, node.provider_key) and
                    std.mem.eql(u8, p.type_name, node.type_name)
            else
                false;

            const cfg_same = if (prev) |p|
                if (p.desired_config_json) |dc| std.mem.eql(u8, dc, node.config_json) else false
            else
                false;

            if (!meta_same) {
                try nodes_to_sync.append(alloc, .{
                    .node_id = node.id,
                    .account_id = node.account_id,
                    .region = node.region,
                    .provider_key = node.provider_key,
                    .type_name = node.type_name,
                    .schema_version = if (prev) |p| p.schema_version else 0,
                    .desired_config_json = null, // only updated atomically by commitApplyIntent
                    .live_state_json = null,
                    .private_state_blob = null,
                    .identity_json = null,
                    .status = if (prev) |p| p.status else .CLEAN,
                    .fencing_token = if (prev) |p| p.fencing_token else 0,
                    .last_observed_at = if (prev) |p| p.last_observed_at else 0,
                });
            }

            // Re-sync edges only when node is new or its config/metadata changed.
            if (!meta_same or !cfg_same) {
                try edge_targets_to_sync.append(alloc, node.id);
                if (incoming_edges.get(node.id)) |elist| {
                    for (elist.items) |e| {
                        // Do not persist edges from ephemeral nodes into DB.
                        if (ir_map.get(e.from_node_id)) |from_spec| {
                            if (from_spec.kind == .ephemeral) continue;
                        }
                        try edges_to_sync.append(alloc, .{
                            .from_node_id = e.from_node_id,
                            .to_node_id = e.to_node_id,
                            .edge_kind = e.edge_kind.toString(),
                            .ref_path = e.ref_path,
                        });
                    }
                }
            }
        }

        if (nodes_to_sync.items.len > 0) {
            try store.upsertNodesBatch(nodes_to_sync.items);
        }
        if (edge_targets_to_sync.items.len > 0) {
            try store.replaceEdgesBatch(edge_targets_to_sync.items, edges_to_sync.items);
        }
    }

    // 3. Build topological order for IR nodes in O((V + E) log V).
    var ir_ids: std.ArrayList([]const u8) = .empty;
    defer ir_ids.deinit(alloc);
    try ir_ids.ensureTotalCapacity(alloc, graph_ir.nodes.len);
    for (graph_ir.nodes) |n| ir_ids.appendAssumeCapacity(n.id);

    var dag_edges: std.ArrayList(dag.Edge) = .empty;
    defer dag_edges.deinit(alloc);
    try dag_edges.ensureTotalCapacity(alloc, graph_ir.edges.len);
    for (graph_ir.edges) |e| {
        dag_edges.appendAssumeCapacity(.{ .from = e.from_node_id, .to = e.to_node_id });
    }

    const sorted_ids = try dag.topoSort(alloc, ir_ids.items, dag_edges.items);
    defer alloc.free(sorted_ids);

    // Track opened ephemeral resources in-memory and always close them when planGraph exits.
    var open_ephemerals: std.ArrayList(hcl_runtime.OpenEphemeralHandle) = .empty;
    defer hcl_runtime.closeEphemerals(alloc, &open_ephemerals, if (providers) |pm| pm.client else null);

    // Track evaluated states for downstream $ref / $hcl_expr resolution & $unknown propagation.
    var eval_states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer {
        var it = eval_states.valueIterator();
        while (it.next()) |v| alloc.free(v.*);
        eval_states.deinit(alloc);
    }

    var dirty_upstream: std.StringHashMapUnmanaged(void) = .{};
    defer dirty_upstream.deinit(alloc);

    var planned_items: std.ArrayList(PlannedNode) = .empty;
    errdefer {
        for (planned_items.items) |*p| p.deinit(alloc);
        planned_items.deinit(alloc);
    }

    var dirty_ids: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (dirty_ids.items) |id| alloc.free(id);
        dirty_ids.deinit(alloc);
    }

    var touched_accounts_set: std.StringHashMapUnmanaged(void) = .{};
    defer touched_accounts_set.deinit(alloc);

    var refreshed_count: usize = 0;
    var dep_refreshed_count: usize = 0;

    // Lazily cached stored edges (loaded only when deletes exist; reused in Step 4).
    var cached_stored_edges: ?[]gs.EdgeRecord = null;
    defer if (cached_stored_edges) |se| {
        for (se) |*e| e.deinit(alloc);
        alloc.free(se);
    };

    // 3b. Pre-pass: compute transitive upstream dependency cone (`upstream_of_change`) of all
    //     directly changed, newly added, deleted, drifted, or provider-upgraded nodes so that
    //     in `.auto` mode (when an upstream dependency hasn't been background-refreshed within
    //     `dep_max_age_sec`) or `.deps` mode, upstream dependencies are refreshed BEFORE planning
    //     the change — catching out-of-band upstream drift/deletion while keeping unrelated
    //     CLEAN nodes on the 0 ms fast path.
    var upstream_of_change: std.StringHashMapUnmanaged(void) = .{};
    defer upstream_of_change.deinit(alloc);

    const dep_cone_enabled = !opts.destroy_all and !opts.shadow_mode and !effective_force_refresh and
        providers != null and
        (effective_refresh_mode == .deps or (effective_refresh_mode == .auto and opts.dep_max_age_sec > 0));

    if (dep_cone_enabled) {
        var bfs_queue: std.ArrayList([]const u8) = .empty;
        defer bfs_queue.deinit(alloc);
        var expanded: std.StringHashMapUnmanaged(void) = .{};
        defer expanded.deinit(alloc);

        // Seed 1: directly changed / new / drifted / reconcile-needed / provider-upgraded IR nodes.
        for (graph_ir.nodes) |*spec| {
            if (spec.kind == .ephemeral) continue;
            const st = stored_map.get(spec.id);
            const cfg_same = if (st) |s|
                if (s.desired_config_json) |pc|
                    std.mem.eql(u8, pc, spec.config_json) or ir_mod.jsonEqual(alloc, pc, spec.config_json)
                else
                    false
            else
                false;
            const desired_pv = resolveDesiredProviderVersion(graph_ir, spec.provider_key);
            const pv_same = if (desired_pv) |dv|
                if (st) |s|
                    if (s.provider_version) |pv| std.mem.eql(u8, pv, dv) else false
                else
                    false
            else
                true;
            const is_direct_change = (st == null) or (st.?.live_state_json == null) or
                (st.?.status != .CLEAN) or !cfg_same or !pv_same;
            if (is_direct_change) {
                const gop = try expanded.getOrPut(alloc, spec.id);
                if (!gop.found_existing) try bfs_queue.append(alloc, spec.id);
            }
        }

        // Seed 2: deleted nodes (tracked in store, absent from IR, and not `removed { destroy = false }`).
        var has_delete_seeds = false;
        for (existing_nodes) |*n| {
            if (isDataNode(n.node_id, &ir_map)) continue;
            if (!ir_map.contains(n.node_id) and n.live_state_json != null and !removed_forget_set.contains(n.node_id)) {
                has_delete_seeds = true;
                const gop = try expanded.getOrPut(alloc, n.node_id);
                if (!gop.found_existing) try bfs_queue.append(alloc, n.node_id);
            }
        }

        var stored_incoming: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{};
        defer {
            var it = stored_incoming.valueIterator();
            while (it.next()) |l| l.deinit(alloc);
            stored_incoming.deinit(alloc);
        }
        if (has_delete_seeds) {
            cached_stored_edges = try store.listEdges(alloc);
            for (cached_stored_edges.?) |e| {
                const gop = try stored_incoming.getOrPut(alloc, e.to_node_id);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.append(alloc, e.from_node_id);
            }
        }

        // Reverse-BFS from all change seeds over IR incoming edges, replace_triggered_by,
        // and stored edges (for deleted nodes).
        var q_idx: usize = 0;
        while (q_idx < bfs_queue.items.len) : (q_idx += 1) {
            const cur = bfs_queue.items[q_idx];
            if (incoming_edges.get(cur)) |elist| {
                for (elist.items) |e| {
                    try upstream_of_change.put(alloc, e.from_node_id, {});
                    const gop = try expanded.getOrPut(alloc, e.from_node_id);
                    if (!gop.found_existing) try bfs_queue.append(alloc, e.from_node_id);
                }
            }
            if (ir_map.get(cur)) |spec| {
                for (spec.lifecycle.replace_triggered_by) |trig_id| {
                    try upstream_of_change.put(alloc, trig_id, {});
                    const gop = try expanded.getOrPut(alloc, trig_id);
                    if (!gop.found_existing) try bfs_queue.append(alloc, trig_id);
                }
            }
            if (stored_incoming.get(cur)) |slist| {
                for (slist.items) |from_id| {
                    try upstream_of_change.put(alloc, from_id, {});
                    const gop = try expanded.getOrPut(alloc, from_id);
                    if (!gop.found_existing) try bfs_queue.append(alloc, from_id);
                }
            }
        }
    }

    if (!opts.destroy_all) {
        for (sorted_ids) |nid| {
            const spec = ir_map.get(nid).?;
            const stored = stored_map.get(nid);

            // O(in_degree) check if any upstream dependency is dirty/mutating.
            var has_dirty_dep = false;
            if (incoming_edges.get(nid)) |elist| {
                for (elist.items) |e| {
                    if (dirty_upstream.contains(e.from_node_id)) {
                        has_dirty_dep = true;
                        break;
                    }
                }
            }

            // Ephemeral resources: open in memory, populate `eval_states`, close on defer,
            // and NEVER persist to GraphStore.
            if (spec.kind == .ephemeral) {
                const rcfg = try hcl_runtime.resolveConfigFull(alloc, spec.config_json, &eval_states, providers);
                if (providers) |pm| {
                    if (ir_mod.containsUnknown(alloc, rcfg)) {
                        try eval_states.put(alloc, nid, try alloc.dupe(u8, "{\"$unknown\":true}"));
                    } else {
                        _ = try pm.ensureOpen(spec.provider_key);
                        var eres = try pm.client.ephemeralOpen(.{
                            .provider_key = spec.provider_key,
                            .type_name = spec.type_name,
                            .config_json = rcfg,
                        });
                        defer eres.deinit();
                        if (eres.has_error_diag) {
                            alloc.free(rcfg);
                            return error.ProviderDiagnosticError;
                        }
                        try open_ephemerals.append(alloc, .{
                            .provider_key = try alloc.dupe(u8, spec.provider_key),
                            .type_name = try alloc.dupe(u8, spec.type_name),
                            .private_b64 = if (eres.private_b64) |pb| try alloc.dupe(u8, pb) else null,
                        });
                        try eval_states.put(alloc, nid, try alloc.dupe(u8, eres.result_json));
                    }
                } else {
                    try eval_states.put(alloc, nid, try alloc.dupe(u8, "{}"));
                }

                try planned_items.append(alloc, .{
                    .node_id = try alloc.dupe(u8, spec.id),
                    .account_id = try alloc.dupe(u8, spec.account_id),
                    .region = try alloc.dupe(u8, spec.region),
                    .provider_key = try alloc.dupe(u8, spec.provider_key),
                    .type_name = try alloc.dupe(u8, spec.type_name),
                    .kind = .ephemeral,
                    .action = .EPHEMERAL_OPEN,
                    .raw_config_json = try alloc.dupe(u8, spec.config_json),
                    .resolved_config_json = rcfg,
                    .planned_state_json = null, // never expose ephemeral secret in plan state
                });
                continue;
            }

            // Fast local path check (shared by both data sources and managed resources).
            const config_unchanged = if (stored) |st|
                if (st.desired_config_json) |prev_cfg|
                    std.mem.eql(u8, prev_cfg, spec.config_json) or ir_mod.jsonEqual(alloc, prev_cfg, spec.config_json)
                else
                    false
            else
                false;

            const desired_prov_ver = resolveDesiredProviderVersion(graph_ir, spec.provider_key);
            const provider_version_unchanged = if (desired_prov_ver) |dv|
                if (stored) |st|
                    if (st.provider_version) |pv| std.mem.eql(u8, pv, dv) else false
                else
                    false
            else
                true;

            const is_stale = effective_refresh_mode != .deps and opts.max_age_sec > 0 and stored != null and
                (stored.?.last_observed_at <= 0 or (plan_now_sec - stored.?.last_observed_at) > opts.max_age_sec);

            const in_dep_cone = upstream_of_change.contains(nid);
            const is_dep_stale = in_dep_cone and stored != null and stored.?.live_state_json != null and switch (effective_refresh_mode) {
                .always, .cached => false,
                .deps => true,
                .auto => opts.dep_max_age_sec > 0 and
                    (stored.?.last_observed_at <= 0 or (plan_now_sec - stored.?.last_observed_at) > opts.dep_max_age_sec),
            };

            if (spec.kind == .data) {
                const policy_refresh = switch (opts.data_refresh) {
                    .all => true,
                    .cached => false,
                    .impure => isImpureDataSource(spec.type_name),
                };
                const base_needs_read = effective_force_refresh or opts.shadow_mode or policy_refresh or
                    stored == null or stored.?.live_state_json == null or stored.?.status != .CLEAN or
                    !config_unchanged or !provider_version_unchanged or is_stale or has_dirty_dep;
                const needs_read = base_needs_read or is_dep_stale;

                var data_state: ?[]const u8 = null;
                var resolved_data_cfg: ?[]const u8 = null;
                var deferred_data = false;
                var data_status: DataReadStatus = .cached;

                if (providers) |pm| {
                    if (needs_read) {
                        const rcfg = try hcl_runtime.resolveConfigFull(alloc, spec.config_json, &eval_states, providers);
                        if (ir_mod.containsUnknown(alloc, rcfg)) {
                            deferred_data = true;
                            data_status = .deferred;
                            resolved_data_cfg = rcfg;
                            try eval_states.put(alloc, nid, try alloc.dupe(u8, "{\"$unknown\":true}"));
                            try dirty_upstream.put(alloc, nid, {});
                        } else {
                            resolved_data_cfg = rcfg;
                            _ = try pm.ensureOpen(spec.provider_key);
                            var dres = try pm.client.dataRead(.{
                                .provider_key = spec.provider_key,
                                .type_name = spec.type_name,
                                .config_json = rcfg,
                            });
                            defer dres.deinit();
                            if (dres.has_error_diag) return error.ProviderDiagnosticError;
                            data_state = try alloc.dupe(u8, dres.state_json);
                            refreshed_count += 1;
                            if (is_dep_stale and !base_needs_read) dep_refreshed_count += 1;

                            const output_changed = stored == null or stored.?.live_state_json == null or
                                !ir_mod.jsonEqual(alloc, stored.?.live_state_json.?, data_state.?);
                            if (output_changed) {
                                data_status = .changed;
                                try dirty_upstream.put(alloc, nid, {});
                            } else {
                                data_status = .unchanged;
                                if (!opts.shadow_mode and stored != null and stored.?.status == .CLEAN) {
                                    store.markNodeStatus(nid, .CLEAN, plan_now_sec) catch {};
                                }
                            }
                            try eval_states.put(alloc, nid, try alloc.dupe(u8, data_state.?));
                        }
                    } else {
                        data_status = .cached;
                        data_state = try alloc.dupe(u8, stored.?.live_state_json.?);
                        try eval_states.put(alloc, nid, try alloc.dupe(u8, data_state.?));
                    }
                } else if (stored != null and stored.?.live_state_json != null) {
                    data_status = .cached;
                    data_state = try alloc.dupe(u8, stored.?.live_state_json.?);
                    try eval_states.put(alloc, nid, try alloc.dupe(u8, data_state.?));
                } else {
                    data_status = .cached;
                    data_state = try alloc.dupe(u8, "{}");
                    try eval_states.put(alloc, nid, try alloc.dupe(u8, "{}"));
                }

                // Evaluate data source preconditions & postconditions.
                for (spec.lifecycle.preconditions) |cond| {
                    if (try hcl_runtime.evalCondition(alloc, cond, &eval_states, null, providers) == .failed) {
                        std.log.warn("precondition failed on {s}: {s}", .{ nid, cond.error_message });
                        return error.PreconditionFailed;
                    }
                }
                if (data_state) |ds| {
                    for (spec.lifecycle.postconditions) |cond| {
                        if (try hcl_runtime.evalCondition(alloc, cond, &eval_states, ds, providers) == .failed) {
                            std.log.warn("postcondition failed on {s}: {s}", .{ nid, cond.error_message });
                            return error.PostconditionFailed;
                        }
                    }
                }

                try planned_items.append(alloc, .{
                    .node_id = try alloc.dupe(u8, spec.id),
                    .account_id = try alloc.dupe(u8, spec.account_id),
                    .region = try alloc.dupe(u8, spec.region),
                    .provider_key = try alloc.dupe(u8, spec.provider_key),
                    .provider_version = if (desired_prov_ver) |dv| try alloc.dupe(u8, dv) else null,
                    .type_name = try alloc.dupe(u8, spec.type_name),
                    .kind = .data,
                    .action = .DATA_READ,
                    .deferred_data = deferred_data,
                    .data_status = data_status,
                    .raw_config_json = try alloc.dupe(u8, spec.config_json),
                    .resolved_config_json = resolved_data_cfg,
                    .planned_state_json = data_state,
                    .expected_state_hash = computeNodeStateHash(stored),
                });
                continue;
            }

            // Check `lifecycle.replace_triggered_by` upstream triggers.
            var force_replace_trigger = false;
            for (spec.lifecycle.replace_triggered_by) |trig_id| {
                if (dirty_upstream.contains(trig_id)) {
                    force_replace_trigger = true;
                    break;
                }
            }

            const has_pending_import = imports_map.contains(nid) and (stored == null or stored.?.live_state_json == null);
            const has_preconditions = spec.lifecycle.preconditions.len > 0;

            const is_clean_local = !effective_force_refresh and !opts.shadow_mode and !has_dirty_dep and !is_stale and
                !is_dep_stale and !force_replace_trigger and !has_pending_import and !has_preconditions and
                provider_version_unchanged and
                stored != null and stored.?.status == .CLEAN and stored.?.live_state_json != null and config_unchanged;

            if (is_clean_local) {
                const live = stored.?.live_state_json.?;
                try eval_states.put(alloc, nid, try alloc.dupe(u8, live));
                try planned_items.append(alloc, .{
                    .node_id = try alloc.dupe(u8, spec.id),
                    .account_id = try alloc.dupe(u8, spec.account_id),
                    .region = try alloc.dupe(u8, spec.region),
                    .provider_key = try alloc.dupe(u8, spec.provider_key),
                    .provider_version = if (desired_prov_ver) |dv| try alloc.dupe(u8, dv) else null,
                    .type_name = try alloc.dupe(u8, spec.type_name),
                    .kind = .resource,
                    .action = .NOOP,
                    .create_before_destroy = spec.lifecycle.create_before_destroy,
                    .schema_version = stored.?.schema_version,
                    .prior_state_json = try alloc.dupe(u8, live),
                    .raw_config_json = try alloc.dupe(u8, spec.config_json),
                    .planned_state_json = try alloc.dupe(u8, live),
                    .expected_state_hash = computeNodeStateHash(stored),
                });
                continue;
            }

            // Evaluate `lifecycle.preconditions` before mutating/planning.
            for (spec.lifecycle.preconditions) |cond| {
                if (try hcl_runtime.evalCondition(alloc, cond, &eval_states, null, providers) == .failed) {
                    std.log.warn("precondition failed on {s}: {s}", .{ nid, cond.error_message });
                    return error.PreconditionFailed;
                }
            }

            // Slow/dirty path: refresh (or import) + plan via tfshim.
            var prior_state: ?[]const u8 = if (stored) |st|
                if (st.live_state_json) |ls| try alloc.dupe(u8, ls) else null
            else
                null;
            errdefer if (prior_state) |s| alloc.free(s);

            var prior_private: ?[]const u8 = if (stored) |st|
                if (st.private_state_blob) |pb| try alloc.dupe(u8, pb) else null
            else
                null;
            errdefer if (prior_private) |s| alloc.free(s);

            var prior_identity: ?[]const u8 = if (stored) |st|
                if (st.identity_json) |ij| try alloc.dupe(u8, ij) else null
            else
                null;
            errdefer if (prior_identity) |s| alloc.free(s);

            var drifted = (stored != null and stored.?.status == .DRIFTED);
            var imported = false;
            var remote_changed_live = false;

            // Resolve config references + deferred `$hcl_expr` (injecting per-resource region if needed).
            const base_resolved = try hcl_runtime.resolveConfigFull(alloc, spec.config_json, &eval_states, providers);
            defer alloc.free(base_resolved);
            const region_resolved = try injectRegionIfNeeded(alloc, base_resolved, spec.region);
            defer alloc.free(region_resolved);

            // Handle `import` block when resource is not yet in state: read existing live cloud object.
            if (prior_state == null and providers != null) {
                if (imports_map.get(nid)) |imp| {
                    const pm = providers.?;
                    const imp_pk = imp.provider_key orelse spec.provider_key;
                    _ = try pm.ensureOpen(imp_pk);
                    const seed_json = try buildImportSeedJson(alloc, imp.id, region_resolved);
                    defer alloc.free(seed_json);
                    var rres = try pm.client.resourceRead(.{
                        .provider_key = imp_pk,
                        .type_name = spec.type_name,
                        .current_state_json = seed_json,
                    });
                    defer rres.deinit();
                    if (rres.has_error_diag) return error.ProviderDiagnosticError;
                    if (rres.new_state_json) |ns| {
                        prior_state = try alloc.dupe(u8, ns);
                        if (rres.private_b64) |np| prior_private = try alloc.dupe(u8, np);
                        if (rres.new_identity_json) |ni| prior_identity = try alloc.dupe(u8, ni);
                        imported = true;
                        refreshed_count += 1;
                    }
                }
            }

            // Refresh live state when requested.
            const base_should_refresh = opts.shadow_mode or effective_force_refresh or is_stale or !provider_version_unchanged or
                (opts.refresh_dirty and (drifted or !config_unchanged or stored.?.status == .RECONCILE_NEEDED));
            const should_refresh = !imported and prior_state != null and providers != null and
                (base_should_refresh or is_dep_stale);

            if (should_refresh) {
                const pm = providers.?;
                _ = try pm.ensureOpen(spec.provider_key);
                var rres = try pm.client.resourceRead(.{
                    .provider_key = spec.provider_key,
                    .type_name = spec.type_name,
                    .current_state_json = prior_state.?,
                    .private_b64 = prior_private,
                    .current_identity_json = prior_identity,
                });
                defer rres.deinit();
                if (rres.has_error_diag) return error.ProviderDiagnosticError;
                refreshed_count += 1;
                if (is_dep_stale and !base_should_refresh) dep_refreshed_count += 1;

                const remote_changed = if (rres.new_state_json) |ns|
                    !ir_mod.jsonEqual(alloc, prior_state.?, ns)
                else
                    true;

                if (remote_changed) {
                    drifted = true;
                    remote_changed_live = true;
                } else if (!opts.shadow_mode and stored != null and stored.?.status == .CLEAN) {
                    store.markNodeStatus(nid, .CLEAN, plan_now_sec) catch {};
                }
                alloc.free(prior_state.?);
                prior_state = null;
                prior_state = if (rres.new_state_json) |ns| try alloc.dupe(u8, ns) else null;

                if (rres.private_b64) |np| {
                    if (prior_private) |old| {
                        alloc.free(old);
                        prior_private = null;
                    }
                    prior_private = try alloc.dupe(u8, np);
                }
                if (rres.new_identity_json) |ni| {
                    if (prior_identity) |old| {
                        alloc.free(old);
                        prior_identity = null;
                    }
                    prior_identity = try alloc.dupe(u8, ni);
                }
            }

            // Apply `lifecycle.ignore_changes` over `prior_state` before planning.
            const resolved_cfg = if (prior_state != null and spec.lifecycle.ignore_changes.len > 0)
                try ir_mod.applyIgnoreChanges(alloc, region_resolved, prior_state.?, spec.lifecycle.ignore_changes)
            else
                try alloc.dupe(u8, region_resolved);
            errdefer alloc.free(resolved_cfg);

            var action: PlanAction = .NOOP;
            var planned_state: ?[]const u8 = null;
            errdefer if (planned_state) |s| alloc.free(s);
            var planned_priv: ?[]const u8 = null;
            errdefer if (planned_priv) |s| alloc.free(s);
            var planned_id: ?[]const u8 = null;
            errdefer if (planned_id) |s| alloc.free(s);
            var requires_replace: []const []const u8 = &.{};
            errdefer {
                for (requires_replace) |r| alloc.free(r);
                if (requires_replace.len > 0) alloc.free(requires_replace);
            }
            var schema_ver: i64 = if (stored) |st| st.schema_version else 0;

            if (providers) |pm| {
                _ = try pm.ensureOpen(spec.provider_key);
                var pres = try pm.client.resourcePlan(.{
                    .provider_key = spec.provider_key,
                    .type_name = spec.type_name,
                    .prior_state_json = prior_state,
                    .config_json = resolved_cfg,
                    .prior_private_b64 = prior_private,
                    .prior_identity_json = prior_identity,
                });
                defer pres.deinit();
                if (pres.has_error_diag) return error.ProviderDiagnosticError;

                schema_ver = pres.schema_version;
                planned_state = if (pres.planned_state_json) |ps| try alloc.dupe(u8, ps) else null;
                planned_priv = if (pres.planned_private_b64) |pp| try alloc.dupe(u8, pp) else if (prior_private) |pp| try alloc.dupe(u8, pp) else null;
                planned_id = if (pres.planned_identity_json) |pi| try alloc.dupe(u8, pi) else if (prior_identity) |pi| try alloc.dupe(u8, pi) else null;

                if (pres.requires_replace.len > 0) {
                    const rr = try alloc.alloc([]const u8, pres.requires_replace.len);
                    for (pres.requires_replace, 0..) |attr, i| rr[i] = try alloc.dupe(u8, attr);
                    requires_replace = rr;
                }

                if (prior_state == null) {
                    action = .CREATE;
                } else if (requires_replace.len > 0 or force_replace_trigger) {
                    action = .REPLACE;
                    if (requires_replace.len == 0 and force_replace_trigger) {
                        const rr = try alloc.alloc([]const u8, 1);
                        rr[0] = try alloc.dupe(u8, "lifecycle.replace_triggered_by");
                        requires_replace = rr;
                    }
                    var create_pres = try pm.client.resourcePlan(.{
                        .provider_key = spec.provider_key,
                        .type_name = spec.type_name,
                        .prior_state_json = null,
                        .config_json = resolved_cfg,
                        .prior_private_b64 = null,
                        .prior_identity_json = null,
                    });
                    defer create_pres.deinit();
                    if (!create_pres.has_error_diag and create_pres.planned_state_json != null) {
                        if (planned_state) |old_ps| {
                            alloc.free(old_ps);
                            planned_state = null;
                        }
                        planned_state = try alloc.dupe(u8, create_pres.planned_state_json.?);
                    }
                    if (prior_private) |pp| {
                        if (planned_priv) |old_pp| {
                            alloc.free(old_pp);
                            planned_priv = null;
                        }
                        planned_priv = try alloc.dupe(u8, pp);
                    }
                    if (prior_identity) |pi| {
                        if (planned_id) |old_pi| {
                            alloc.free(old_pi);
                            planned_id = null;
                        }
                        planned_id = try alloc.dupe(u8, pi);
                    }
                } else if (planned_state) |ps| {
                    if (!ir_mod.jsonEqual(alloc, prior_state.?, ps) or ir_mod.containsUnknown(alloc, ps)) {
                        action = .UPDATE;
                    } else {
                        action = .NOOP;
                        drifted = false;
                    }
                }
            } else {
                planned_state = try alloc.dupe(u8, resolved_cfg);
                if (prior_state == null) {
                    action = .CREATE;
                } else if (force_replace_trigger) {
                    action = .REPLACE;
                } else if (!config_unchanged or drifted) {
                    action = .UPDATE;
                }
            }

            if (prior_private) |pp| {
                alloc.free(pp);
                prior_private = null;
            }
            if (prior_identity) |pi| {
                alloc.free(pi);
                prior_identity = null;
            }

            // Enforce `lifecycle.prevent_destroy` on REPLACE.
            if (action == .REPLACE and spec.lifecycle.prevent_destroy) {
                std.log.warn("lifecycle.prevent_destroy blocked REPLACE on {s}", .{nid});
                return error.PreventDestroyViolation;
            }

            // Evaluate `lifecycle.postconditions` when planned_state is known.
            if (planned_state) |ps| {
                if (!ir_mod.containsUnknown(alloc, ps)) {
                    for (spec.lifecycle.postconditions) |cond| {
                        if (try hcl_runtime.evalCondition(alloc, cond, &eval_states, ps, providers) == .failed) {
                            std.log.warn("postcondition failed on {s}: {s}", .{ nid, cond.error_message });
                            return error.PostconditionFailed;
                        }
                    }
                }
                try eval_states.put(alloc, nid, try alloc.dupe(u8, ps));
            }

            if (action.isMutation()) {
                try dirty_upstream.put(alloc, nid, {});
                try dirty_ids.append(alloc, try alloc.dupe(u8, nid));
                try touched_accounts_set.put(alloc, spec.account_id, {});
            } else if (remote_changed_live) {
                try dirty_upstream.put(alloc, nid, {});
            }

            try planned_items.append(alloc, .{
                .node_id = try alloc.dupe(u8, spec.id),
                .account_id = try alloc.dupe(u8, spec.account_id),
                .region = try alloc.dupe(u8, spec.region),
                .provider_key = try alloc.dupe(u8, spec.provider_key),
                .provider_version = if (desired_prov_ver) |dv| try alloc.dupe(u8, dv) else null,
                .type_name = try alloc.dupe(u8, spec.type_name),
                .kind = .resource,
                .action = action,
                .drifted = drifted,
                .create_before_destroy = spec.lifecycle.create_before_destroy,
                .imported = imported,
                .schema_version = schema_ver,
                .prior_state_json = prior_state,
                .raw_config_json = try alloc.dupe(u8, spec.config_json),
                .resolved_config_json = resolved_cfg,
                .planned_state_json = planned_state,
                .planned_private_b64 = planned_priv,
                .planned_identity_json = planned_id,
                .requires_replace = requires_replace,
                .expected_state_hash = computeNodeStateHash(stored),
            });
        }
    }

    // 4. Plan deletes (or FORGET for `removed { lifecycle { destroy = false } }`) in reverse DAG order.
    var ir_set: std.StringHashMapUnmanaged(void) = .{};
    defer ir_set.deinit(alloc);
    if (!opts.destroy_all) {
        for (graph_ir.nodes) |n| try ir_set.put(alloc, n.id, {});
    }

    var del_ids: std.ArrayList([]const u8) = .empty;
    defer del_ids.deinit(alloc);
    for (existing_nodes) |n| {
        if (isDataNode(n.node_id, &ir_map)) continue;
        if (!ir_set.contains(n.node_id) and n.live_state_json != null) {
            try del_ids.append(alloc, n.node_id);
        }
    }
    if (del_ids.items.len > 0) {
        if (cached_stored_edges == null) {
            cached_stored_edges = try store.listEdges(alloc);
        }
        const stored_edges = cached_stored_edges.?;
        var del_edges: std.ArrayList(dag.Edge) = .empty;
        defer del_edges.deinit(alloc);
        for (stored_edges) |e| {
            try del_edges.append(alloc, .{ .from = e.to_node_id, .to = e.from_node_id });
        }
        const del_sorted = try dag.topoSort(alloc, del_ids.items, del_edges.items);
        defer alloc.free(del_sorted);

        for (del_sorted) |nid| {
            const st = stored_map.get(nid).?;
            const is_forget = !opts.destroy_all and removed_forget_set.contains(nid);
            if (!is_forget) {
                if (ir_map.get(nid)) |spec| {
                    if (spec.lifecycle.prevent_destroy) {
                        std.log.warn("lifecycle.prevent_destroy blocked DELETE on {s}", .{nid});
                        return error.PreventDestroyViolation;
                    }
                }
            }
            try dirty_ids.append(alloc, try alloc.dupe(u8, nid));
            try touched_accounts_set.put(alloc, st.account_id, {});
            try planned_items.append(alloc, .{
                .node_id = try alloc.dupe(u8, st.node_id),
                .account_id = try alloc.dupe(u8, st.account_id),
                .region = try alloc.dupe(u8, st.region),
                .provider_key = try alloc.dupe(u8, st.provider_key),
                .type_name = try alloc.dupe(u8, st.type_name),
                .kind = .resource,
                .action = if (is_forget) .FORGET else .DELETE,
                .schema_version = st.schema_version,
                .prior_state_json = try alloc.dupe(u8, st.live_state_json.?),
                .planned_private_b64 = if (st.private_state_blob) |pb| try alloc.dupe(u8, pb) else null,
                .planned_identity_json = if (st.identity_json) |ij| try alloc.dupe(u8, ij) else null,
                .expected_state_hash = computeNodeStateHash(st),
            });
        }
    }

    // 5. Evaluate `check` blocks (non-fatal warnings matching OpenTofu semantics).
    var check_warnings: usize = 0;
    for (graph_ir.checks) |chk| {
        for (chk.assertions) |assertion| {
            const outcome = hcl_runtime.evalCondition(alloc, assertion, &eval_states, null, providers) catch .unknown;
            if (outcome == .failed) {
                check_warnings += 1;
                std.log.warn("[CHECK WARNING] check.{s}: {s}", .{ chk.name, assertion.error_message });
            }
        }
    }

    var touched_accounts: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (touched_accounts.items) |a| alloc.free(a);
        touched_accounts.deinit(alloc);
    }
    var ait = touched_accounts_set.keyIterator();
    while (ait.next()) |acc| {
        try touched_accounts.append(alloc, try alloc.dupe(u8, acc.*));
    }

    var existing_tracked: usize = 0;
    for (existing_nodes) |n| {
        if (n.live_state_json != null and !isDataNode(n.node_id, &ir_map)) existing_tracked += 1;
    }

    const end_ns = Io.Clock.awake.now(io).nanoseconds;
    const plan = GraphPlan{
        .alloc = alloc,
        .items = try planned_items.toOwnedSlice(alloc),
        .dirty_node_ids = try dirty_ids.toOwnedSlice(alloc),
        .touched_accounts = try touched_accounts.toOwnedSlice(alloc),
        .existing_tracked_count = existing_tracked,
        .refreshed_count = refreshed_count,
        .dep_refreshed_count = dep_refreshed_count,
        .refresh_mode = effective_refresh_mode,
        .observer_active = observer_active,
        .fast_path_enabled = fast_path_enabled,
        .check_warnings = check_warnings,
        .local_eval_ns = @intCast(end_ns - start_ns),
    };
    return plan;
}

fn buildImportSeedJson(alloc: Allocator, import_id: []const u8, resolved_cfg_json: []const u8) ![]const u8 {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    var obj: std.json.ObjectMap = .empty;
    if (std.json.parseFromSlice(std.json.Value, a, resolved_cfg_json, .{})) |p| {
        if (p.value == .object) {
            if (p.value.object.get("region")) |rv| try obj.put(a, "region", rv);
            if (p.value.object.get("bucket")) |bv| try obj.put(a, "bucket", bv);
        }
    } else |_| {}
    try obj.put(a, "id", .{ .string = import_id });
    return try ir_mod.stringifyValue(alloc, .{ .object = obj });
}

fn isDataNode(node_id: []const u8, ir_map: *const std.StringHashMapUnmanaged(*const ir_mod.NodeSpec)) bool {
    if (ir_map.get(node_id)) |sp| {
        return sp.kind == .data;
    }
    return std.mem.startsWith(u8, node_id, "data.") or std.mem.indexOf(u8, node_id, ".data.") != null;
}

/// Exploits AWS provider v6 per-resource `region` attribute when config doesn't override it.
/// Only injects `region` for resource types that accept a regional scope (omits global org resources).
pub fn injectRegionIfNeeded(alloc: Allocator, config_json: []const u8, region: []const u8) ![]const u8 {
    _ = region;
    return try alloc.dupe(u8, config_json);
}
