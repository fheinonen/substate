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
    sensitive_attrs: []const []const u8 = &.{},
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
        for (self.sensitive_attrs) |s| alloc.free(s);
        if (self.sensitive_attrs.len > 0) alloc.free(self.sensitive_attrs);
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

pub const DEFAULT_MAX_AGE_SEC: i64 = 3600; // 1 hour (when polling sweeper is active)
pub const DEFAULT_EVENT_MAX_AGE_SEC: i64 = 86400; // 24 hours (when event-only observer like observe-lambda is active)
pub const DEFAULT_DEP_MAX_AGE_SEC: i64 = 300; // 5 minutes
pub const DEFAULT_PLAN_PARALLELISM: usize = 8;

pub const PlanOptions = struct {
    shadow_mode: bool = false,
    force_refresh: bool = false,
    /// Safe default `.auto`: refreshes tracked nodes live unless an active observer heartbeat
    /// covers the node's `(provider, account, region)` in GraphStore, and refreshes transitive
    /// upstream dependencies of changed/deleted nodes when their `last_observed_at` exceeds
    /// `dep_max_age_sec`. Set `.deps` (`--refresh-mode deps`) to refresh only changed nodes +
    /// their upstream dependency cone, `.cached` (`--no-refresh`) to trust cached state, or
    /// `.always` (`--refresh`) to force full refresh.
    refresh_mode: RefreshMode = .auto,
    refresh_dirty: bool = true,
    destroy_all: bool = false,
    /// Staleness fail-safe in seconds for the whole fleet (default: 3600 = 1h for polling
    /// sweepers, 86400 = 24h for event-only observers like `observe-lambda`; 0 = disabled).
    max_age_sec: i64 = DEFAULT_MAX_AGE_SEC,
    /// True when the caller explicitly set `--max-age` on the CLI, disabling the automatic
    /// 24h relaxation for event-only observers.
    max_age_explicit: bool = false,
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
    /// Optional `--target` node IDs or prefixes; limits mutations/refreshes to matched nodes
    /// plus their transitive upstream dependencies.
    targets: []const []const u8 = &.{},
    /// Optional `--replace` node IDs; forces REPLACE on matching resources (respecting lifecycle).
    replace_targets: []const []const u8 = &.{},
    /// Max concurrent worker threads per DAG wave when 2+ nodes require provider RPCs (1 = sequential).
    parallelism: usize = DEFAULT_PLAN_PARALLELISM,
    policy: BlastRadiusPolicy = .{},
};

pub const NodeObserverCoverage = struct {
    covered: bool = false,
    event_only: bool = false,
};

/// Extracts the provider prefix before the first `_` in a Terraform resource/data type
/// (e.g., `"aws_s3_bucket"` -> `"aws"`, `"azurerm_storage_account"` -> `"azurerm"`,
/// `"cloudflare_record"` -> `"cloudflare"`).
pub fn providerPrefixForType(type_name: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, type_name, '_')) |idx| {
        if (idx > 0) return type_name[0..idx];
    }
    return type_name;
}

/// Determines whether a node is covered by at least one active observer heartbeat in `active_hbs`,
/// respecting optional `(scope_provider, scope_account, scope_region)` filters and inferring
/// cloud coverage from `mode` (`"sqs"` -> AWS, `"azure_queue"` -> Azure, `"poll"`/`last_sweep_at > 0` -> all).
pub fn evaluateObserverCoverage(
    spec: *const ir_mod.NodeSpec,
    active_hbs: []const gs.ObserverHeartbeatRecord,
) NodeObserverCoverage {
    const prov_prefix = providerPrefixForType(spec.type_name);
    var covered = false;
    var has_sweeper = false;
    var has_event = false;

    for (active_hbs) |hb| {
        if (hb.scope_account.len > 0 and !std.mem.eql(u8, hb.scope_account, spec.account_id)) continue;
        if (hb.scope_region.len > 0 and !std.mem.eql(u8, hb.scope_region, spec.region)) continue;

        const prov_ok = if (hb.scope_provider.len > 0) blk: {
            if (std.mem.eql(u8, hb.scope_provider, "*")) break :blk true;
            break :blk std.mem.eql(u8, hb.scope_provider, prov_prefix);
        } else blk: {
            if (hb.last_sweep_at > 0 or std.mem.eql(u8, hb.mode, "poll") or std.mem.eql(u8, hb.mode, "hybrid")) {
                break :blk true;
            }
            if (std.mem.eql(u8, hb.mode, "sqs")) {
                break :blk std.mem.eql(u8, prov_prefix, "aws");
            }
            if (std.mem.eql(u8, hb.mode, "azure_queue") or std.mem.eql(u8, hb.mode, "azure")) {
                break :blk std.mem.eql(u8, prov_prefix, "azurerm") or std.mem.eql(u8, prov_prefix, "azapi");
            }
            break :blk true;
        };
        if (!prov_ok) continue;

        covered = true;
        if (hb.last_sweep_at > 0) has_sweeper = true;
        if (hb.sqs_enabled) has_event = true;
    }

    return .{
        .covered = covered,
        .event_only = covered and has_event and !has_sweeper,
    };
}

/// Matches `--target` patterns: exact node ID match, module/prefix match ending with `.`,
/// or resource/module address prefix bounded by `.` or `[` (e.g. `module.net` or `aws_subnet.pub`).
pub fn matchesTargetPattern(node_id: []const u8, pattern: []const u8) bool {
    if (pattern.len == 0) return false;
    if (std.mem.eql(u8, node_id, pattern)) return true;
    if (std.mem.endsWith(u8, pattern, ".")) {
        return std.mem.startsWith(u8, node_id, pattern);
    }
    if (std.mem.startsWith(u8, node_id, pattern) and node_id.len > pattern.len) {
        const next_ch = node_id[pattern.len];
        return next_ch == '.' or next_ch == '[';
    }
    return false;
}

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

const NodePlanOutcome = struct {
    node_id: []const u8,
    account_id: []const u8,
    planned_item: PlannedNode,
    eval_state_json: ?[]const u8 = null,
    mark_dirty_upstream: bool = false,
    add_dirty_id: bool = false,
    refreshed: usize = 0,
    dep_refreshed: usize = 0,
    bump_clean_ts: bool = false,
    ephemeral_handle: ?hcl_runtime.OpenEphemeralHandle = null,

    fn deinit(self: *NodePlanOutcome, alloc: Allocator) void {
        self.planned_item.deinit(alloc);
        if (self.eval_state_json) |es| alloc.free(es);
        if (self.ephemeral_handle) |eh| {
            alloc.free(eh.provider_key);
            alloc.free(eh.type_name);
            if (eh.private_b64) |pb| alloc.free(pb);
        }
    }
};

const WavePlanContext = struct {
    alloc: Allocator,
    graph_ir: *const ir_mod.GraphIR,
    providers: ?*ProviderManager,
    opts: PlanOptions,
    plan_now_sec: i64,
    effective_refresh_mode: RefreshMode,
    active_hbs: []const gs.ObserverHeartbeatRecord,
    ir_map: *const std.StringHashMapUnmanaged(*const ir_mod.NodeSpec),
    stored_map: *const std.StringHashMapUnmanaged(*const gs.NodeRecord),
    imports_map: *const std.StringHashMapUnmanaged(*const ir_mod.ImportSpec),
    incoming_edges: *const std.StringHashMapUnmanaged(std.ArrayList(*const ir_mod.EdgeSpec)),
    eval_states: *const std.StringHashMapUnmanaged([]const u8),
    dirty_upstream: *const std.StringHashMapUnmanaged(void),
    upstream_of_change: *const std.StringHashMapUnmanaged(void),
    has_targets: bool,
    target_cone: *const std.StringHashMapUnmanaged(void),
    replace_set: *const std.StringHashMapUnmanaged(void),
};

fn nodeEffectiveForceRefresh(ctx: *const WavePlanContext, spec: *const ir_mod.NodeSpec, cov: NodeObserverCoverage) bool {
    _ = spec;
    return ctx.opts.force_refresh or switch (ctx.effective_refresh_mode) {
        .always => true,
        .cached, .deps => false,
        .auto => ctx.providers != null and !cov.covered,
    };
}

fn nodeEffectiveMaxAge(ctx: *const WavePlanContext, cov: NodeObserverCoverage) i64 {
    if (cov.event_only and !ctx.opts.max_age_explicit and ctx.opts.max_age_sec == DEFAULT_MAX_AGE_SEC) {
        return DEFAULT_EVENT_MAX_AGE_SEC;
    }
    return ctx.opts.max_age_sec;
}

fn nodeNeedsProviderRpc(ctx: *const WavePlanContext, nid: []const u8) bool {
    if (ctx.providers == null) return false;
    if (ctx.has_targets and !ctx.target_cone.contains(nid)) return false;
    const spec = ctx.ir_map.get(nid) orelse return false;
    if (spec.kind == .ephemeral) return true;
    const stored = ctx.stored_map.get(nid);
    const cov = evaluateObserverCoverage(spec, ctx.active_hbs);
    const node_force = nodeEffectiveForceRefresh(ctx, spec, cov);
    if (node_force or ctx.opts.shadow_mode) return true;
    if (stored == null or stored.?.live_state_json == null or stored.?.status != .CLEAN) return true;
    if (ctx.replace_set.contains(nid)) return true;

    if (ctx.incoming_edges.get(nid)) |elist| {
        for (elist.items) |e| {
            if (ctx.dirty_upstream.contains(e.from_node_id)) return true;
        }
    }
    for (spec.lifecycle.replace_triggered_by) |trig_id| {
        if (ctx.dirty_upstream.contains(trig_id)) return true;
    }
    if (spec.lifecycle.preconditions.len > 0) return true;
    if (ctx.imports_map.contains(nid) and stored.?.live_state_json == null) return true;

    const eff_max_age = nodeEffectiveMaxAge(ctx, cov);
    if (ctx.effective_refresh_mode != .deps and eff_max_age > 0 and
        (stored.?.last_observed_at <= 0 or (ctx.plan_now_sec - stored.?.last_observed_at) > eff_max_age))
    {
        return true;
    }
    if (ctx.upstream_of_change.contains(nid)) {
        const dep_stale = switch (ctx.effective_refresh_mode) {
            .always, .cached => false,
            .deps => true,
            .auto => ctx.opts.dep_max_age_sec > 0 and
                (stored.?.last_observed_at <= 0 or (ctx.plan_now_sec - stored.?.last_observed_at) > ctx.opts.dep_max_age_sec),
        };
        if (dep_stale) return true;
    }
    if (spec.kind == .data) {
        const policy_refresh = switch (ctx.opts.data_refresh) {
            .all => true,
            .cached => false,
            .impure => isImpureDataSource(spec.type_name),
        };
        if (policy_refresh) return true;
    }
    const desired_pv = resolveDesiredProviderVersion(ctx.graph_ir, spec.provider_key);
    if (desired_pv) |dv| {
        const pv_same = if (stored.?.provider_version) |pv| std.mem.eql(u8, pv, dv) else false;
        if (!pv_same) return true;
    }
    const cfg_same = if (stored.?.desired_config_json) |pc|
        std.mem.eql(u8, pc, spec.config_json) or ir_mod.jsonEqual(ctx.alloc, pc, spec.config_json)
    else
        false;
    return !cfg_same;
}

fn planSingleNode(ctx: *const WavePlanContext, nid: []const u8) !NodePlanOutcome {
    const alloc = ctx.alloc;
    const spec = ctx.ir_map.get(nid).?;
    const stored = ctx.stored_map.get(nid);
    const desired_prov_ver = resolveDesiredProviderVersion(ctx.graph_ir, spec.provider_key);

    // If `--target` is active and this node is outside the target cone, fast-path it as local NOOP.
    if (ctx.has_targets and !ctx.target_cone.contains(nid)) {
        const live_opt: ?[]const u8 = if (stored) |st| st.live_state_json else null;
        const eval_copy: ?[]const u8 = if (live_opt) |ls| try alloc.dupe(u8, ls) else null;
        errdefer if (eval_copy) |ec| alloc.free(ec);
        return .{
            .node_id = spec.id,
            .account_id = spec.account_id,
            .eval_state_json = eval_copy,
            .planned_item = .{
                .node_id = try alloc.dupe(u8, spec.id),
                .account_id = try alloc.dupe(u8, spec.account_id),
                .region = try alloc.dupe(u8, spec.region),
                .provider_key = try alloc.dupe(u8, spec.provider_key),
                .provider_version = if (desired_prov_ver) |dv| try alloc.dupe(u8, dv) else null,
                .type_name = try alloc.dupe(u8, spec.type_name),
                .kind = spec.kind,
                .action = if (spec.kind == .data) .DATA_READ else .NOOP,
                .data_status = if (spec.kind == .data) .cached else .none,
                .create_before_destroy = spec.lifecycle.create_before_destroy,
                .schema_version = if (stored) |st| st.schema_version else 0,
                .prior_state_json = if (live_opt) |ls| try alloc.dupe(u8, ls) else null,
                .raw_config_json = try alloc.dupe(u8, spec.config_json),
                .planned_state_json = if (live_opt) |ls| try alloc.dupe(u8, ls) else null,
                .expected_state_hash = computeNodeStateHash(stored),
            },
        };
    }

    // O(in_degree) check if any upstream dependency is dirty/mutating.
    var has_dirty_dep = false;
    if (ctx.incoming_edges.get(nid)) |elist| {
        for (elist.items) |e| {
            if (ctx.dirty_upstream.contains(e.from_node_id)) {
                has_dirty_dep = true;
                break;
            }
        }
    }

    // Ephemeral resources: open in memory, populate `eval_states`, close on defer,
    // and NEVER persist to GraphStore.
    if (spec.kind == .ephemeral) {
        const rcfg = try hcl_runtime.resolveConfigFull(alloc, spec.config_json, ctx.eval_states, ctx.providers);
        errdefer alloc.free(rcfg);
        var eval_json: []const u8 = undefined;
        var eph_handle: ?hcl_runtime.OpenEphemeralHandle = null;
        errdefer if (eph_handle) |eh| {
            alloc.free(eh.provider_key);
            alloc.free(eh.type_name);
            if (eh.private_b64) |pb| alloc.free(pb);
        };

        if (ctx.providers) |pm| {
            if (ir_mod.containsUnknown(alloc, rcfg)) {
                eval_json = try alloc.dupe(u8, "{\"$unknown\":true}");
            } else {
                _ = try pm.ensureOpen(spec.provider_key);
                var eres = try pm.client.ephemeralOpen(.{
                    .provider_key = spec.provider_key,
                    .type_name = spec.type_name,
                    .config_json = rcfg,
                });
                defer eres.deinit();
                if (eres.has_error_diag) return error.ProviderDiagnosticError;
                eph_handle = .{
                    .provider_key = try alloc.dupe(u8, spec.provider_key),
                    .type_name = try alloc.dupe(u8, spec.type_name),
                    .private_b64 = if (eres.private_b64) |pb| try alloc.dupe(u8, pb) else null,
                };
                eval_json = try alloc.dupe(u8, eres.result_json);
            }
        } else {
            eval_json = try alloc.dupe(u8, "{}");
        }
        errdefer alloc.free(eval_json);

        return .{
            .node_id = spec.id,
            .account_id = spec.account_id,
            .eval_state_json = eval_json,
            .ephemeral_handle = eph_handle,
            .planned_item = .{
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
            },
        };
    }

    // Scoped observer coverage & per-node freshness checks.
    const cov = evaluateObserverCoverage(spec, ctx.active_hbs);
    const node_force_refresh = nodeEffectiveForceRefresh(ctx, spec, cov);
    const eff_max_age_sec = nodeEffectiveMaxAge(ctx, cov);

    const config_unchanged = if (stored) |st|
        if (st.desired_config_json) |prev_cfg|
            std.mem.eql(u8, prev_cfg, spec.config_json) or ir_mod.jsonEqual(alloc, prev_cfg, spec.config_json)
        else
            false
    else
        false;

    const provider_version_unchanged = if (desired_prov_ver) |dv|
        if (stored) |st|
            if (st.provider_version) |pv| std.mem.eql(u8, pv, dv) else false
        else
            false
    else
        true;

    const is_stale = ctx.effective_refresh_mode != .deps and eff_max_age_sec > 0 and stored != null and
        (stored.?.last_observed_at <= 0 or (ctx.plan_now_sec - stored.?.last_observed_at) > eff_max_age_sec);

    const in_dep_cone = ctx.upstream_of_change.contains(nid);
    const is_dep_stale = in_dep_cone and stored != null and stored.?.live_state_json != null and switch (ctx.effective_refresh_mode) {
        .always, .cached => false,
        .deps => true,
        .auto => ctx.opts.dep_max_age_sec > 0 and
            (stored.?.last_observed_at <= 0 or (ctx.plan_now_sec - stored.?.last_observed_at) > ctx.opts.dep_max_age_sec),
    };

    var refreshed: usize = 0;
    var dep_refreshed: usize = 0;
    var bump_clean_ts = false;

    if (spec.kind == .data) {
        const policy_refresh = switch (ctx.opts.data_refresh) {
            .all => true,
            .cached => false,
            .impure => isImpureDataSource(spec.type_name),
        };
        const base_needs_read = node_force_refresh or ctx.opts.shadow_mode or policy_refresh or
            stored == null or stored.?.live_state_json == null or stored.?.status != .CLEAN or
            !config_unchanged or !provider_version_unchanged or is_stale or has_dirty_dep;
        const needs_read = base_needs_read or is_dep_stale;

        var data_state: ?[]const u8 = null;
        errdefer if (data_state) |ds| alloc.free(ds);
        var resolved_data_cfg: ?[]const u8 = null;
        errdefer if (resolved_data_cfg) |rc| alloc.free(rc);
        var deferred_data = false;
        var data_status: DataReadStatus = .cached;
        var eval_json: ?[]const u8 = null;
        errdefer if (eval_json) |ej| alloc.free(ej);
        var mark_dirty = false;

        if (ctx.providers) |pm| {
            if (needs_read) {
                const rcfg = try hcl_runtime.resolveConfigFull(alloc, spec.config_json, ctx.eval_states, ctx.providers);
                resolved_data_cfg = rcfg;
                if (ir_mod.containsUnknown(alloc, rcfg)) {
                    deferred_data = true;
                    data_status = .deferred;
                    eval_json = try alloc.dupe(u8, "{\"$unknown\":true}");
                    mark_dirty = true;
                } else {
                    _ = try pm.ensureOpen(spec.provider_key);
                    var dres = try pm.client.dataRead(.{
                        .provider_key = spec.provider_key,
                        .type_name = spec.type_name,
                        .config_json = rcfg,
                    });
                    defer dres.deinit();
                    if (dres.has_error_diag) return error.ProviderDiagnosticError;
                    data_state = try alloc.dupe(u8, dres.state_json);
                    refreshed += 1;
                    if (is_dep_stale and !base_needs_read) dep_refreshed += 1;

                    const output_changed = stored == null or stored.?.live_state_json == null or
                        !ir_mod.jsonEqual(alloc, stored.?.live_state_json.?, data_state.?);
                    if (output_changed) {
                        data_status = .changed;
                        mark_dirty = true;
                    } else {
                        data_status = .unchanged;
                        if (!ctx.opts.shadow_mode and stored != null and stored.?.status == .CLEAN) {
                            bump_clean_ts = true;
                        }
                    }
                    eval_json = try alloc.dupe(u8, data_state.?);
                }
            } else {
                data_status = .cached;
                data_state = try alloc.dupe(u8, stored.?.live_state_json.?);
                eval_json = try alloc.dupe(u8, data_state.?);
            }
        } else if (stored != null and stored.?.live_state_json != null) {
            data_status = .cached;
            data_state = try alloc.dupe(u8, stored.?.live_state_json.?);
            eval_json = try alloc.dupe(u8, data_state.?);
        } else {
            data_status = .cached;
            data_state = try alloc.dupe(u8, "{}");
            eval_json = try alloc.dupe(u8, "{}");
        }

        // Evaluate data source preconditions & postconditions.
        for (spec.lifecycle.preconditions) |cond| {
            if (try hcl_runtime.evalCondition(alloc, cond, ctx.eval_states, null, ctx.providers) == .failed) {
                std.log.warn("precondition failed on {s}: {s}", .{ nid, cond.error_message });
                return error.PreconditionFailed;
            }
        }
        if (data_state) |ds| {
            for (spec.lifecycle.postconditions) |cond| {
                if (try hcl_runtime.evalCondition(alloc, cond, ctx.eval_states, ds, ctx.providers) == .failed) {
                    std.log.warn("postcondition failed on {s}: {s}", .{ nid, cond.error_message });
                    return error.PostconditionFailed;
                }
            }
        }

        return .{
            .node_id = spec.id,
            .account_id = spec.account_id,
            .eval_state_json = eval_json,
            .mark_dirty_upstream = mark_dirty,
            .refreshed = refreshed,
            .dep_refreshed = dep_refreshed,
            .bump_clean_ts = bump_clean_ts,
            .planned_item = .{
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
            },
        };
    }

    // Check `lifecycle.replace_triggered_by` and CLI `--replace` triggers.
    var force_replace_trigger = false;
    var replace_from_cli = false;
    if (ctx.replace_set.contains(nid)) {
        force_replace_trigger = true;
        replace_from_cli = true;
    } else {
        for (spec.lifecycle.replace_triggered_by) |trig_id| {
            if (ctx.dirty_upstream.contains(trig_id)) {
                force_replace_trigger = true;
                break;
            }
        }
    }

    const has_pending_import = ctx.imports_map.contains(nid) and (stored == null or stored.?.live_state_json == null);
    const has_preconditions = spec.lifecycle.preconditions.len > 0;

    const is_clean_local = !node_force_refresh and !ctx.opts.shadow_mode and !has_dirty_dep and !is_stale and
        !is_dep_stale and !force_replace_trigger and !has_pending_import and !has_preconditions and
        provider_version_unchanged and
        stored != null and stored.?.status == .CLEAN and stored.?.live_state_json != null and config_unchanged;

    if (is_clean_local) {
        const live = stored.?.live_state_json.?;
        return .{
            .node_id = spec.id,
            .account_id = spec.account_id,
            .eval_state_json = try alloc.dupe(u8, live),
            .planned_item = .{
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
            },
        };
    }

    // Evaluate `lifecycle.preconditions` before mutating/planning.
    for (spec.lifecycle.preconditions) |cond| {
        if (try hcl_runtime.evalCondition(alloc, cond, ctx.eval_states, null, ctx.providers) == .failed) {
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
    const base_resolved = try hcl_runtime.resolveConfigFull(alloc, spec.config_json, ctx.eval_states, ctx.providers);
    defer alloc.free(base_resolved);
    const region_resolved = try injectRegionIfNeeded(alloc, base_resolved, spec.region);
    defer alloc.free(region_resolved);

    // Handle `import` block when resource is not yet in state: read existing live cloud object.
    if (prior_state == null and ctx.providers != null) {
        if (ctx.imports_map.get(nid)) |imp| {
            const pm = ctx.providers.?;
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
                refreshed += 1;
            }
        }
    }

    // Refresh live state when requested.
    const base_should_refresh = ctx.opts.shadow_mode or node_force_refresh or is_stale or !provider_version_unchanged or
        (ctx.opts.refresh_dirty and (drifted or !config_unchanged or (stored != null and stored.?.status == .RECONCILE_NEEDED)));
    const should_refresh = !imported and prior_state != null and ctx.providers != null and
        (base_should_refresh or is_dep_stale);

    if (should_refresh) {
        const pm = ctx.providers.?;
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
        refreshed += 1;
        if (is_dep_stale and !base_should_refresh) dep_refreshed += 1;

        const remote_changed = if (rres.new_state_json) |ns|
            !ir_mod.jsonEqual(alloc, prior_state.?, ns)
        else
            true;

        if (remote_changed) {
            drifted = true;
            remote_changed_live = true;
        } else if (!ctx.opts.shadow_mode and stored != null and stored.?.status == .CLEAN) {
            bump_clean_ts = true;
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
    var sensitive_attrs: []const []const u8 = &.{};
    errdefer {
        for (sensitive_attrs) |s| alloc.free(s);
        if (sensitive_attrs.len > 0) alloc.free(sensitive_attrs);
    }
    var schema_ver: i64 = if (stored) |st| st.schema_version else 0;

    if (ctx.providers) |pm| {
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
        if (pres.sensitive_attrs.len > 0) {
            const sa = try alloc.alloc([]const u8, pres.sensitive_attrs.len);
            for (pres.sensitive_attrs, 0..) |attr, i| sa[i] = try alloc.dupe(u8, attr);
            sensitive_attrs = sa;
        }

        if (prior_state == null) {
            action = .CREATE;
        } else if (requires_replace.len > 0 or force_replace_trigger) {
            action = .REPLACE;
            if (requires_replace.len == 0 and force_replace_trigger) {
                const rr = try alloc.alloc([]const u8, 1);
                rr[0] = try alloc.dupe(u8, if (replace_from_cli) "cli.--replace" else "lifecycle.replace_triggered_by");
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
            if (requires_replace.len == 0) {
                const rr = try alloc.alloc([]const u8, 1);
                rr[0] = try alloc.dupe(u8, if (replace_from_cli) "cli.--replace" else "lifecycle.replace_triggered_by");
                requires_replace = rr;
            }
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
    var eval_json: ?[]const u8 = null;
    errdefer if (eval_json) |ej| alloc.free(ej);
    if (planned_state) |ps| {
        if (!ir_mod.containsUnknown(alloc, ps)) {
            for (spec.lifecycle.postconditions) |cond| {
                if (try hcl_runtime.evalCondition(alloc, cond, ctx.eval_states, ps, ctx.providers) == .failed) {
                    std.log.warn("postcondition failed on {s}: {s}", .{ nid, cond.error_message });
                    return error.PostconditionFailed;
                }
            }
        }
        eval_json = try alloc.dupe(u8, ps);
    }

    return .{
        .node_id = spec.id,
        .account_id = spec.account_id,
        .eval_state_json = eval_json,
        .mark_dirty_upstream = action.isMutation() or remote_changed_live,
        .add_dirty_id = action.isMutation(),
        .refreshed = refreshed,
        .dep_refreshed = dep_refreshed,
        .bump_clean_ts = bump_clean_ts,
        .planned_item = .{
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
            .sensitive_attrs = sensitive_attrs,
            .expected_state_hash = computeNodeStateHash(stored),
        },
    };
}

/// Computes a topological DAG plan comparing the desired Graph IR against live state in `store`.
/// By default (`.auto`), clean unchanged nodes use the 0 ms local fast path ONLY when an active
/// observer heartbeat in `store` covers that node's `(provider, account, region)`; upstream
/// dependencies of changed/deleted nodes are refreshed automatically whenever their
/// `last_observed_at` exceeds `dep_max_age_sec`. Independent nodes within each DAG wave are
/// refreshed/planned concurrently up to `opts.parallelism`.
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

    // Load active observer heartbeats for per-node (provider, account, region) coverage gating.
    const all_hbs = try store.listObserverHeartbeats(alloc);
    defer {
        for (all_hbs) |*hb| hb.deinit(alloc);
        alloc.free(all_hbs);
    }
    var active_hbs_list: std.ArrayList(gs.ObserverHeartbeatRecord) = .empty;
    defer active_hbs_list.deinit(alloc);
    for (all_hbs) |hb| {
        if (hb.expires_at > plan_now_sec) {
            try active_hbs_list.append(alloc, hb);
        }
    }
    const active_hbs = active_hbs_list.items;
    const observer_active = active_hbs.len > 0;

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

    // 3. Build parallel DAG waves for IR nodes in O((V + E) log V).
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

    const waves = try dag.computeWaves(alloc, ir_ids.items, dag_edges.items);
    defer {
        for (waves) |w| alloc.free(w);
        alloc.free(waves);
    }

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

    // Index `--replace` targets.
    var replace_set: std.StringHashMapUnmanaged(void) = .{};
    defer replace_set.deinit(alloc);
    for (opts.replace_targets) |rt| {
        try replace_set.put(alloc, rt, {});
    }

    // Compute `--target` cone (matched nodes + transitive upstream dependencies).
    const has_targets = opts.targets.len > 0;
    var target_cone: std.StringHashMapUnmanaged(void) = .{};
    defer target_cone.deinit(alloc);
    if (has_targets) {
        var tq: std.ArrayList([]const u8) = .empty;
        defer tq.deinit(alloc);
        for (graph_ir.nodes) |n| {
            for (opts.targets) |pat| {
                if (matchesTargetPattern(n.id, pat)) {
                    const gop = try target_cone.getOrPut(alloc, n.id);
                    if (!gop.found_existing) try tq.append(alloc, n.id);
                    break;
                }
            }
        }
        for (existing_nodes) |n| {
            for (opts.targets) |pat| {
                if (matchesTargetPattern(n.node_id, pat)) {
                    const gop = try target_cone.getOrPut(alloc, n.node_id);
                    if (!gop.found_existing) try tq.append(alloc, n.node_id);
                    break;
                }
            }
        }
        var qi: usize = 0;
        while (qi < tq.items.len) : (qi += 1) {
            const cur = tq.items[qi];
            if (incoming_edges.get(cur)) |elist| {
                for (elist.items) |e| {
                    const gop = try target_cone.getOrPut(alloc, e.from_node_id);
                    if (!gop.found_existing) try tq.append(alloc, e.from_node_id);
                }
            }
            if (ir_map.get(cur)) |spec| {
                for (spec.lifecycle.replace_triggered_by) |trig_id| {
                    const gop = try target_cone.getOrPut(alloc, trig_id);
                    if (!gop.found_existing) try tq.append(alloc, trig_id);
                }
            }
        }
    }

    // 3b. Pre-pass: compute transitive upstream dependency cone (`upstream_of_change`) of all
    //     directly changed, newly added, deleted, drifted, replace-targeted, or provider-upgraded
    //     nodes so that in `.auto` mode (when an upstream dependency hasn't been background-refreshed
    //     within `dep_max_age_sec`) or `.deps` mode, upstream dependencies are refreshed BEFORE
    //     planning the change.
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

        // Seed 1: directly changed / new / drifted / reconcile-needed / replace-targeted / provider-upgraded IR nodes.
        for (graph_ir.nodes) |*spec| {
            if (spec.kind == .ephemeral) continue;
            if (has_targets and !target_cone.contains(spec.id)) continue;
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
                (st.?.status != .CLEAN) or !cfg_same or !pv_same or replace_set.contains(spec.id);
            if (is_direct_change) {
                const gop = try expanded.getOrPut(alloc, spec.id);
                if (!gop.found_existing) try bfs_queue.append(alloc, spec.id);
            }
        }

        // Seed 2: deleted nodes (tracked in store, absent from IR, and not `removed { destroy = false }`).
        var has_delete_seeds = false;
        for (existing_nodes) |*n| {
            if (isDataNode(n.node_id, &ir_map)) continue;
            if (has_targets and !target_cone.contains(n.node_id)) continue;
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
        const wave_ctx = WavePlanContext{
            .alloc = alloc,
            .graph_ir = graph_ir,
            .providers = providers,
            .opts = opts,
            .plan_now_sec = plan_now_sec,
            .effective_refresh_mode = effective_refresh_mode,
            .active_hbs = active_hbs,
            .ir_map = &ir_map,
            .stored_map = &stored_map,
            .imports_map = &imports_map,
            .incoming_edges = &incoming_edges,
            .eval_states = &eval_states,
            .dirty_upstream = &dirty_upstream,
            .upstream_of_change = &upstream_of_change,
            .has_targets = has_targets,
            .target_cone = &target_cone,
            .replace_set = &replace_set,
        };

        const eff_parallelism: usize = if (opts.parallelism == 0) 1 else opts.parallelism;

        for (waves) |wave| {
            // Count how many nodes in this wave actually require provider RPCs so fast-path waves
            // incur zero thread-spawn overhead while multi-node refresh/plan waves fan out cleanly.
            var rpc_count: usize = 0;
            if (eff_parallelism > 1 and providers != null and wave.len >= 2) {
                for (wave) |nid| {
                    if (nodeNeedsProviderRpc(&wave_ctx, nid)) {
                        rpc_count += 1;
                        if (rpc_count >= 2) break;
                    }
                }
            }

            if (rpc_count < 2) {
                for (wave) |nid| {
                    var outcome = try planSingleNode(&wave_ctx, nid);
                    errdefer outcome.deinit(alloc);
                    if (outcome.bump_clean_ts) {
                        store.markNodeStatus(outcome.node_id, .CLEAN, plan_now_sec) catch {};
                    }
                    if (outcome.ephemeral_handle) |eh| {
                        try open_ephemerals.append(alloc, eh);
                        outcome.ephemeral_handle = null;
                    }
                    if (outcome.eval_state_json) |es| {
                        try eval_states.put(alloc, outcome.node_id, es);
                        outcome.eval_state_json = null;
                    }
                    if (outcome.mark_dirty_upstream) {
                        try dirty_upstream.put(alloc, outcome.node_id, {});
                    }
                    if (outcome.add_dirty_id) {
                        try dirty_ids.append(alloc, try alloc.dupe(u8, outcome.node_id));
                        try touched_accounts_set.put(alloc, outcome.account_id, {});
                    }
                    refreshed_count += outcome.refreshed;
                    dep_refreshed_count += outcome.dep_refreshed;
                    try planned_items.append(alloc, outcome.planned_item);
                }
            } else {
                const outcomes = try alloc.alloc(?NodePlanOutcome, wave.len);
                @memset(outcomes, null);
                defer {
                    for (outcomes) |*slot| {
                        if (slot.*) |*o| o.deinit(alloc);
                    }
                    alloc.free(outcomes);
                }

                const errors = try alloc.alloc(?anyerror, wave.len);
                @memset(errors, null);
                defer alloc.free(errors);

                var next_idx = std.atomic.Value(usize).init(0);
                const worker_count = @min(wave.len, eff_parallelism);

                const Worker = struct {
                    fn run(
                        wctx: *const WavePlanContext,
                        wave_ids: []const []const u8,
                        out_slots: []?NodePlanOutcome,
                        err_slots: []?anyerror,
                        cursor: *std.atomic.Value(usize),
                    ) void {
                        while (true) {
                            const idx = cursor.fetchAdd(1, .monotonic);
                            if (idx >= wave_ids.len) break;
                            if (planSingleNode(wctx, wave_ids[idx])) |o| {
                                out_slots[idx] = o;
                            } else |err| {
                                err_slots[idx] = err;
                            }
                        }
                    }
                };

                var threads: std.ArrayList(std.Thread) = .empty;
                defer {
                    for (threads.items) |t| t.join();
                    threads.deinit(alloc);
                }
                try threads.ensureTotalCapacity(alloc, worker_count);
                for (0..worker_count) |_| {
                    const th = try std.Thread.spawn(.{}, Worker.run, .{ &wave_ctx, wave, outcomes, errors, &next_idx });
                    threads.appendAssumeCapacity(th);
                }
                for (threads.items) |t| t.join();
                threads.clearRetainingCapacity();

                // Check errors deterministically in wave order before merging.
                for (errors) |maybe_err| {
                    if (maybe_err) |err| return err;
                }

                // Merge wave outcomes deterministically in sorted wave order.
                for (outcomes) |*slot| {
                    var outcome = slot.*.?;
                    slot.* = null;
                    errdefer outcome.deinit(alloc);
                    if (outcome.bump_clean_ts) {
                        store.markNodeStatus(outcome.node_id, .CLEAN, plan_now_sec) catch {};
                    }
                    if (outcome.ephemeral_handle) |eh| {
                        try open_ephemerals.append(alloc, eh);
                        outcome.ephemeral_handle = null;
                    }
                    if (outcome.eval_state_json) |es| {
                        try eval_states.put(alloc, outcome.node_id, es);
                        outcome.eval_state_json = null;
                    }
                    if (outcome.mark_dirty_upstream) {
                        try dirty_upstream.put(alloc, outcome.node_id, {});
                    }
                    if (outcome.add_dirty_id) {
                        try dirty_ids.append(alloc, try alloc.dupe(u8, outcome.node_id));
                        try touched_accounts_set.put(alloc, outcome.account_id, {});
                    }
                    refreshed_count += outcome.refreshed;
                    dep_refreshed_count += outcome.dep_refreshed;
                    try planned_items.append(alloc, outcome.planned_item);
                }
            }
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
        if (has_targets and !target_cone.contains(n.node_id)) continue;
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

fn isSensitivePath(path: []const u8, sensitive_attrs: []const []const u8) bool {
    for (sensitive_attrs) |sa| {
        if (std.mem.eql(u8, path, sa)) return true;
        if (std.mem.startsWith(u8, path, sa) and path.len > sa.len and path[sa.len] == '.') return true;
    }
    return false;
}

fn isReplacePath(path: []const u8, requires_replace: []const []const u8) bool {
    for (requires_replace) |rr| {
        if (std.mem.eql(u8, path, rr)) return true;
        if (std.mem.startsWith(u8, rr, path) and rr.len > path.len and (rr[path.len] == '.' or rr[path.len] == '[')) return true;
    }
    return false;
}

fn isUnknownJsonVal(v: std.json.Value) bool {
    if (v != .object) return false;
    if (v.object.get("$unknown")) |u| {
        return u == .bool and u.bool;
    }
    return false;
}

fn jsonValsEqual(a: std.json.Value, b: std.json.Value) bool {
    if (@as(std.meta.Tag(std.json.Value), a) != @as(std.meta.Tag(std.json.Value), b)) return false;
    return switch (a) {
        .null => true,
        .bool => |av| av == b.bool,
        .integer => |av| av == b.integer,
        .float => |av| av == b.float,
        .number_string => |av| std.mem.eql(u8, av, b.number_string),
        .string => |av| std.mem.eql(u8, av, b.string),
        .array => |av| blk: {
            if (av.items.len != b.array.items.len) break :blk false;
            for (av.items, b.array.items) |ai, bi| {
                if (!jsonValsEqual(ai, bi)) break :blk false;
            }
            break :blk true;
        },
        .object => |av| blk: {
            if (av.count() != b.object.count()) break :blk false;
            var it = av.iterator();
            while (it.next()) |e| {
                const bv = b.object.get(e.key_ptr.*) orelse break :blk false;
                if (!jsonValsEqual(e.value_ptr.*, bv)) break :blk false;
            }
            break :blk true;
        },
    };
}

fn formatDiffValue(alloc: Allocator, v: std.json.Value, sensitive: bool) ![]const u8 {
    if (sensitive) return try alloc.dupe(u8, "(sensitive value)");
    if (isUnknownJsonVal(v)) return try alloc.dupe(u8, "(known after apply)");
    return try ir_mod.stringifyValue(alloc, v);
}

fn appendSortedKeys(alloc: Allocator, map: std.json.ObjectMap, seen: *std.StringHashMapUnmanaged(void), out: *std.ArrayList([]const u8)) !void {
    var it = map.iterator();
    while (it.next()) |e| {
        const k = e.key_ptr.*;
        const gop = try seen.getOrPut(alloc, k);
        if (!gop.found_existing) try out.append(alloc, k);
    }
}

fn appendObjectDiff(
    alloc: Allocator,
    w: anytype,
    prior_opt: ?std.json.ObjectMap,
    planned_opt: ?std.json.ObjectMap,
    prefix: []const u8,
    requires_replace: []const []const u8,
    sensitive_attrs: []const []const u8,
    action: PlanAction,
) !void {
    var seen: std.StringHashMapUnmanaged(void) = .{};
    var keys: std.ArrayList([]const u8) = .empty;
    if (prior_opt) |pm| try appendSortedKeys(alloc, pm, &seen, &keys);
    if (planned_opt) |nm| try appendSortedKeys(alloc, nm, &seen, &keys);

    std.mem.sort([]const u8, keys.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);

    for (keys.items) |k| {
        const path = if (prefix.len > 0)
            try std.fmt.allocPrint(alloc, "{s}.{s}", .{ prefix, k })
        else
            k;
        const pv_opt: ?std.json.Value = if (prior_opt) |pm| pm.get(k) else null;
        const nv_opt: ?std.json.Value = if (planned_opt) |nm| nm.get(k) else null;

        const p_null = pv_opt == null or pv_opt.? == .null;
        const n_null = nv_opt == null or nv_opt.? == .null;
        if (p_null and n_null) continue;

        const sens = isSensitivePath(path, sensitive_attrs);
        const rep_tag: []const u8 = if (isReplacePath(path, requires_replace)) " # forces replacement" else "";

        if (action == .CREATE) {
            if (n_null) continue;
            const nv = nv_opt.?;
            if (!sens and nv == .object and !isUnknownJsonVal(nv) and nv.object.count() > 0) {
                try appendObjectDiff(alloc, w, null, nv.object, path, requires_replace, sensitive_attrs, action);
            } else {
                const s = try formatDiffValue(alloc, nv, sens);
                try w.print("      + {s} = {s}{s}\n", .{ path, s, rep_tag });
            }
            continue;
        }
        if (action == .DELETE or action == .FORGET) {
            if (p_null) continue;
            const pv = pv_opt.?;
            if (!sens and pv == .object and !isUnknownJsonVal(pv) and pv.object.count() > 0) {
                try appendObjectDiff(alloc, w, pv.object, null, path, requires_replace, sensitive_attrs, action);
            } else {
                const s = try formatDiffValue(alloc, pv, sens);
                try w.print("      - {s} = {s}\n", .{ path, s });
            }
            continue;
        }

        // UPDATE / REPLACE
        if (p_null and !n_null) {
            const nv = nv_opt.?;
            if (!sens and nv == .object and !isUnknownJsonVal(nv) and nv.object.count() > 0) {
                try appendObjectDiff(alloc, w, null, nv.object, path, requires_replace, sensitive_attrs, .CREATE);
            } else {
                const s = try formatDiffValue(alloc, nv, sens);
                try w.print("      + {s} = {s}{s}\n", .{ path, s, rep_tag });
            }
        } else if (!p_null and n_null) {
            const pv = pv_opt.?;
            if (!sens and pv == .object and !isUnknownJsonVal(pv) and pv.object.count() > 0) {
                try appendObjectDiff(alloc, w, pv.object, null, path, requires_replace, sensitive_attrs, .DELETE);
            } else {
                const s = try formatDiffValue(alloc, pv, sens);
                try w.print("      - {s} = {s}{s}\n", .{ path, s, rep_tag });
            }
        } else {
            const pv = pv_opt.?;
            const nv = nv_opt.?;
            if (jsonValsEqual(pv, nv) and !isUnknownJsonVal(nv)) continue;
            if (!sens and pv == .object and nv == .object and !isUnknownJsonVal(pv) and !isUnknownJsonVal(nv)) {
                try appendObjectDiff(alloc, w, pv.object, nv.object, path, requires_replace, sensitive_attrs, action);
            } else {
                const ps = try formatDiffValue(alloc, pv, sens);
                const ns = try formatDiffValue(alloc, nv, sens);
                try w.print("      ~ {s} = {s} -> {s}{s}\n", .{ path, ps, ns, rep_tag });
            }
        }
    }
}

/// Formats a deterministic, human-readable attribute-level diff for a mutating `PlannedNode`,
/// masking any attributes listed in `item.sensitive_attrs` as `(sensitive value)` and annotating
/// `requires_replace` attributes with `# forces replacement`.
pub fn formatNodeDiff(alloc: Allocator, item: *const PlannedNode) ![]u8 {
    if (!item.action.isMutation()) return try alloc.dupe(u8, "");

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    var prior_obj: ?std.json.ObjectMap = null;
    if (item.prior_state_json) |ps| {
        if (std.json.parseFromSlice(std.json.Value, a, ps, .{})) |p| {
            if (p.value == .object) prior_obj = p.value.object;
        } else |_| {}
    }

    var planned_obj: ?std.json.ObjectMap = null;
    if (item.planned_state_json) |ns| {
        if (std.json.parseFromSlice(std.json.Value, a, ns, .{})) |p| {
            if (p.value == .object) planned_obj = p.value.object;
        } else |_| {}
    }

    var buf: std.Io.Writer.Allocating = .init(alloc);
    errdefer buf.deinit();
    const w = &buf.writer;

    // Emit non-attribute replace triggers (e.g. `cli.--replace` or `lifecycle.replace_triggered_by`).
    for (item.requires_replace) |rr| {
        if (std.mem.eql(u8, rr, "cli.--replace") or std.mem.eql(u8, rr, "lifecycle.replace_triggered_by")) {
            try w.print("      # replacement triggered by {s}\n", .{rr});
        }
    }

    try appendObjectDiff(
        a,
        w,
        prior_obj,
        planned_obj,
        "",
        item.requires_replace,
        item.sensitive_attrs,
        item.action,
    );
    return try buf.toOwnedSlice();
}
