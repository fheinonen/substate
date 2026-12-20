const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const ir_mod = @import("../ir/graph_ir.zig");
const gs = @import("../store/graph_store.zig");
const shim_mod = @import("../shim/client.zig");
const dag = @import("dag.zig");
const planner = @import("planner.zig");
const scheduler = @import("scheduler.zig");

pub const ApplyOptions = struct {
    run_id: []const u8,
    lease_ttl_sec: i64 = 30,
    max_concurrency: usize = 8,
    bucket_cfg: scheduler.BucketConfig = .{},
    policy: planner.BlastRadiusPolicy = .{},
    /// Optional test/chaos hook invoked right after `beginApplyIntent` (IN_FLIGHT) and BEFORE `resource.apply`.
    on_before_apply: ?*const fn (node_id: []const u8, fencing_token: i64, ctx: ?*anyopaque) anyerror!void = null,
    /// Optional test/chaos hook invoked right after `resource.apply` and BEFORE `commitApplyIntent`.
    on_before_commit: ?*const fn (node_id: []const u8, fencing_token: i64, ctx: ?*anyopaque) anyerror!void = null,
    hook_ctx: ?*anyopaque = null,
    /// When true (only via explicit test env/flag), sends OS SIGKILL to self right after
    /// `resource.apply` succeeds and before `commitApplyIntent` to prove live crash recovery.
    chaos_kill_after_apply: bool = false,
};

pub const ApplySummary = struct {
    reconciled: usize = 0,
    created: usize = 0,
    updated: usize = 0,
    replaced: usize = 0,
    deleted: usize = 0,
    noop: usize = 0,
    fencing_token: i64 = 0,
};

pub fn nowUnixSeconds(io: Io) i64 {
    return @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, 1_000_000_000));
}

/// Crash-Safe Step 4 (Startup Reconciliation):
/// Finds any node stuck in `IN_FLIGHT` or `RECONCILE_NEEDED` whose lease has expired,
/// invokes `resource.read` (using live state or planned identifiers from `wal_intents`),
/// adopts the real cloud state into `nodes`, and marks incomplete WAL intents complete.
pub fn reconcileInFlight(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
) !usize {
    const now = nowUnixSeconds(io);
    const stuck = try store.listExpiredInFlight(alloc, now);
    defer {
        for (stuck) |*s| s.deinit(alloc);
        alloc.free(stuck);
    }

    var reconciled: usize = 0;
    for (stuck) |rec| {
        _ = try providers.ensureOpen(rec.node.provider_key);

        // Probe remote resource using prior live_state if present, or planned_state with $unknown->null
        // plus natural-key planned identifier hydration so real providers (e.g. aws_s3_bucket) can
        // look up an already-created resource whose ID was not committed before a crash.
        const probe_src = rec.node.live_state_json orelse rec.planned_state_json orelse "{}";
        const probe_state = try buildReconcileProbeState(alloc, rec.node.type_name, probe_src);
        defer alloc.free(probe_state);

        var rres = try providers.client.resourceRead(.{
            .provider_key = rec.node.provider_key,
            .type_name = rec.node.type_name,
            .current_state_json = probe_state,
            .private_b64 = rec.node.private_state_blob,
            .current_identity_json = rec.node.identity_json,
        });
        defer rres.deinit();
        if (rres.has_error_diag) return error.ProviderDiagnosticError;

        try store.reconcileNodeState(
            rec.node.node_id,
            rec.intent_id,
            rres.new_state_json,
            rres.private_b64 orelse rec.node.private_state_blob,
            rres.new_identity_json orelse rec.node.identity_json,
            .CLEAN,
            nowUnixSeconds(io),
        );
        reconciled += 1;
    }
    return reconciled;
}

/// Replaces any `{"$unknown": true}` object with JSON `null` and hydrates `id` from
/// known natural-key planned identifiers when `id` is null, enabling real provider
/// `ReadResource` lookup after a crash between `resource.apply` and DB commit.
pub fn buildReconcileProbeState(alloc: Allocator, type_name: []const u8, input_json: []const u8) ![]const u8 {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = try std.json.parseFromSlice(std.json.Value, a, input_json, .{});
    var cleaned = try stripUnknownVal(a, parsed.value);

    if (cleaned == .object) {
        const has_id = if (cleaned.object.get("id")) |iv|
            iv == .string and iv.string.len > 0
        else
            false;
        if (!has_id) {
            if (naturalIdAttrForType(type_name)) |nat_attr| {
                if (cleaned.object.get(nat_attr)) |nv| {
                    if (nv == .string and nv.string.len > 0) {
                        try cleaned.object.put(a, "id", nv);
                    }
                }
            }
        }
    }
    return try ir_mod.stringifyValue(alloc, cleaned);
}

fn naturalIdAttrForType(type_name: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, type_name, "aws_s3_bucket")) return "bucket";
    if (std.mem.eql(u8, type_name, "aws_iam_role")) return "name";
    if (std.mem.eql(u8, type_name, "aws_iam_user")) return "name";
    if (std.mem.eql(u8, type_name, "aws_dynamodb_table")) return "name";
    if (std.mem.eql(u8, type_name, "aws_cloudwatch_log_group")) return "name";
    if (std.mem.eql(u8, type_name, "aws_ssm_parameter")) return "name";
    return null;
}

/// Replaces any `{"$unknown": true}` object with JSON `null`.
pub fn replaceUnknownWithNull(alloc: Allocator, input_json: []const u8) ![]const u8 {
    return buildReconcileProbeState(alloc, "", input_json);
}

fn stripUnknownVal(a: Allocator, val: std.json.Value) !std.json.Value {
    if (ir_mod.isUnknownValue(val)) return .null;
    return switch (val) {
        .object => |obj| {
            var out: std.json.ObjectMap = .empty;
            var it = obj.iterator();
            while (it.next()) |e| {
                try out.put(a, e.key_ptr.*, try stripUnknownVal(a, e.value_ptr.*));
            }
            return .{ .object = out };
        },
        .array => |arr| {
            var out = std.json.Array.init(a);
            for (arr.items) |item| {
                try out.append(try stripUnknownVal(a, item));
            }
            return .{ .array = out };
        },
        else => val,
    };
}

const HeartbeatCtx = struct {
    io: Io,
    store: gs.GraphStore,
    run_id: []const u8,
    fencing_token: i64,
    ttl_sec: i64,
    stop: std.atomic.Value(bool) = .init(false),

    fn run(self: *HeartbeatCtx) void {
        const interval_sec: i64 = @max(@divTrunc(self.ttl_sec, 3), 1);
        const sleep_chunk_ns: i96 = 100_000_000; // 100ms polling for fast shutdown
        const chunks_per_beat: usize = @intCast(interval_sec * 10);

        while (!self.stop.load(.acquire)) {
            for (0..chunks_per_beat) |_| {
                if (self.stop.load(.acquire)) return;
                Io.sleep(self.io, Io.Duration.fromNanoseconds(sleep_chunk_ns), .awake) catch {};
            }
            if (self.stop.load(.acquire)) return;
            self.store.renewLease(self.run_id, self.fencing_token, nowUnixSeconds(self.io), self.ttl_sec) catch {
                return;
            };
        }
    }
};

/// Executes a GraphPlan using:
/// 1. Automatic startup reconciliation of expired `IN_FLIGHT` nodes
/// 2. Policy guardrail verification
/// 3. Atomic subgraph lease acquisition + background TTL heartbeat
/// 4. Parallel DAG wave execution via AdaptiveScheduler with 4-step WAL & fencing-token guarded commits
pub fn applyPlan(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
    graph_ir: *const ir_mod.GraphIR,
    plan: *const planner.GraphPlan,
    opts: ApplyOptions,
) !ApplySummary {
    if (opts.policy.shadow_mode) return error.ShadowModeMutationBlocked;
    try plan.enforcePolicy(opts.policy);

    var summary = ApplySummary{};
    summary.reconciled = try reconcileInFlight(alloc, io, store, providers);

    // Count noops, collect mutating nodes, and seal baseline desired_config_json for verified
    // NOOP nodes (e.g., freshly imported from .tfstate) so subsequent plans hit the local fast path.
    var mutating_map: std.StringHashMapUnmanaged(*const planner.PlannedNode) = .{};
    defer mutating_map.deinit(alloc);
    var mutating_ids: std.ArrayList([]const u8) = .empty;
    defer mutating_ids.deinit(alloc);

    const stored_nodes = try store.listNodes(alloc);
    defer {
        for (stored_nodes) |*n| n.deinit(alloc);
        alloc.free(stored_nodes);
    }
    var stored_by_id: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer stored_by_id.deinit(alloc);
    for (stored_nodes) |*n| try stored_by_id.put(alloc, n.node_id, n);

    var noop_to_seal: std.ArrayList(gs.NodeRecord) = .empty;
    defer noop_to_seal.deinit(alloc);
    const seal_now = nowUnixSeconds(io);

    for (plan.items) |*item| {
        if (item.action.isMutation()) {
            try mutating_map.put(alloc, item.node_id, item);
            try mutating_ids.append(alloc, item.node_id);
        } else if (item.kind == .resource) {
            summary.noop += 1;
            if (item.action == .NOOP and item.raw_config_json != null and item.prior_state_json != null) {
                const needs_seal = if (stored_by_id.get(item.node_id)) |st|
                    st.status != .IN_FLIGHT and
                        (st.desired_config_json == null or !std.mem.eql(u8, st.desired_config_json.?, item.raw_config_json.?) or st.status != .CLEAN)
                else
                    false;
                if (needs_seal) {
                    try noop_to_seal.append(alloc, .{
                        .node_id = item.node_id,
                        .account_id = item.account_id,
                        .region = item.region,
                        .provider_key = item.provider_key,
                        .type_name = item.type_name,
                        .schema_version = item.schema_version,
                        .desired_config_json = item.raw_config_json,
                        .live_state_json = item.prior_state_json,
                        .status = .CLEAN,
                        .last_observed_at = seal_now,
                    });
                }
            }
        }
    }
    if (noop_to_seal.items.len > 0) {
        try store.upsertNodesBatch(noop_to_seal.items);
    }
    if (mutating_ids.items.len == 0) return summary;

    // Acquire atomic subgraph lease across all dirty nodes + transitive dependents.
    var lease = try store.acquireSubgraphLease(
        alloc,
        mutating_ids.items,
        opts.run_id,
        nowUnixSeconds(io),
        opts.lease_ttl_sec,
    );
    defer lease.deinit(alloc);
    defer store.releaseLease(opts.run_id) catch {};

    summary.fencing_token = lease.fencing_token;

    // Start lease heartbeat thread.
    var hb = HeartbeatCtx{
        .io = io,
        .store = store,
        .run_id = opts.run_id,
        .fencing_token = lease.fencing_token,
        .ttl_sec = opts.lease_ttl_sec,
    };
    const hb_thread = try std.Thread.spawn(.{}, HeartbeatCtx.run, .{&hb});
    defer {
        hb.stop.store(true, .release);
        hb_thread.join();
    }

    // Build current live-state map (including data sources and clean nodes) for $ref re-resolution.
    var live_mu: Io.Mutex = .init;
    var live_states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer {
        var it = live_states.valueIterator();
        while (it.next()) |v| alloc.free(v.*);
        live_states.deinit(alloc);
    }

    for (plan.items) |item| {
        if (item.kind == .data and item.planned_state_json != null) {
            try live_states.put(alloc, item.node_id, try alloc.dupe(u8, item.planned_state_json.?));
        } else if (item.action == .NOOP and item.prior_state_json != null) {
            try live_states.put(alloc, item.node_id, try alloc.dupe(u8, item.prior_state_json.?));
        }
    }

    // Phase 1 (Reverse-DAG): pure DELETE nodes + old instances of REPLACE nodes.
    // Phase 2 (Forward-DAG): CREATE, UPDATE, and the fresh recreate-half of REPLACE nodes.
    var pre_destroy_ids: std.ArrayList([]const u8) = .empty;
    defer pre_destroy_ids.deinit(alloc);
    var forward_ids: std.ArrayList([]const u8) = .empty;
    defer forward_ids.deinit(alloc);

    for (mutating_ids.items) |nid| {
        const pn = mutating_map.get(nid).?;
        if (pn.action == .DELETE) {
            try pre_destroy_ids.append(alloc, nid);
        } else if (pn.action == .REPLACE) {
            if (pn.prior_state_json != null) {
                try pre_destroy_ids.append(alloc, nid);
            }
            try forward_ids.append(alloc, nid);
        } else {
            try forward_ids.append(alloc, nid);
        }
    }

    var sched = scheduler.AdaptiveScheduler.init(alloc, io, opts.bucket_cfg, opts.max_concurrency);
    defer sched.deinit();

    const ExecCtx = struct {
        alloc: Allocator,
        io: Io,
        store: gs.GraphStore,
        providers: *planner.ProviderManager,
        opts: ApplyOptions,
        fencing_token: i64,
        live_mu: *Io.Mutex,
        live_states: *std.StringHashMapUnmanaged([]const u8),
        mutating_map: *const std.StringHashMapUnmanaged(*const planner.PlannedNode),
        intent_seq: std.atomic.Value(u64) = .init(1),
        created: std.atomic.Value(usize) = .init(0),
        updated: std.atomic.Value(usize) = .init(0),
        replaced: std.atomic.Value(usize) = .init(0),
        deleted: std.atomic.Value(usize) = .init(0),

        /// Phase 1 worker: destroys pure DELETE nodes and old cloud instances of REPLACE nodes
        /// in reverse topological order so dependents are always deleted before dependencies.
        fn destroyPhaseNode(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            const pn = self.mutating_map.get(task.id).?;
            if (pn.prior_state_json == null) return;

            _ = try self.providers.ensureOpen(pn.provider_key);

            const seq = self.intent_seq.fetchAdd(1, .monotonic);
            const intent_id = try std.fmt.allocPrint(self.alloc, "{s}-del-{d}", .{ self.opts.run_id, seq });
            defer self.alloc.free(intent_id);

            // Plan destroy to obtain provider-validated destroy private/identity bytes.
            var del_priv: ?[]const u8 = if (pn.planned_private_b64) |pp| try self.alloc.dupe(u8, pp) else null;
            defer if (del_priv) |s| self.alloc.free(s);
            var del_id: ?[]const u8 = if (pn.planned_identity_json) |pi| try self.alloc.dupe(u8, pi) else null;
            defer if (del_id) |s| self.alloc.free(s);

            var pres = try self.providers.client.resourcePlan(.{
                .provider_key = pn.provider_key,
                .type_name = pn.type_name,
                .prior_state_json = pn.prior_state_json,
                .config_json = null,
                .prior_private_b64 = pn.planned_private_b64,
                .prior_identity_json = pn.planned_identity_json,
            });
            defer pres.deinit();
            if (pres.has_error_diag) return error.ProviderDiagnosticError;
            if (pres.planned_private_b64) |pp| {
                if (del_priv) |old| self.alloc.free(old);
                del_priv = try self.alloc.dupe(u8, pp);
            }
            if (pres.planned_identity_json) |pi| {
                if (del_id) |old| self.alloc.free(old);
                del_id = try self.alloc.dupe(u8, pi);
            }

            try self.store.beginApplyIntent(
                intent_id,
                self.opts.run_id,
                pn.node_id,
                self.fencing_token,
                .DELETE,
                null,
                nowUnixSeconds(self.io),
            );

            if (self.opts.on_before_apply) |hook| {
                try hook(pn.node_id, self.fencing_token, self.opts.hook_ctx);
            }

            var del_res = try self.providers.client.resourceApply(.{
                .provider_key = pn.provider_key,
                .type_name = pn.type_name,
                .prior_state_json = pn.prior_state_json,
                .planned_state_json = null,
                .config_json = null,
                .planned_private_b64 = del_priv,
                .planned_identity_json = del_id,
            });
            defer del_res.deinit();
            if (del_res.has_error_diag) return error.ProviderDiagnosticError;

            if (self.opts.on_before_commit) |hook| {
                try hook(pn.node_id, self.fencing_token, self.opts.hook_ctx);
            }

            // Persist live_state_json = null so a crash between destroy and recreate recovers cleanly.
            try self.store.commitApplyIntent(
                intent_id,
                pn.node_id,
                self.fencing_token,
                null,
                null,
                del_res.private_b64,
                del_res.new_identity_json,
                pn.schema_version,
                nowUnixSeconds(self.io),
            );

            self.live_mu.lockUncancelable(self.io);
            if (self.live_states.fetchRemove(pn.node_id)) |old| {
                self.alloc.free(old.value);
            }
            self.live_mu.unlock(self.io);

            if (pn.action == .DELETE) {
                _ = self.deleted.fetchAdd(1, .monotonic);
            }
        }

        /// Phase 2 worker: executes CREATE, UPDATE, and the fresh recreate-half of REPLACE nodes
        /// in forward topological order.
        fn executeNode(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            const pn = self.mutating_map.get(task.id).?;

            _ = try self.providers.ensureOpen(pn.provider_key);

            const seq = self.intent_seq.fetchAdd(1, .monotonic);
            const intent_id = try std.fmt.allocPrint(self.alloc, "{s}-{d}", .{ self.opts.run_id, seq });
            defer self.alloc.free(intent_id);

            const wal_op: gs.WalOperation = switch (pn.action) {
                .CREATE => .CREATE,
                .UPDATE, .REPLACE => .UPDATE,
                .DELETE => .DELETE,
                else => return,
            };

            // Re-resolve config references against real live upstream states now that prior waves finished.
            var resolved_cfg: ?[]const u8 = null;
            defer if (resolved_cfg) |s| self.alloc.free(s);

            if (pn.action != .DELETE) {
                if (pn.raw_config_json) |raw_cfg| {
                    self.live_mu.lockUncancelable(self.io);
                    const res_c = ir_mod.resolveConfigRefs(self.alloc, raw_cfg, self.live_states);
                    self.live_mu.unlock(self.io);
                    resolved_cfg = try res_c;
                } else if (pn.resolved_config_json) |rc| {
                    resolved_cfg = try self.alloc.dupe(u8, rc);
                }
            }

            // Re-plan if config previously contained $unknown or if we are recreating a REPLACE node.
            var planned_state: ?[]const u8 = if (pn.planned_state_json) |ps| try self.alloc.dupe(u8, ps) else null;
            defer if (planned_state) |s| self.alloc.free(s);
            var planned_priv: ?[]const u8 = if (pn.action == .REPLACE) null else if (pn.planned_private_b64) |pp| try self.alloc.dupe(u8, pp) else null;
            defer if (planned_priv) |s| self.alloc.free(s);
            var planned_id: ?[]const u8 = if (pn.action == .REPLACE) null else if (pn.planned_identity_json) |pi| try self.alloc.dupe(u8, pi) else null;
            defer if (planned_id) |s| self.alloc.free(s);
            var schema_ver = pn.schema_version;

            const needs_replan = (pn.action == .REPLACE) or
                (pn.resolved_config_json != null and ir_mod.containsUnknown(self.alloc, pn.resolved_config_json.?)) or
                (planned_state != null and ir_mod.containsUnknown(self.alloc, planned_state.?));

            if (needs_replan) {
                var pres = try self.providers.client.resourcePlan(.{
                    .provider_key = pn.provider_key,
                    .type_name = pn.type_name,
                    .prior_state_json = if (pn.action == .REPLACE) null else pn.prior_state_json,
                    .config_json = resolved_cfg,
                    .prior_private_b64 = if (pn.action == .REPLACE) null else pn.planned_private_b64,
                    .prior_identity_json = if (pn.action == .REPLACE) null else pn.planned_identity_json,
                });
                defer pres.deinit();
                if (pres.has_error_diag) return error.ProviderDiagnosticError;

                if (planned_state) |old| self.alloc.free(old);
                planned_state = if (pres.planned_state_json) |ps| try self.alloc.dupe(u8, ps) else null;
                if (pres.planned_private_b64) |pp| {
                    if (planned_priv) |old| self.alloc.free(old);
                    planned_priv = try self.alloc.dupe(u8, pp);
                }
                if (pres.planned_identity_json) |pi| {
                    if (planned_id) |old| self.alloc.free(old);
                    planned_id = try self.alloc.dupe(u8, pi);
                }
                schema_ver = pres.schema_version;
            }

            // STEP 1 (WAL): Record IN_FLIGHT intent atomically before touching cloud API.
            try self.store.beginApplyIntent(
                intent_id,
                self.opts.run_id,
                pn.node_id,
                self.fencing_token,
                wal_op,
                planned_state,
                nowUnixSeconds(self.io),
            );

            if (self.opts.on_before_apply) |hook| {
                try hook(pn.node_id, self.fencing_token, self.opts.hook_ctx);
            }

            // STEP 2 (Apply): Single cloud resource mutation via tfshim.
            // (For REPLACE, the old resource was already destroyed in Phase 1 reverse-DAG waves.)
            var ares = try self.providers.client.resourceApply(.{
                .provider_key = pn.provider_key,
                .type_name = pn.type_name,
                .prior_state_json = if (pn.action == .REPLACE) null else pn.prior_state_json,
                .planned_state_json = planned_state,
                .config_json = resolved_cfg,
                .planned_private_b64 = planned_priv,
                .planned_identity_json = planned_id,
            });
            defer ares.deinit();
            if (ares.has_error_diag) return error.ProviderDiagnosticError;

            if (self.opts.on_before_commit) |hook| {
                try hook(pn.node_id, self.fencing_token, self.opts.hook_ctx);
            }
            if (self.opts.chaos_kill_after_apply) {
                if (@import("builtin").os.tag == .linux) {
                    const pid = std.os.linux.getpid();
                    _ = std.posix.system.kill(pid, .KILL);
                }
            }

            // STEP 3 (Fenced Commit): Atomically persist applied config + live state + private + identity + CLEAN + complete WAL.
            try self.store.commitApplyIntent(
                intent_id,
                pn.node_id,
                self.fencing_token,
                if (pn.action == .DELETE) null else pn.raw_config_json,
                ares.new_state_json,
                ares.private_b64,
                ares.new_identity_json,
                schema_ver,
                nowUnixSeconds(self.io),
            );

            // Publish newly created/updated live state for downstream waves.
            if (ares.new_state_json) |ns| {
                self.live_mu.lockUncancelable(self.io);
                if (self.live_states.fetchRemove(pn.node_id)) |old| {
                    self.alloc.free(old.value);
                }
                try self.live_states.put(self.alloc, pn.node_id, try self.alloc.dupe(u8, ns));
                self.live_mu.unlock(self.io);
            }

            switch (pn.action) {
                .CREATE => _ = self.created.fetchAdd(1, .monotonic),
                .UPDATE => _ = self.updated.fetchAdd(1, .monotonic),
                .REPLACE => _ = self.replaced.fetchAdd(1, .monotonic),
                .DELETE => _ = self.deleted.fetchAdd(1, .monotonic),
                else => {},
            }
        }
    };

    var exec_ctx = ExecCtx{
        .alloc = alloc,
        .io = io,
        .store = store,
        .providers = providers,
        .opts = opts,
        .fencing_token = lease.fencing_token,
        .live_mu = &live_mu,
        .live_states = &live_states,
        .mutating_map = &mutating_map,
    };

    // Phase 1: Execute pure DELETEs and old-instance destroys for REPLACEs in reverse DAG waves.
    if (pre_destroy_ids.items.len > 0) {
        const stored_edges = try store.listEdges(alloc);
        defer {
            for (stored_edges) |*e| e.deinit(alloc);
            alloc.free(stored_edges);
        }
        var rev_edges: std.ArrayList(dag.Edge) = .empty;
        defer rev_edges.deinit(alloc);
        for (stored_edges) |e| {
            try rev_edges.append(alloc, .{ .from = e.to_node_id, .to = e.from_node_id });
        }
        const del_waves = try dag.computeWaves(alloc, pre_destroy_ids.items, rev_edges.items);
        defer {
            for (del_waves) |w| alloc.free(w);
            alloc.free(del_waves);
        }

        for (del_waves) |wave| {
            const tasks = try alloc.alloc(scheduler.AdaptiveScheduler.Task, wave.len);
            defer alloc.free(tasks);
            for (wave, 0..) |nid, i| {
                const pn = mutating_map.get(nid).?;
                tasks[i] = .{
                    .id = nid,
                    .account_id = pn.account_id,
                    .type_name = pn.type_name,
                    .ctx = &exec_ctx,
                };
            }
            try sched.runBatch(tasks, ExecCtx.destroyPhaseNode);
        }
    }

    // Phase 2: Execute CREATE, UPDATE, and fresh recreate-half of REPLACEs in forward DAG waves.
    if (forward_ids.items.len > 0) {
        var fwd_edges: std.ArrayList(dag.Edge) = .empty;
        defer fwd_edges.deinit(alloc);
        for (graph_ir.edges) |e| {
            try fwd_edges.append(alloc, .{ .from = e.from_node_id, .to = e.to_node_id });
        }
        const waves = try dag.computeWaves(alloc, forward_ids.items, fwd_edges.items);
        defer {
            for (waves) |w| alloc.free(w);
            alloc.free(waves);
        }

        for (waves) |wave| {
            const tasks = try alloc.alloc(scheduler.AdaptiveScheduler.Task, wave.len);
            defer alloc.free(tasks);
            for (wave, 0..) |nid, i| {
                const pn = mutating_map.get(nid).?;
                tasks[i] = .{
                    .id = nid,
                    .account_id = pn.account_id,
                    .type_name = pn.type_name,
                    .ctx = &exec_ctx,
                };
            }
            try sched.runBatch(tasks, ExecCtx.executeNode);
        }
    }

    summary.created = exec_ctx.created.load(.acquire);
    summary.updated = exec_ctx.updated.load(.acquire);
    summary.replaced = exec_ctx.replaced.load(.acquire);
    summary.deleted = exec_ctx.deleted.load(.acquire);
    return summary;
}
