const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const ir_mod = @import("../ir/graph_ir.zig");
const gs = @import("../store/graph_store.zig");
const shim_mod = @import("../shim/client.zig");
const dag = @import("dag.zig");
const planner = @import("planner.zig");
const scheduler = @import("scheduler.zig");
const resilience = @import("resilience.zig");
const hcl_runtime = @import("hcl_runtime.zig");

pub const ApplyOptions = struct {
    run_id: []const u8,
    lease_ttl_sec: i64 = 30,
    max_concurrency: usize = 8,
    bucket_cfg: scheduler.BucketConfig = .{},
    policy: planner.BlastRadiusPolicy = .{},
    /// Stripe-style idempotency key + SHA-256 request fingerprint.
    idempotency_key: ?[]const u8 = null,
    idempotency_fingerprint: ?[]const u8 = null,
    idempotency_ttl_sec: i64 = 86400,
    /// Cloudflare-style staged rollout waves & canary circuit breaker.
    rollout: resilience.RolloutConfig = .{},
    /// Netflix Chaos Monkey fault injection & exponential-backoff retry engine.
    chaos: resilience.ChaosConfig = .{},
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
    replayed: bool = false,
    waves_completed: usize = 0,
    waves_total: usize = 0,
    chaos: resilience.ChaosStats = .{},

    pub fn toJson(self: ApplySummary, alloc: Allocator) ![]u8 {
        return try std.fmt.allocPrint(
            alloc,
            "{{\"reconciled\":{d},\"created\":{d},\"updated\":{d},\"replaced\":{d},\"deleted\":{d},\"noop\":{d},\"fencing_token\":{d},\"waves_completed\":{d},\"waves_total\":{d}}}",
            .{
                self.reconciled,
                self.created,
                self.updated,
                self.replaced,
                self.deleted,
                self.noop,
                self.fencing_token,
                self.waves_completed,
                self.waves_total,
            },
        );
    }

    pub fn fromJson(alloc: Allocator, raw: []const u8) ApplySummary {
        var out = ApplySummary{ .replayed = true };
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const parsed = std.json.parseFromSlice(std.json.Value, arena.allocator(), raw, .{}) catch return out;
        if (parsed.value != .object) return out;
        const o = parsed.value.object;
        if (o.get("reconciled")) |v| if (v == .integer and v.integer >= 0) {
            out.reconciled = @intCast(v.integer);
        };
        if (o.get("created")) |v| if (v == .integer and v.integer >= 0) {
            out.created = @intCast(v.integer);
        };
        if (o.get("updated")) |v| if (v == .integer and v.integer >= 0) {
            out.updated = @intCast(v.integer);
        };
        if (o.get("replaced")) |v| if (v == .integer and v.integer >= 0) {
            out.replaced = @intCast(v.integer);
        };
        if (o.get("deleted")) |v| if (v == .integer and v.integer >= 0) {
            out.deleted = @intCast(v.integer);
        };
        if (o.get("noop")) |v| if (v == .integer and v.integer >= 0) {
            out.noop = @intCast(v.integer);
        };
        if (o.get("fencing_token")) |v| if (v == .integer) {
            out.fencing_token = v.integer;
        };
        if (o.get("waves_completed")) |v| if (v == .integer and v.integer >= 0) {
            out.waves_completed = @intCast(v.integer);
        };
        if (o.get("waves_total")) |v| if (v == .integer and v.integer >= 0) {
            out.waves_total = @intCast(v.integer);
        };
        return out;
    }
};

/// Process-wide graceful shutdown flag set by SIGINT/SIGTERM handlers in `main.zig`.
/// Workers check this before starting new waves or cloud mutations so in-flight commits
/// finish and subgraph leases are released cleanly.
pub var shutdown_requested: std.atomic.Value(bool) = .init(false);

pub fn nowUnixSeconds(io: Io) i64 {
    return @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, 1_000_000_000));
}

const IdempotencyRenewCtx = struct {
    key: []const u8,
    run_id: []const u8,
    ttl_sec: i64,
};

/// Crash-Safe Step 4 (Startup Reconciliation):
/// Finds any node stuck in `IN_FLIGHT` or `RECONCILE_NEEDED` whose lease has expired,
/// acquires a short per-node lease to fence out concurrent runners, invokes `resource.read`,
/// adopts the real cloud state into `nodes`, and marks incomplete WAL intents complete.
/// Continues reconciling remaining stuck nodes even if one node fails, returning the first error.
pub fn reconcileInFlight(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
) !usize {
    return reconcileInFlightInternal(alloc, io, store, providers, null);
}

fn reconcileInFlightInternal(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
    idem_renew: ?IdempotencyRenewCtx,
) !usize {
    const now = nowUnixSeconds(io);
    const stuck = try store.listExpiredInFlight(alloc, now);
    defer {
        for (stuck) |*s| s.deinit(alloc);
        alloc.free(stuck);
    }

    var reconciled: usize = 0;
    var first_err: ?anyerror = null;

    for (stuck, 0..) |rec, idx| {
        if (shutdown_requested.load(.acquire)) {
            first_err = first_err orelse error.Interrupted;
            break;
        }
        // Keep the caller's IN_PROGRESS idempotency key alive during long startup reconciliations
        // before HeartbeatCtx is spawned.
        if (idem_renew) |rc| {
            store.renewIdempotencyKey(rc.key, rc.run_id, nowUnixSeconds(io), rc.ttl_sec) catch |err| {
                first_err = first_err orelse err;
                break;
            };
        }

        const rec_run_id = try std.fmt.allocPrint(alloc, "reconcile-{d}-{d}", .{ now, idx });
        defer alloc.free(rec_run_id);

        const seed = [_][]const u8{rec.node.node_id};
        var lease = store.acquireSubgraphLease(alloc, &seed, rec_run_id, nowUnixSeconds(io), 30) catch |err| {
            // Another active runner owns this node/subgraph; skip cleanly without clobbering it.
            if (err == error.SubgraphLocked) continue;
            first_err = first_err orelse err;
            continue;
        };
        defer lease.deinit(alloc);
        defer store.releaseLease(rec_run_id) catch {};

        reconcileSingleNode(alloc, io, store, providers, rec, rec_run_id) catch |err| {
            first_err = first_err orelse err;
            continue;
        };
        reconciled += 1;
    }

    if (first_err) |err| return err;
    return reconciled;
}

fn reconcileSingleNode(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
    rec: gs.InFlightRecord,
    rec_run_id: []const u8,
) !void {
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
        rec_run_id,
        rres.new_state_json,
        rres.private_b64 orelse rec.node.private_state_blob,
        rres.new_identity_json orelse rec.node.identity_json,
        .CLEAN,
        nowUnixSeconds(io),
    );
}

/// Replaces any `{"$unknown": true}` object with JSON `null` and hydrates `id` from
/// known natural-key planned identifiers (or `arn` fallback) when `id` is null, enabling
/// real provider `ReadResource` lookup after a crash between `resource.apply` and DB commit.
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
            var hydrated = false;
            if (naturalIdAttrForType(type_name)) |nat_attr| {
                if (cleaned.object.get(nat_attr)) |nv| {
                    if (nv == .string and nv.string.len > 0) {
                        try cleaned.object.put(a, "id", nv);
                        hydrated = true;
                    }
                }
            }
            if (!hydrated) {
                if (cleaned.object.get("arn")) |av| {
                    if (av == .string and av.string.len > 0) {
                        try cleaned.object.put(a, "id", av);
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
    if (std.mem.eql(u8, type_name, "aws_iam_group")) return "name";
    if (std.mem.eql(u8, type_name, "aws_iam_policy")) return "arn";
    if (std.mem.eql(u8, type_name, "aws_dynamodb_table")) return "name";
    if (std.mem.eql(u8, type_name, "aws_cloudwatch_log_group")) return "name";
    if (std.mem.eql(u8, type_name, "aws_ssm_parameter")) return "name";
    if (std.mem.eql(u8, type_name, "aws_lambda_function")) return "function_name";
    if (std.mem.eql(u8, type_name, "aws_ecr_repository")) return "name";
    if (std.mem.eql(u8, type_name, "aws_kinesis_stream")) return "name";
    if (std.mem.eql(u8, type_name, "aws_sqs_queue")) return "url";
    if (std.mem.eql(u8, type_name, "aws_sns_topic")) return "arn";
    if (std.mem.eql(u8, type_name, "aws_secretsmanager_secret")) return "arn";
    if (std.mem.eql(u8, type_name, "aws_ecs_cluster")) return "arn";
    if (std.mem.eql(u8, type_name, "aws_sfn_state_machine")) return "arn";
    if (std.mem.eql(u8, type_name, "google_storage_bucket")) return "name";
    if (std.mem.eql(u8, type_name, "google_project")) return "project_id";
    if (std.mem.eql(u8, type_name, "github_repository")) return "name";
    if (std.mem.eql(u8, type_name, "azurerm_resource_group")) return "name";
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

pub const HeartbeatCtx = struct {
    io: Io,
    store: gs.GraphStore,
    run_id: []const u8,
    fencing_token: i64,
    ttl_sec: i64,
    idempotency_key: ?[]const u8 = null,
    stop: std.atomic.Value(bool) = .init(false),
    /// Set atomically if lease or idempotency renewal fails so workers abort immediately
    /// instead of issuing split-brain cloud mutations after lease loss.
    lease_lost: std.atomic.Value(bool) = .init(false),

    pub fn run(self: *HeartbeatCtx) void {
        const interval_sec: i64 = @max(@divTrunc(self.ttl_sec, 3), 1);
        const sleep_chunk_ns: i96 = 100_000_000; // 100ms polling for fast shutdown
        const chunks_per_beat: usize = @intCast(interval_sec * 10);

        while (!self.stop.load(.acquire)) {
            for (0..chunks_per_beat) |_| {
                if (self.stop.load(.acquire)) return;
                Io.sleep(self.io, Io.Duration.fromNanoseconds(sleep_chunk_ns), .awake) catch {};
            }
            if (self.stop.load(.acquire)) return;
            const now = nowUnixSeconds(self.io);
            self.store.renewLease(self.run_id, self.fencing_token, now, self.ttl_sec) catch {
                self.lease_lost.store(true, .release);
                return;
            };
            if (self.idempotency_key) |ikey| {
                self.store.renewIdempotencyKey(ikey, self.run_id, now, self.ttl_sec) catch {
                    self.lease_lost.store(true, .release);
                    return;
                };
            }
        }
    }
};

fn sealNoopCandidates(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    noop_candidates: []const *const planner.PlannedNode,
    noop_candidate_ids: []const []const u8,
) !void {
    if (noop_candidate_ids.len == 0) return;
    const stored_nodes = try store.getNodesByIds(alloc, noop_candidate_ids);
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

    for (noop_candidates) |item| {
        const target_live = if (item.kind == .data) item.planned_state_json.? else item.prior_state_json.?;
        const needs_seal = if (stored_by_id.get(item.node_id)) |st| blk: {
            const pv_diff = if (item.provider_version) |dv|
                if (st.provider_version) |pv| !std.mem.eql(u8, pv, dv) else true
            else
                false;
            break :blk st.status != .IN_FLIGHT and
                (item.imported or
                    st.desired_config_json == null or
                    !std.mem.eql(u8, st.desired_config_json.?, item.raw_config_json.?) or
                    st.live_state_json == null or
                    !std.mem.eql(u8, st.live_state_json.?, target_live) or
                    pv_diff or
                    st.status != .CLEAN);
        } else (item.kind == .data or item.imported);
        if (needs_seal) {
            try noop_to_seal.append(alloc, .{
                .node_id = item.node_id,
                .account_id = item.account_id,
                .region = item.region,
                .provider_key = item.provider_key,
                .provider_version = item.provider_version,
                .type_name = item.type_name,
                .schema_version = item.schema_version,
                .desired_config_json = item.raw_config_json,
                .live_state_json = target_live,
                .private_state_blob = item.planned_private_b64,
                .identity_json = item.planned_identity_json,
                .status = .CLEAN,
                .last_observed_at = seal_now,
            });
        }
    }
    if (noop_to_seal.items.len > 0) {
        try store.upsertNodesBatch(noop_to_seal.items);
    }
}

/// Verifies inside the leased critical section that no mutating node or transitive upstream
/// dependency changed in `GraphStore` between `planGraph` and `acquireSubgraphLease`.
/// Returns `error.StalePlanConflict` if another runner applied, reconciled, imported, or
/// observed drift on any checked node after the plan was computed.
fn verifyPlanStatePostLease(
    alloc: Allocator,
    store: gs.GraphStore,
    graph_ir: *const ir_mod.GraphIR,
    plan: *const planner.GraphPlan,
    mutating_ids: []const []const u8,
) !void {
    if (mutating_ids.len == 0) return;

    var plan_by_id: std.StringHashMapUnmanaged(*const planner.PlannedNode) = .{};
    defer plan_by_id.deinit(alloc);
    for (plan.items) |*item| {
        try plan_by_id.put(alloc, item.node_id, item);
    }

    // Build reverse dependency adjacency list (to_node_id -> upstream from_node_ids).
    var upstream_adj: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{};
    defer {
        var it = upstream_adj.valueIterator();
        while (it.next()) |list| list.deinit(alloc);
        upstream_adj.deinit(alloc);
    }
    for (graph_ir.edges) |e| {
        const gop = try upstream_adj.getOrPut(alloc, e.to_node_id);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(alloc, e.from_node_id);
    }

    var visited: std.StringHashMapUnmanaged(void) = .{};
    defer visited.deinit(alloc);
    var queue: std.ArrayList([]const u8) = .empty;
    defer queue.deinit(alloc);
    var check_ids: std.ArrayList([]const u8) = .empty;
    defer check_ids.deinit(alloc);

    for (mutating_ids) |mid| {
        const gop = try visited.getOrPut(alloc, mid);
        if (!gop.found_existing) try queue.append(alloc, mid);
    }

    var qi: usize = 0;
    while (qi < queue.items.len) : (qi += 1) {
        const nid = queue.items[qi];
        if (plan_by_id.get(nid)) |pitem| {
            if (pitem.expected_state_hash != null) {
                try check_ids.append(alloc, nid);
            }
        }
        if (upstream_adj.get(nid)) |deps| {
            for (deps.items) |dep| {
                const gop = try visited.getOrPut(alloc, dep);
                if (!gop.found_existing) try queue.append(alloc, dep);
            }
        }
    }

    if (check_ids.items.len == 0) return;

    const current_nodes = try store.getNodesByIds(alloc, check_ids.items);
    defer {
        for (current_nodes) |*n| n.deinit(alloc);
        alloc.free(current_nodes);
    }
    var current_by_id: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer current_by_id.deinit(alloc);
    for (current_nodes) |*n| try current_by_id.put(alloc, n.node_id, n);

    for (check_ids.items) |nid| {
        const expected = plan_by_id.get(nid).?.expected_state_hash.?;
        const cur = current_by_id.get(nid);
        if (cur != null and cur.?.status == .IN_FLIGHT) {
            return error.StalePlanConflict;
        }
        const actual = planner.computeNodeStateHash(cur);
        if (!std.mem.eql(u8, &actual, &expected)) {
            return error.StalePlanConflict;
        }
    }
}

/// Executes a GraphPlan using:
/// 1. Stripe idempotency key verification / cached replay (short IN_PROGRESS lease TTL + heartbeated renewal)
/// 2. Automatic fenced startup reconciliation of expired `IN_FLIGHT` / `RECONCILE_NEEDED` nodes
/// 3. Policy guardrail verification (including Cloudflare shrinking-graph delete-ratio guardrail)
/// 4. Atomic subgraph lease acquisition + post-lease TOCTOU state verification + TTL heartbeat
/// 5. DAG-aware Cloudflare staged rollout waves & canary circuit breaker
/// 6. Parallel DAG wave execution via AdaptiveScheduler with Netflix Chaos Monkey fault injection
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
    if (shutdown_requested.load(.acquire)) return error.Interrupted;
    const run_started_at = nowUnixSeconds(io);

    // 1. Stripe Idempotency Key Gate:
    //    - Rejects mismatched fingerprint with IdempotencyKeyConflict (422)
    //    - Rejects concurrent in-flight duplicate with IdempotencyKeyInProgress (409)
    //    - Returns cached ApplySummary immediately on COMPLETED replay (0 AWS calls!)
    //    - Uses short `opts.lease_ttl_sec` while IN_PROGRESS (heartbeated) so SIGKILL/OOM
    //      never locks retries out for 24h; expands to `opts.idempotency_ttl_sec` on COMPLETED.
    var idem_acquired = false;
    const in_progress_ttl = @max(opts.lease_ttl_sec, 2);
    if (opts.idempotency_key) |ikey| {
        var fp_buf: [64]u8 = undefined;
        const fp: []const u8 = if (opts.idempotency_fingerprint) |explicit_fp|
            explicit_fp
        else blk: {
            fp_buf = try plan.computeDigestHex(alloc);
            break :blk &fp_buf;
        };
        var begin_res = try store.beginIdempotencyKey(
            alloc,
            ikey,
            fp,
            opts.run_id,
            run_started_at,
            in_progress_ttl,
        );
        defer begin_res.deinit(alloc);
        switch (begin_res) {
            .replayed => |cached_json| {
                return ApplySummary.fromJson(alloc, cached_json);
            },
            .acquired => {
                idem_acquired = true;
            },
        }
    }
    errdefer if (idem_acquired) {
        if (opts.idempotency_key) |ikey| {
            store.completeIdempotencyKey(ikey, opts.run_id, "FAILED", "FAILED", null, nowUnixSeconds(io), 0) catch {};
        }
    };

    try plan.enforcePolicy(opts.policy);

    var summary = ApplySummary{};
    const idem_renew_ctx: ?IdempotencyRenewCtx = if (idem_acquired)
        .{ .key = opts.idempotency_key.?, .run_id = opts.run_id, .ttl_sec = in_progress_ttl }
    else
        null;
    summary.reconciled = try reconcileInFlightInternal(alloc, io, store, providers, idem_renew_ctx);
    if (idem_renew_ctx) |rc| {
        try store.renewIdempotencyKey(rc.key, rc.run_id, nowUnixSeconds(io), rc.ttl_sec);
    }

    // Count noops, collect mutating nodes, and seal baseline desired_config_json for verified
    // NOOP nodes (e.g., freshly imported from .tfstate) so subsequent plans hit the local fast path.
    var mutating_map: std.StringHashMapUnmanaged(*const planner.PlannedNode) = .{};
    defer mutating_map.deinit(alloc);
    var mutating_ids: std.ArrayList([]const u8) = .empty;
    defer mutating_ids.deinit(alloc);

    var noop_candidates: std.ArrayList(*const planner.PlannedNode) = .empty;
    defer noop_candidates.deinit(alloc);
    var noop_candidate_ids: std.ArrayList([]const u8) = .empty;
    defer noop_candidate_ids.deinit(alloc);

    for (plan.items) |*item| {
        if (item.action.isMutation() or item.deferred_data) {
            try mutating_map.put(alloc, item.node_id, item);
            try mutating_ids.append(alloc, item.node_id);
        } else if (item.kind == .resource) {
            summary.noop += 1;
            if (item.action == .NOOP and item.raw_config_json != null and item.prior_state_json != null) {
                try noop_candidates.append(alloc, item);
                try noop_candidate_ids.append(alloc, item.node_id);
            }
        } else if (item.kind == .data and item.raw_config_json != null and item.planned_state_json != null) {
            try noop_candidates.append(alloc, item);
            try noop_candidate_ids.append(alloc, item.node_id);
        }
    }

    if (mutating_ids.items.len == 0) {
        try sealNoopCandidates(alloc, io, store, noop_candidates.items, noop_candidate_ids.items);
        if (idem_acquired) {
            if (opts.idempotency_key) |ikey| {
                const sjson = try summary.toJson(alloc);
                defer alloc.free(sjson);
                try store.completeIdempotencyKey(ikey, opts.run_id, "COMPLETED", "COMPLETED", sjson, nowUnixSeconds(io), opts.idempotency_ttl_sec);
            }
        }
        return summary;
    }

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

    // Optimistic concurrency / TOCTOU guard inside the exclusive leased critical section:
    // Re-read every mutating node and its transitive upstream dependencies from GraphStore and
    // verify none changed since `planGraph` ran (catching concurrent applies, observer drift,
    // reconciliations, or imports that raced between `planGraph` and `acquireSubgraphLease`).
    try verifyPlanStatePostLease(alloc, store, graph_ir, plan, mutating_ids.items);

    // Seal baseline desired_config_json / live_state_json for verified NOOP and data nodes
    // only after lease acquisition and post-lease conflict verification succeed.
    try sealNoopCandidates(alloc, io, store, noop_candidates.items, noop_candidate_ids.items);

    summary.fencing_token = lease.fencing_token;

    // Start lease + idempotency heartbeat thread (fail-closed on renewal error).
    var hb = HeartbeatCtx{
        .io = io,
        .store = store,
        .run_id = opts.run_id,
        .fencing_token = lease.fencing_token,
        .ttl_sec = opts.lease_ttl_sec,
        .idempotency_key = if (idem_acquired) opts.idempotency_key else null,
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

    // Track opened ephemeral resources in-memory during apply and always close them on exit.
    var open_ephemerals: std.ArrayList(hcl_runtime.OpenEphemeralHandle) = .empty;
    defer hcl_runtime.closeEphemerals(alloc, &open_ephemerals, providers.client);

    for (plan.items) |item| {
        if (item.kind == .data and item.planned_state_json != null) {
            try live_states.put(alloc, item.node_id, try alloc.dupe(u8, item.planned_state_json.?));
        } else if (item.action == .NOOP and item.prior_state_json != null) {
            try live_states.put(alloc, item.node_id, try alloc.dupe(u8, item.prior_state_json.?));
        } else if (item.kind == .ephemeral) {
            const raw_ecfg = item.raw_config_json orelse "{}";
            const rcfg = try hcl_runtime.resolveConfigFull(alloc, raw_ecfg, &live_states, providers);
            defer alloc.free(rcfg);
            if (!ir_mod.containsUnknown(alloc, rcfg)) {
                _ = try providers.ensureOpen(item.provider_key);
                var eres = try providers.client.ephemeralOpen(.{
                    .provider_key = item.provider_key,
                    .type_name = item.type_name,
                    .config_json = rcfg,
                });
                defer eres.deinit();
                if (eres.has_error_diag) return error.ProviderDiagnosticError;
                try open_ephemerals.append(alloc, .{
                    .provider_key = try alloc.dupe(u8, item.provider_key),
                    .type_name = try alloc.dupe(u8, item.type_name),
                    .private_b64 = if (eres.private_b64) |pb| try alloc.dupe(u8, pb) else null,
                });
                try live_states.put(alloc, item.node_id, try alloc.dupe(u8, eres.result_json));
            }
        }
    }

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
    var fwd_edges: std.ArrayList(dag.Edge) = .empty;
    defer fwd_edges.deinit(alloc);
    for (graph_ir.edges) |e| {
        try fwd_edges.append(alloc, .{ .from = e.from_node_id, .to = e.to_node_id });
    }

    // Partition mutations into DAG-aware Cloudflare staged rollout waves (or a single wave for .all).
    const rollout_waves = try resilience.buildRolloutWaves(alloc, plan, fwd_edges.items, rev_edges.items, opts.rollout);
    defer {
        for (rollout_waves) |*w| w.deinit(alloc);
        alloc.free(rollout_waves);
    }
    summary.waves_total = rollout_waves.len;

    var sched = scheduler.AdaptiveScheduler.init(alloc, io, opts.bucket_cfg, opts.max_concurrency);
    defer sched.deinit();

    var chaos_monkey = resilience.ChaosMonkey.init(io, opts.chaos);

    const ExecCtx = struct {
        alloc: Allocator,
        io: Io,
        store: gs.GraphStore,
        providers: *planner.ProviderManager,
        graph_ir: *const ir_mod.GraphIR,
        opts: ApplyOptions,
        chaos: *resilience.ChaosMonkey,
        lease_lost: *std.atomic.Value(bool),
        fencing_token: i64,
        live_mu: *Io.Mutex,
        live_states: *std.StringHashMapUnmanaged([]const u8),
        mutating_map: *const std.StringHashMapUnmanaged(*const planner.PlannedNode),
        intent_seq: std.atomic.Value(u64) = .init(1),
        created: std.atomic.Value(usize) = .init(0),
        updated: std.atomic.Value(usize) = .init(0),
        replaced: std.atomic.Value(usize) = .init(0),
        deleted: std.atomic.Value(usize) = .init(0),
        failed_ops: std.atomic.Value(usize) = .init(0),

        fn checkActive(self: *const @This()) !void {
            if (self.lease_lost.load(.acquire)) return error.LeaseLost;
            if (shutdown_requested.load(.acquire)) return error.Interrupted;
        }

        /// Executes `resource.apply` with exponential-backoff retry ONLY for pre-send transient faults
        /// (e.g. Chaos Monkey pre-send fault injection). Never blindly retries after sending a mutation
        /// over the wire (ShimClosed / RpcTimeout), leaving the node IN_FLIGHT for safe WAL reconciliation.
        fn resourceApplyWithRetry(
            self: *@This(),
            req: shim_mod.ResourceApplyParams,
        ) !shim_mod.ResourceApplyResult {
            var attempt: u8 = 0;
            while (true) : (attempt += 1) {
                try self.checkActive();
                self.chaos.maybeInjectLatency();
                if (self.chaos.shouldInjectRpcFailure()) {
                    if (attempt < self.opts.chaos.max_retries) {
                        self.chaos.backoffSleep(attempt);
                        continue;
                    }
                    return error.ChaosInjectedRpcFailure;
                }
                return try self.providers.client.resourceApply(req);
            }
        }

        /// Phase 1 worker: destroys pure DELETE nodes and old cloud instances of REPLACE nodes
        /// in reverse topological order so dependents are always deleted before dependencies.
        fn destroyPhaseNode(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            errdefer _ = self.failed_ops.fetchAdd(1, .monotonic);
            try self.checkActive();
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

            try self.checkActive();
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

            var del_res = try self.resourceApplyWithRetry(.{
                .provider_key = pn.provider_key,
                .type_name = pn.type_name,
                .prior_state_json = pn.prior_state_json,
                .planned_state_json = null,
                .config_json = null,
                .planned_private_b64 = del_priv,
                .planned_identity_json = del_id,
            });
            defer del_res.deinit();
            if (del_res.has_error_diag) {
                if (del_res.new_state_json != null) {
                    self.store.reconcileNodeState(
                        pn.node_id,
                        intent_id,
                        self.opts.run_id,
                        del_res.new_state_json,
                        del_res.private_b64 orelse del_priv,
                        del_res.new_identity_json orelse del_id,
                        .RECONCILE_NEEDED,
                        nowUnixSeconds(self.io),
                    ) catch {};
                }
                return error.ProviderDiagnosticError;
            }

            if (self.opts.on_before_commit) |hook| {
                try hook(pn.node_id, self.fencing_token, self.opts.hook_ctx);
            }
            if (self.chaos.shouldInjectCrash()) return error.ChaosInjectedCrash;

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
                pn.provider_version,
                nowUnixSeconds(self.io),
            );

            {
                self.live_mu.lockUncancelable(self.io);
                defer self.live_mu.unlock(self.io);
                if (self.live_states.fetchRemove(pn.node_id)) |old| {
                    self.alloc.free(old.value);
                }
            }

            if (pn.action == .DELETE) {
                _ = self.deleted.fetchAdd(1, .monotonic);
            }
        }

        /// Phase 3 worker (for `lifecycle.create_before_destroy` REPLACE nodes): destroys the OLD
        /// cloud instance AFTER the replacement instance has already been created and committed.
        /// Records a WAL intent before calling `resource.apply(DELETE)` and completes it on success
        /// so a crash mid-cleanup leaves an auditable incomplete DELETE intent rather than a silent orphan.
        fn destroyPostReplaceNode(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            errdefer _ = self.failed_ops.fetchAdd(1, .monotonic);
            try self.checkActive();
            const pn = self.mutating_map.get(task.id).?;
            if (pn.prior_state_json == null) return;

            _ = try self.providers.ensureOpen(pn.provider_key);

            const seq = self.intent_seq.fetchAdd(1, .monotonic);
            const intent_id = try std.fmt.allocPrint(self.alloc, "{s}-cbd-del-{d}", .{ self.opts.run_id, seq });
            defer self.alloc.free(intent_id);
            const started_at = nowUnixSeconds(self.io);
            try self.store.upsertWalIntentsBatch(&.{.{
                .intent_id = intent_id,
                .run_id = self.opts.run_id,
                .node_id = pn.node_id,
                .operation = .DELETE,
                .planned_state_json = pn.prior_state_json,
                .started_at = started_at,
                .completed_at = null,
            }});

            var ares = try self.resourceApplyWithRetry(.{
                .provider_key = pn.provider_key,
                .type_name = pn.type_name,
                .prior_state_json = pn.prior_state_json,
                .planned_state_json = null,
                .config_json = null,
                .planned_private_b64 = pn.planned_private_b64,
                .planned_identity_json = pn.planned_identity_json,
            });
            defer ares.deinit();
            if (ares.has_error_diag) return error.ProviderDiagnosticError;

            try self.store.upsertWalIntentsBatch(&.{.{
                .intent_id = intent_id,
                .run_id = self.opts.run_id,
                .node_id = pn.node_id,
                .operation = .DELETE,
                .planned_state_json = pn.prior_state_json,
                .started_at = started_at,
                .completed_at = nowUnixSeconds(self.io),
            }});
        }

        /// Phase 2 worker: executes CREATE, UPDATE, FORGET, and the fresh recreate-half of REPLACE nodes
        /// in forward topological order.
        fn executeNode(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            errdefer _ = self.failed_ops.fetchAdd(1, .monotonic);
            try self.checkActive();
            const pn = self.mutating_map.get(task.id).?;

            // `removed { lifecycle { destroy = false } }`: forget node from GraphStore with zero cloud calls.
            if (pn.action == .FORGET) {
                try self.store.forgetNode(pn.node_id);
                return;
            }

            _ = try self.providers.ensureOpen(pn.provider_key);

            // Deferred data source read (resolved against real live states produced by earlier waves).
            if (pn.kind == .data) {
                var resolved_data_cfg: []const u8 = undefined;
                if (pn.raw_config_json) |raw_cfg| {
                    self.live_mu.lockUncancelable(self.io);
                    defer self.live_mu.unlock(self.io);
                    resolved_data_cfg = try hcl_runtime.resolveConfigFull(self.alloc, raw_cfg, self.live_states, self.providers);
                } else {
                    resolved_data_cfg = try self.alloc.dupe(u8, pn.resolved_config_json orelse "{}");
                }
                defer self.alloc.free(resolved_data_cfg);

                var dres = try self.providers.client.dataRead(.{
                    .provider_key = pn.provider_key,
                    .type_name = pn.type_name,
                    .config_json = resolved_data_cfg,
                });
                defer dres.deinit();
                if (dres.has_error_diag) return error.ProviderDiagnosticError;

                try self.store.upsertNode(.{
                    .node_id = pn.node_id,
                    .account_id = pn.account_id,
                    .region = pn.region,
                    .provider_key = pn.provider_key,
                    .provider_version = pn.provider_version,
                    .type_name = pn.type_name,
                    .schema_version = pn.schema_version,
                    .desired_config_json = pn.raw_config_json,
                    .live_state_json = dres.state_json,
                    .status = .CLEAN,
                    .last_observed_at = nowUnixSeconds(self.io),
                });

                self.live_mu.lockUncancelable(self.io);
                defer self.live_mu.unlock(self.io);
                if (self.live_states.fetchRemove(pn.node_id)) |old| self.alloc.free(old.value);
                try self.live_states.put(self.alloc, pn.node_id, try self.alloc.dupe(u8, dres.state_json));
                return;
            }

            const seq = self.intent_seq.fetchAdd(1, .monotonic);
            const intent_id = try std.fmt.allocPrint(self.alloc, "{s}-{d}", .{ self.opts.run_id, seq });
            defer self.alloc.free(intent_id);

            const wal_op: gs.WalOperation = switch (pn.action) {
                .CREATE => .CREATE,
                .UPDATE, .REPLACE => .UPDATE,
                .DELETE => .DELETE,
                else => return,
            };

            const ir_spec = self.graph_ir.findNode(pn.node_id);

            // Re-resolve config references & deferred `$hcl_expr` against real live upstream states.
            var resolved_cfg: ?[]const u8 = null;
            defer if (resolved_cfg) |s| self.alloc.free(s);

            if (pn.action != .DELETE) {
                if (pn.raw_config_json) |raw_cfg| {
                    const base = blk: {
                        self.live_mu.lockUncancelable(self.io);
                        defer self.live_mu.unlock(self.io);
                        break :blk try hcl_runtime.resolveConfigFull(self.alloc, raw_cfg, self.live_states, self.providers);
                    };
                    defer self.alloc.free(base);
                    if (pn.action != .REPLACE and pn.prior_state_json != null and ir_spec != null and ir_spec.?.lifecycle.ignore_changes.len > 0) {
                        resolved_cfg = try ir_mod.applyIgnoreChanges(self.alloc, base, pn.prior_state_json.?, ir_spec.?.lifecycle.ignore_changes);
                    } else {
                        resolved_cfg = try self.alloc.dupe(u8, base);
                    }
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
            try self.checkActive();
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
            var ares = try self.resourceApplyWithRetry(.{
                .provider_key = pn.provider_key,
                .type_name = pn.type_name,
                .prior_state_json = if (pn.action == .REPLACE) null else pn.prior_state_json,
                .planned_state_json = planned_state,
                .config_json = resolved_cfg,
                .planned_private_b64 = planned_priv,
                .planned_identity_json = planned_id,
            });
            defer ares.deinit();
            if (ares.has_error_diag) {
                if (ares.new_state_json != null) {
                    self.store.reconcileNodeState(
                        pn.node_id,
                        intent_id,
                        self.opts.run_id,
                        ares.new_state_json,
                        ares.private_b64 orelse planned_priv,
                        ares.new_identity_json orelse planned_id,
                        .RECONCILE_NEEDED,
                        nowUnixSeconds(self.io),
                    ) catch {};
                }
                return error.ProviderDiagnosticError;
            }

            if (self.opts.on_before_commit) |hook| {
                try hook(pn.node_id, self.fencing_token, self.opts.hook_ctx);
            }
            if (self.chaos.shouldInjectCrash()) return error.ChaosInjectedCrash;
            if (self.opts.chaos_kill_after_apply) {
                if (@import("builtin").os.tag == .linux) {
                    const pid = std.os.linux.getpid();
                    _ = std.posix.system.kill(pid, .KILL);
                }
            }

            // STEP 3 (Fenced Commit): Atomically persist applied config + live state + private + identity + provider_version + CLEAN + complete WAL.
            try self.store.commitApplyIntent(
                intent_id,
                pn.node_id,
                self.fencing_token,
                if (pn.action == .DELETE) null else pn.raw_config_json,
                ares.new_state_json,
                ares.private_b64,
                ares.new_identity_json,
                schema_ver,
                pn.provider_version,
                nowUnixSeconds(self.io),
            );

            // Publish newly created/updated live state for downstream waves.
            if (ares.new_state_json) |ns| {
                const dup_ns = try self.alloc.dupe(u8, ns);
                errdefer self.alloc.free(dup_ns);
                self.live_mu.lockUncancelable(self.io);
                defer self.live_mu.unlock(self.io);
                if (self.live_states.fetchRemove(pn.node_id)) |old| {
                    self.alloc.free(old.value);
                }
                try self.live_states.put(self.alloc, pn.node_id, dup_ns);
            }

            // Evaluate `lifecycle.postconditions` against the committed post-apply live state.
            if (ir_spec) |sp| {
                if (sp.lifecycle.postconditions.len > 0 and ares.new_state_json != null) {
                    self.live_mu.lockUncancelable(self.io);
                    defer self.live_mu.unlock(self.io);
                    for (sp.lifecycle.postconditions) |cond| {
                        if (try hcl_runtime.evalCondition(self.alloc, cond, self.live_states, ares.new_state_json, self.providers) == .failed) {
                            std.log.warn("post-apply postcondition failed on {s}: {s}", .{ pn.node_id, cond.error_message });
                            return error.PostconditionFailed;
                        }
                    }
                }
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
        .graph_ir = graph_ir,
        .opts = opts,
        .chaos = &chaos_monkey,
        .lease_lost = &hb.lease_lost,
        .fencing_token = lease.fencing_token,
        .live_mu = &live_mu,
        .live_states = &live_states,
        .mutating_map = &mutating_map,
    };

    // Execute staged rollout waves in order; trip circuit breaker immediately on wave failure!
    var first_err: ?anyerror = null;
    var halted_by_breaker = false;

    for (rollout_waves, 0..) |rw, rw_idx| {
        if (hb.lease_lost.load(.acquire)) {
            first_err = error.LeaseLost;
            break;
        }
        if (shutdown_requested.load(.acquire)) {
            first_err = error.Interrupted;
            break;
        }

        var pre_destroy_ids: std.ArrayList([]const u8) = .empty;
        defer pre_destroy_ids.deinit(alloc);
        var forward_ids: std.ArrayList([]const u8) = .empty;
        defer forward_ids.deinit(alloc);
        var post_destroy_ids: std.ArrayList([]const u8) = .empty;
        defer post_destroy_ids.deinit(alloc);

        for (rw.node_ids) |nid| {
            const pn = mutating_map.get(nid).?;
            if (pn.action == .DELETE) {
                try pre_destroy_ids.append(alloc, nid);
            } else if (pn.action == .REPLACE) {
                if (pn.prior_state_json != null) {
                    if (pn.create_before_destroy) {
                        try post_destroy_ids.append(alloc, nid);
                    } else {
                        try pre_destroy_ids.append(alloc, nid);
                    }
                }
                try forward_ids.append(alloc, nid);
            } else {
                try forward_ids.append(alloc, nid);
            }
        }

        const before_failed = exec_ctx.failed_ops.load(.acquire);
        var wave_err: ?anyerror = null;

        // Phase 1: reverse DAG destroy within this rollout wave
        if (pre_destroy_ids.items.len > 0) {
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
                sched.runBatch(tasks, ExecCtx.destroyPhaseNode) catch |err| {
                    wave_err = err;
                    break;
                };
            }
        }

        // Phase 2: forward DAG apply within this rollout wave
        if (wave_err == null and forward_ids.items.len > 0) {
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
                sched.runBatch(tasks, ExecCtx.executeNode) catch |err| {
                    wave_err = err;
                    break;
                };
            }
        }

        // Phase 3: post-create destroy for `lifecycle.create_before_destroy` REPLACE nodes
        if (wave_err == null and post_destroy_ids.items.len > 0) {
            const cbd_waves = try dag.computeWaves(alloc, post_destroy_ids.items, rev_edges.items);
            defer {
                for (cbd_waves) |w| alloc.free(w);
                alloc.free(cbd_waves);
            }
            for (cbd_waves) |wave| {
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
                sched.runBatch(tasks, ExecCtx.destroyPostReplaceNode) catch |err| {
                    wave_err = err;
                    break;
                };
            }
        }

        const wave_failures = exec_ctx.failed_ops.load(.acquire) - before_failed;
        const fatal_err = if (wave_err) |e| (e == error.LeaseLost or e == error.Interrupted) else false;
        const breaker_exceeded = wave_failures > opts.rollout.max_wave_failures or
            (wave_err != null and opts.rollout.max_wave_failures == 0);
        if (fatal_err or breaker_exceeded) {
            first_err = wave_err orelse error.CircuitBreakerTripped;
            if (!fatal_err and opts.rollout.mode != .all and opts.rollout.halt_on_failure and rw_idx + 1 < rollout_waves.len) {
                halted_by_breaker = true;
            }
            break;
        }
        if (wave_err != null and first_err == null) {
            first_err = wave_err;
        }
        summary.waves_completed += 1;
    }

    summary.created = exec_ctx.created.load(.acquire);
    summary.updated = exec_ctx.updated.load(.acquire);
    summary.replaced = exec_ctx.replaced.load(.acquire);
    summary.deleted = exec_ctx.deleted.load(.acquire);
    summary.chaos = chaos_monkey.stats();

    if (halted_by_breaker) return error.CircuitBreakerTripped;
    if (first_err) |err| return err;

    // Complete Stripe idempotency key with cached summary JSON for zero-cost exact replay.
    if (idem_acquired) {
        if (opts.idempotency_key) |ikey| {
            const sjson = try summary.toJson(alloc);
            defer alloc.free(sjson);
            try store.completeIdempotencyKey(ikey, opts.run_id, "COMPLETED", "COMPLETED", sjson, nowUnixSeconds(io), opts.idempotency_ttl_sec);
        }
    }

    return summary;
}
