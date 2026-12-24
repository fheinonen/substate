const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const ir_mod = @import("../ir/graph_ir.zig");
const planner = @import("planner.zig");
const executor = @import("executor.zig");
const hcl_runtime = @import("hcl_runtime.zig");

/// Policy and safety guardrails for Mode 1 continuous drift self-healing (`substate observe --reconcile`).
/// Defaults are intentionally conservative: in-place `UPDATE` only (`allow_create = false`,
/// `allow_replace = false`), bounded blast radius per sweep, and per-node anti-flapping circuit breaker.
pub const ReconcileOptions = struct {
    /// Allow recreating resources deleted out-of-band (`CREATE`). Default false (in-place UPDATE only).
    allow_create: bool = false,
    /// Allow destructive ForceNew replacement (`REPLACE`). Default false (always blocked unless opted in).
    allow_replace: bool = false,
    /// Optional allowlist of node ID prefixes eligible for auto-reconciliation (empty = all non-paused).
    allowed_prefixes: []const []const u8 = &.{},
    /// Optional allowlist of resource types eligible for auto-reconciliation (empty = all types).
    allowed_types: []const []const u8 = &.{},
    /// Maximum nodes to auto-remediate in a single observe cycle (blast-radius cap).
    max_per_sweep: usize = 10,
    /// Anti-flapping circuit breaker: max auto-remediations per node within `window_sec` before quarantine.
    max_attempts_per_window: usize = 3,
    /// Sliding window length in seconds for anti-flapping tracking (default 1h).
    window_sec: i64 = 3600,
    /// Minimum cooldown in seconds between consecutive auto-remediations on the same node.
    cooldown_sec: i64 = 60,
    /// Subgraph lease TTL in seconds for each auto-remediation apply.
    lease_ttl_sec: i64 = 30,
    /// Observer identity stamped on lease/WAL run IDs.
    observer_id: []const u8 = "substate-observe",
};

pub const ReconcileSummary = struct {
    remediated: usize = 0,
    updated: usize = 0,
    created: usize = 0,
    already_clean: usize = 0,
    blocked_unsafe: usize = 0,
    quarantined: usize = 0,
    cooldown_skipped: usize = 0,
    paused_skipped: usize = 0,
    locked_skipped: usize = 0,
    errors: usize = 0,
};

pub const FlapDecision = enum {
    allowed,
    cooldown,
    quarantined,
};

/// Thread-safe per-node sliding-window circuit breaker that prevents infinite reconcile loops
/// when an external controller, autoscaler, or provider permadiff repeatedly reverts a resource.
pub const FlapTracker = struct {
    const Entry = struct {
        timestamps: [16]i64 = @splat(0),
        count: usize = 0,
        last_attempt_at: i64 = 0,
        quarantined_until: i64 = 0,
    };

    alloc: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(Entry) = .empty,

    pub fn init(alloc: Allocator, io: Io) FlapTracker {
        return .{ .alloc = alloc, .io = io };
    }

    pub fn deinit(self: *FlapTracker) void {
        var it = self.entries.keyIterator();
        while (it.next()) |k| self.alloc.free(k.*);
        self.entries.deinit(self.alloc);
    }

    fn pruneLocked(e: *Entry, cutoff: i64) void {
        var write_idx: usize = 0;
        for (e.timestamps[0..e.count]) |ts| {
            if (ts >= cutoff) {
                e.timestamps[write_idx] = ts;
                write_idx += 1;
            }
        }
        e.count = write_idx;
    }

    pub fn checkNode(
        self: *FlapTracker,
        node_id: []const u8,
        now_sec: i64,
        max_attempts: usize,
        window_sec: i64,
        cooldown_sec: i64,
    ) FlapDecision {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const e = self.entries.getPtr(node_id) orelse return .allowed;
        if (e.quarantined_until > now_sec) return .quarantined;

        const eff_window = @max(window_sec, 1);
        pruneLocked(e, now_sec - eff_window);
        if (max_attempts > 0 and e.count >= max_attempts) {
            e.quarantined_until = now_sec + eff_window;
            return .quarantined;
        }
        if (cooldown_sec > 0 and e.last_attempt_at > 0 and (now_sec - e.last_attempt_at) < cooldown_sec) {
            return .cooldown;
        }
        return .allowed;
    }

    pub fn recordAttempt(
        self: *FlapTracker,
        node_id: []const u8,
        now_sec: i64,
        max_attempts: usize,
        window_sec: i64,
    ) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const e = if (self.entries.getPtr(node_id)) |existing|
            existing
        else blk: {
            const key = try self.alloc.dupe(u8, node_id);
            errdefer self.alloc.free(key);
            try self.entries.put(self.alloc, key, .{});
            break :blk self.entries.getPtr(key).?;
        };

        const eff_window = @max(window_sec, 1);
        pruneLocked(e, now_sec - eff_window);

        if (e.count < e.timestamps.len) {
            e.timestamps[e.count] = now_sec;
            e.count += 1;
        } else {
            // Shift left to keep the most recent timestamps.
            for (1..e.timestamps.len) |idx| {
                e.timestamps[idx - 1] = e.timestamps[idx];
            }
            e.timestamps[e.timestamps.len - 1] = now_sec;
        }
        e.last_attempt_at = now_sec;
        if (max_attempts > 0 and e.count >= max_attempts) {
            e.quarantined_until = now_sec + eff_window;
        }
    }

    pub fn quarantinedCount(self: *FlapTracker, now_sec: i64) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var cnt: usize = 0;
        var it = self.entries.valueIterator();
        while (it.next()) |e| {
            if (e.quarantined_until > now_sec) cnt += 1;
        }
        return cnt;
    }
};

fn matchesPrefixAllowlist(node_id: []const u8, prefixes: []const []const u8) bool {
    if (prefixes.len == 0) return true;
    for (prefixes) |raw| {
        const p = std.mem.trim(u8, raw, " \t\r\n");
        if (p.len == 0) continue;
        if (std.mem.startsWith(u8, node_id, p)) return true;
    }
    return false;
}

fn matchesTypeAllowlist(type_name: []const u8, types: []const []const u8) bool {
    if (types.len == 0) return true;
    for (types) |raw| {
        const t = std.mem.trim(u8, raw, " \t\r\n");
        if (t.len == 0) continue;
        if (std.mem.eql(u8, type_name, t)) return true;
    }
    return false;
}

fn isPaused(node_id: []const u8, pauses: []const gs.ReconcilePauseRecord) bool {
    for (pauses) |p| {
        if (p.prefix.len == 0 or std.mem.startsWith(u8, node_id, p.prefix)) return true;
    }
    return false;
}

/// Mode 1 continuous drift self-healing pass:
/// Reconciles `DRIFTED` managed resources back to their stored `desired_config_json` under
/// per-node subgraph leases, WAL intents, blast-radius limits, break-glass DB pauses, and
/// anti-flapping circuit breaking. Never fights active CI applies (`SubgraphLocked` -> skip).
pub fn reconcileDriftedNodes(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
    tracker: ?*FlapTracker,
    opts: ReconcileOptions,
) !ReconcileSummary {
    var summary = ReconcileSummary{};
    const now_sec = executor.nowUnixSeconds(io);

    const pauses = try store.listActiveReconcilePauses(alloc, now_sec);
    defer {
        for (pauses) |*p| p.deinit(alloc);
        alloc.free(pauses);
    }

    const nodes = try store.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }

    // Build live-state map for resolving `$ref`/`$concat` in stored `desired_config_json`.
    var live_states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer live_states.deinit(alloc);
    for (nodes) |*n| {
        if (n.live_state_json) |ls| {
            try live_states.put(alloc, n.node_id, ls);
        }
    }

    var attempted_this_sweep: usize = 0;

    for (nodes) |*cand| {
        if (executor.shutdown_requested.load(.acquire)) break;
        if (cand.status != .DRIFTED) continue;
        if (cand.desired_config_json == null) continue;
        if (std.mem.startsWith(u8, cand.node_id, "data.")) continue;
        if (!matchesPrefixAllowlist(cand.node_id, opts.allowed_prefixes)) continue;
        if (!matchesTypeAllowlist(cand.type_name, opts.allowed_types)) continue;

        if (isPaused(cand.node_id, pauses)) {
            summary.paused_skipped += 1;
            continue;
        }

        const step_now = executor.nowUnixSeconds(io);
        if (tracker) |tr| {
            switch (tr.checkNode(cand.node_id, step_now, opts.max_attempts_per_window, opts.window_sec, opts.cooldown_sec)) {
                .allowed => {},
                .cooldown => {
                    summary.cooldown_skipped += 1;
                    continue;
                },
                .quarantined => {
                    summary.quarantined += 1;
                    continue;
                },
            }
        }

        if (opts.max_per_sweep > 0 and attempted_this_sweep >= opts.max_per_sweep) break;
        attempted_this_sweep += 1;

        const ts_ns = Io.Clock.real.now(io).nanoseconds;
        const run_id = try std.fmt.allocPrint(alloc, "reconcile-{s}-{d}", .{ opts.observer_id, ts_ns });
        defer alloc.free(run_id);

        const seeds = [_][]const u8{cand.node_id};
        var lease = store.acquireSubgraphLease(alloc, &seeds, run_id, step_now, opts.lease_ttl_sec) catch |err| {
            if (err == error.SubgraphLocked) {
                summary.locked_skipped += 1;
                continue;
            }
            summary.errors += 1;
            continue;
        };
        defer lease.deinit(alloc);
        var lease_released = false;
        defer if (!lease_released) {
            store.releaseLease(run_id) catch {};
        };

        // Re-read node fresh inside the exclusive lease to confirm it is still DRIFTED.
        var maybe_fresh = try store.getNode(alloc, cand.node_id);
        if (maybe_fresh == null) continue;
        defer maybe_fresh.?.deinit(alloc);
        const fresh = &maybe_fresh.?;
        if (fresh.status != .DRIFTED or fresh.desired_config_json == null) continue;

        const desired_raw = fresh.desired_config_json.?;
        const base_resolved = hcl_runtime.resolveConfigFull(alloc, desired_raw, &live_states, providers) catch {
            summary.errors += 1;
            continue;
        };
        defer alloc.free(base_resolved);
        const resolved_cfg = try planner.injectRegionIfNeeded(alloc, base_resolved, fresh.region);
        defer alloc.free(resolved_cfg);

        if (ir_mod.containsUnknown(alloc, resolved_cfg)) {
            summary.blocked_unsafe += 1;
            continue;
        }

        _ = providers.ensureOpen(fresh.provider_key) catch {
            summary.errors += 1;
            continue;
        };

        // Re-read live cloud state inside the lease right before planning & mutating.
        var prior_state: ?[]const u8 = null;
        defer if (prior_state) |s| alloc.free(s);
        var prior_priv: ?[]const u8 = if (fresh.private_state_blob) |pb| try alloc.dupe(u8, pb) else null;
        defer if (prior_priv) |s| alloc.free(s);
        var prior_id: ?[]const u8 = if (fresh.identity_json) |ij| try alloc.dupe(u8, ij) else null;
        defer if (prior_id) |s| alloc.free(s);

        if (fresh.live_state_json) |cur_live| {
            var rres = providers.client.resourceRead(.{
                .provider_key = fresh.provider_key,
                .type_name = fresh.type_name,
                .current_state_json = cur_live,
                .private_b64 = prior_priv,
                .current_identity_json = prior_id,
            }) catch {
                summary.errors += 1;
                continue;
            };
            defer rres.deinit();
            if (rres.has_error_diag) {
                summary.errors += 1;
                continue;
            }
            prior_state = if (rres.new_state_json) |ns| try alloc.dupe(u8, ns) else null;
            if (rres.private_b64) |np| {
                if (prior_priv) |old| alloc.free(old);
                prior_priv = try alloc.dupe(u8, np);
            }
            if (rres.new_identity_json) |ni| {
                if (prior_id) |old| alloc.free(old);
                prior_id = try alloc.dupe(u8, ni);
            }
        }

        var pres = providers.client.resourcePlan(.{
            .provider_key = fresh.provider_key,
            .type_name = fresh.type_name,
            .prior_state_json = prior_state,
            .config_json = resolved_cfg,
            .prior_private_b64 = prior_priv,
            .prior_identity_json = prior_id,
        }) catch {
            summary.errors += 1;
            continue;
        };
        defer pres.deinit();
        if (pres.has_error_diag) {
            summary.errors += 1;
            continue;
        }

        const is_create = (prior_state == null);

        // Guardrail 1: Block destructive REPLACE (only when an existing live resource would be
        // replaced) unless explicitly opted in. Real Terraform providers (e.g. hashicorp/aws)
        // commonly populate `requires_replace` for ForceNew attributes even on pure CREATE
        // (`prior_state == null`).
        if (!is_create and pres.requires_replace.len > 0 and !opts.allow_replace) {
            summary.blocked_unsafe += 1;
            continue;
        }

        // Guardrail 2: Block out-of-band deleted resource recreation (CREATE) unless explicitly opted in.
        if (is_create and !opts.allow_create) {
            summary.blocked_unsafe += 1;
            continue;
        }

        // If live cloud state already matches the planned state, mark CLEAN with zero mutations.
        if (!is_create and pres.requires_replace.len == 0) {
            if (pres.planned_state_json) |ps| {
                if (ir_mod.jsonEqual(alloc, prior_state.?, ps) and !ir_mod.containsUnknown(alloc, ps)) {
                    store.releaseLease(run_id) catch {};
                    lease_released = true;
                    store.updateObservedState(
                        fresh.node_id,
                        prior_state,
                        prior_priv,
                        prior_id,
                        .CLEAN,
                        executor.nowUnixSeconds(io),
                    ) catch {};
                    summary.already_clean += 1;
                    continue;
                }
            }
        }

        const apply_now = executor.nowUnixSeconds(io);
        if (tracker) |tr| {
            try tr.recordAttempt(fresh.node_id, apply_now, opts.max_attempts_per_window, opts.window_sec);
        }

        const intent_id = try std.fmt.allocPrint(alloc, "rec-{s}-{d}", .{ fresh.node_id, ts_ns });
        defer alloc.free(intent_id);
        const wal_op: gs.WalOperation = if (is_create) .CREATE else .UPDATE;

        // Crash-safe 4-step WAL mutation under active fencing_token.
        store.beginApplyIntent(
            intent_id,
            run_id,
            fresh.node_id,
            lease.fencing_token,
            wal_op,
            pres.planned_state_json,
            apply_now,
        ) catch {
            summary.errors += 1;
            continue;
        };

        var ares = providers.client.resourceApply(.{
            .provider_key = fresh.provider_key,
            .type_name = fresh.type_name,
            .prior_state_json = prior_state,
            .planned_state_json = pres.planned_state_json,
            .config_json = resolved_cfg,
            .planned_private_b64 = pres.planned_private_b64 orelse prior_priv,
            .planned_identity_json = pres.planned_identity_json orelse prior_id,
        }) catch {
            // Transport drop post-WAL: leave node IN_FLIGHT for fenced startup reconciliation.
            summary.errors += 1;
            continue;
        };
        defer ares.deinit();

        const done_now = executor.nowUnixSeconds(io);
        if (ares.has_error_diag) {
            // Atomically preserve any partial live state returned by the provider as RECONCILE_NEEDED
            // under the active lease (never transitioning through CLEAN). Matches executor.zig.
            if (ares.new_state_json) |partial_live| {
                store.reconcileNodeState(
                    fresh.node_id,
                    intent_id,
                    run_id,
                    partial_live,
                    ares.private_b64 orelse pres.planned_private_b64 orelse prior_priv,
                    ares.new_identity_json orelse pres.planned_identity_json orelse prior_id,
                    .RECONCILE_NEEDED,
                    done_now,
                ) catch |rec_err| {
                    std.log.err("failed to persist partial reconcile state for {s}: {s}", .{ fresh.node_id, @errorName(rec_err) });
                };
            }
            summary.errors += 1;
            continue;
        }

        store.commitApplyIntent(
            intent_id,
            fresh.node_id,
            lease.fencing_token,
            fresh.desired_config_json,
            ares.new_state_json,
            ares.private_b64 orelse pres.planned_private_b64 orelse prior_priv,
            ares.new_identity_json orelse pres.planned_identity_json orelse prior_id,
            pres.schema_version,
            fresh.provider_version,
            done_now,
        ) catch {
            summary.errors += 1;
            continue;
        };

        summary.remediated += 1;
        if (is_create) {
            summary.created += 1;
        } else {
            summary.updated += 1;
        }
    }

    return summary;
}

// ==================== Unit Tests ====================

test "FlapTracker enforces cooldown, sliding-window quarantine, and expiry recovery" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tr = FlapTracker.init(alloc, io);
    defer tr.deinit();

    // First attempt allowed
    try std.testing.expectEqual(FlapDecision.allowed, tr.checkNode("sg/prod", 1000, 3, 3600, 60));
    try tr.recordAttempt("sg/prod", 1000, 3, 3600);

    // Within 60s cooldown -> cooldown
    try std.testing.expectEqual(FlapDecision.cooldown, tr.checkNode("sg/prod", 1030, 3, 3600, 60));

    // After cooldown -> allowed (attempt 2)
    try std.testing.expectEqual(FlapDecision.allowed, tr.checkNode("sg/prod", 1065, 3, 3600, 60));
    try tr.recordAttempt("sg/prod", 1065, 3, 3600);

    // After cooldown -> allowed (attempt 3 hits max_attempts=3 -> quarantined for 3600s!)
    try std.testing.expectEqual(FlapDecision.allowed, tr.checkNode("sg/prod", 1130, 3, 3600, 60));
    try tr.recordAttempt("sg/prod", 1130, 3, 3600);

    try std.testing.expectEqual(FlapDecision.quarantined, tr.checkNode("sg/prod", 1200, 3, 3600, 60));
    try std.testing.expectEqual(@as(usize, 1), tr.quarantinedCount(1200));

    // After quarantine window expires (1130 + 3600 = 4730) -> allowed again!
    try std.testing.expectEqual(FlapDecision.allowed, tr.checkNode("sg/prod", 5000, 3, 3600, 60));
    try std.testing.expectEqual(@as(usize, 0), tr.quarantinedCount(5000));
}

test "reconcile_pauses SQLite lifecycle supports prefix and global pause with TTL expiry" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const db = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = db.graphStore();
    defer store.deinit();

    // Set prefix pause for 600s
    try store.setReconcilePause("prod/net/", "INC-42", 1000, 600);
    {
        const active = try store.listActiveReconcilePauses(alloc, 1200);
        defer {
            for (active) |*p| p.deinit(alloc);
            alloc.free(active);
        }
        try std.testing.expectEqual(@as(usize, 1), active.len);
        try std.testing.expect(isPaused("prod/net/sg", active));
        try std.testing.expect(!isPaused("prod/app/bucket", active));
    }

    // Expired after 1600 -> no active pauses!
    {
        const active = try store.listActiveReconcilePauses(alloc, 1601);
        defer {
            for (active) |*p| p.deinit(alloc);
            alloc.free(active);
        }
        try std.testing.expectEqual(@as(usize, 0), active.len);
    }

    // Global pause (prefix = "") pauses everything until cleared
    try store.setReconcilePause("", "global-freeze", 2000, 3600);
    {
        const active = try store.listActiveReconcilePauses(alloc, 2100);
        defer {
            for (active) |*p| p.deinit(alloc);
            alloc.free(active);
        }
        try std.testing.expect(isPaused("prod/app/bucket", active));
    }
    try store.clearReconcilePause(null);
    {
        const active = try store.listActiveReconcilePauses(alloc, 2100);
        defer {
            for (active) |*p| p.deinit(alloc);
            alloc.free(active);
        }
        try std.testing.expectEqual(@as(usize, 0), active.len);
    }
}
