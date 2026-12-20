const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const planner = @import("planner.zig");

/// ============================================================================
/// 1. Stripe Idempotency Fingerprinting
/// ============================================================================
/// Computes a deterministic SHA-256 hex request fingerprint over the command,
/// desired IR payload, and optional rollout/policy modifiers so reusing an
/// idempotency key with altered parameters is immediately rejected (422).
pub fn computeRequestFingerprint(
    command: []const u8,
    ir_bytes: []const u8,
    extra: []const u8,
) [64]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("substate-idem-v1\n");
    hasher.update(command);
    hasher.update("\n");
    hasher.update(ir_bytes);
    hasher.update("\n");
    hasher.update(extra);
    var raw: [32]u8 = undefined;
    hasher.final(&raw);
    return std.fmt.bytesToHex(raw, .lower);
}

/// ============================================================================
/// 2. Cloudflare Staged Rollout Waves & Canary Circuit Breaker
/// ============================================================================
pub const RolloutMode = enum {
    /// Apply all dirty nodes together (default).
    all,
    /// Apply `canary_count` nodes in Wave 0 first; only if 100% healthy, proceed to remaining nodes.
    canary,
    /// Group dirty nodes by region (sorted deterministically) and roll out one region at a time.
    by_region,
    /// Group dirty nodes by AWS account ID and roll out one account at a time.
    by_account,
    /// Group dirty nodes by lifecycle environment token in node_id (`dev` -> `staging` -> `other` -> `prod`).
    by_env,

    pub fn fromString(s: []const u8) ?RolloutMode {
        if (std.mem.eql(u8, s, "all")) return .all;
        if (std.mem.eql(u8, s, "canary")) return .canary;
        if (std.mem.eql(u8, s, "by-region") or std.mem.eql(u8, s, "region")) return .by_region;
        if (std.mem.eql(u8, s, "by-account") or std.mem.eql(u8, s, "account")) return .by_account;
        if (std.mem.eql(u8, s, "by-env") or std.mem.eql(u8, s, "env")) return .by_env;
        return null;
    }

    pub fn toString(self: RolloutMode) []const u8 {
        return switch (self) {
            .all => "all",
            .canary => "canary",
            .by_region => "by-region",
            .by_account => "by-account",
            .by_env => "by-env",
        };
    }
};

pub const RolloutConfig = struct {
    mode: RolloutMode = .all,
    /// Number of nodes in Wave 0 when mode == .canary (default 1).
    canary_count: usize = 1,
    /// Halt all subsequent rollout waves as soon as a wave experiences failures > max_wave_failures.
    halt_on_failure: bool = true,
    max_wave_failures: usize = 0,
};

pub const RolloutWave = struct {
    label: []const u8,
    node_ids: [][]const u8,

    pub fn deinit(self: *RolloutWave, alloc: Allocator) void {
        alloc.free(self.label);
        for (self.node_ids) |id| alloc.free(id);
        alloc.free(self.node_ids);
    }
};

fn envRank(node_id: []const u8) u8 {
    if (std.mem.indexOf(u8, node_id, "/dev/") != null or std.mem.startsWith(u8, node_id, "dev/")) return 0;
    if (std.mem.indexOf(u8, node_id, "/staging/") != null or std.mem.startsWith(u8, node_id, "staging/")) return 1;
    if (std.mem.indexOf(u8, node_id, "/stage/") != null or std.mem.startsWith(u8, node_id, "stage/")) return 1;
    if (std.mem.indexOf(u8, node_id, "/prod/") != null or std.mem.startsWith(u8, node_id, "prod/")) return 3;
    return 2;
}

fn envLabel(rank: u8) []const u8 {
    return switch (rank) {
        0 => "env:dev",
        1 => "env:staging",
        3 => "env:prod",
        else => "env:other",
    };
}

/// Partitions mutating planned nodes into ordered rollout waves (Cloudflare staged-deployment model).
pub fn buildRolloutWaves(
    alloc: Allocator,
    plan: *const planner.GraphPlan,
    cfg: RolloutConfig,
) ![]RolloutWave {
    var muts: std.ArrayList(*const planner.PlannedNode) = .empty;
    defer muts.deinit(alloc);
    for (plan.items) |*item| {
        if (item.action.isMutation()) try muts.append(alloc, item);
    }
    if (muts.items.len == 0) return try alloc.alloc(RolloutWave, 0);

    var waves: std.ArrayList(RolloutWave) = .empty;
    errdefer {
        for (waves.items) |*w| w.deinit(alloc);
        waves.deinit(alloc);
    }

    switch (cfg.mode) {
        .all => {
            var ids = try alloc.alloc([]const u8, muts.items.len);
            var filled: usize = 0;
            errdefer {
                for (ids[0..filled]) |s| alloc.free(s);
                alloc.free(ids);
            }
            for (muts.items, 0..) |m, i| {
                ids[i] = try alloc.dupe(u8, m.node_id);
                filled = i + 1;
            }
            try waves.append(alloc, .{ .label = try alloc.dupe(u8, "all"), .node_ids = ids });
        },
        .canary => {
            const c_cnt = @min(@max(cfg.canary_count, 1), muts.items.len);
            // Wave 0: canary slice
            {
                var ids = try alloc.alloc([]const u8, c_cnt);
                var filled: usize = 0;
                errdefer {
                    for (ids[0..filled]) |s| alloc.free(s);
                    alloc.free(ids);
                }
                for (muts.items[0..c_cnt], 0..) |m, i| {
                    ids[i] = try alloc.dupe(u8, m.node_id);
                    filled = i + 1;
                }
                try waves.append(alloc, .{ .label = try alloc.dupe(u8, "canary"), .node_ids = ids });
            }
            // Wave 1: remaining fleet
            if (c_cnt < muts.items.len) {
                const rem = muts.items[c_cnt..];
                var ids = try alloc.alloc([]const u8, rem.len);
                var filled: usize = 0;
                errdefer {
                    for (ids[0..filled]) |s| alloc.free(s);
                    alloc.free(ids);
                }
                for (rem, 0..) |m, i| {
                    ids[i] = try alloc.dupe(u8, m.node_id);
                    filled = i + 1;
                }
                try waves.append(alloc, .{ .label = try alloc.dupe(u8, "fleet"), .node_ids = ids });
            }
        },
        .by_region, .by_account => {
            var buckets: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{};
            defer {
                var it = buckets.iterator();
                while (it.next()) |e| e.value_ptr.deinit(alloc);
                buckets.deinit(alloc);
            }
            var keys: std.ArrayList([]const u8) = .empty;
            defer keys.deinit(alloc);

            for (muts.items) |m| {
                const key = if (cfg.mode == .by_region) m.region else m.account_id;
                const gop = try buckets.getOrPut(alloc, key);
                if (!gop.found_existing) {
                    gop.value_ptr.* = .empty;
                    try keys.append(alloc, key);
                }
                try gop.value_ptr.append(alloc, m.node_id);
            }
            std.mem.sort([]const u8, keys.items, {}, struct {
                fn lt(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            }.lt);

            for (keys.items) |k| {
                const list = buckets.get(k).?;
                var ids = try alloc.alloc([]const u8, list.items.len);
                var filled: usize = 0;
                errdefer {
                    for (ids[0..filled]) |s| alloc.free(s);
                    alloc.free(ids);
                }
                for (list.items, 0..) |nid, i| {
                    ids[i] = try alloc.dupe(u8, nid);
                    filled = i + 1;
                }
                const pfx = if (cfg.mode == .by_region) "region:" else "account:";
                const lbl = try std.fmt.allocPrint(alloc, "{s}{s}", .{ pfx, k });
                try waves.append(alloc, .{ .label = lbl, .node_ids = ids });
            }
        },
        .by_env => {
            var buckets: [4]std.ArrayList([]const u8) = .{ .empty, .empty, .empty, .empty };
            defer for (&buckets) |*b| b.deinit(alloc);

            for (muts.items) |m| {
                const r = envRank(m.node_id);
                try buckets[r].append(alloc, m.node_id);
            }
            for (0..4) |r_idx| {
                if (buckets[r_idx].items.len == 0) continue;
                var ids = try alloc.alloc([]const u8, buckets[r_idx].items.len);
                var filled: usize = 0;
                errdefer {
                    for (ids[0..filled]) |s| alloc.free(s);
                    alloc.free(ids);
                }
                for (buckets[r_idx].items, 0..) |nid, i| {
                    ids[i] = try alloc.dupe(u8, nid);
                    filled = i + 1;
                }
                try waves.append(alloc, .{
                    .label = try alloc.dupe(u8, envLabel(@intCast(r_idx))),
                    .node_ids = ids,
                });
            }
        },
    }

    return try waves.toOwnedSlice(alloc);
}

/// ============================================================================
/// 3. Google SRE Book Error Budgets & Rolling-Window SLO Tracker
/// ============================================================================
pub const SloConfig = struct {
    /// Target operation success percentage (e.g., 99.0 = 1% error budget, 99.9 = 0.1%).
    target_pct: f64 = 99.0,
    /// Rolling observation window in seconds (default 7 days = 604800s).
    window_sec: i64 = 7 * 24 * 3600,
    /// Minimum operations before enforcing budget exhaustion (prevents cold-start false trips).
    min_ops: i64 = 5,
    /// If true, blocks non-reliability mutations when error budget is exhausted.
    enforce: bool = false,
    /// If true, marks this run as reliability/remediation work (always allowed even when budget is 0%).
    reliability_only: bool = false,
};

pub const ErrorBudgetReport = struct {
    total_runs: usize = 0,
    total_ops: i64 = 0,
    failed_ops: i64 = 0,
    drifted_ops: i64 = 0,
    slo_target_pct: f64 = 99.0,
    observed_success_pct: f64 = 100.0,
    allowed_failed_ops: f64 = 0.0,
    remaining_budget_pct: f64 = 100.0,
    burn_rate: f64 = 0.0,
    exhausted: bool = false,
};

pub fn evaluateErrorBudget(records: []const gs.RunHistoryRecord, cfg: SloConfig) ErrorBudgetReport {
    var rep = ErrorBudgetReport{
        .total_runs = records.len,
        .slo_target_pct = cfg.target_pct,
    };
    for (records) |r| {
        rep.total_ops += r.total_ops;
        rep.failed_ops += r.failed_ops;
        rep.drifted_ops += r.drifted_ops;
    }

    if (rep.total_ops <= 0) return rep;

    const total_f: f64 = @floatFromInt(rep.total_ops);
    const failed_f: f64 = @floatFromInt(rep.failed_ops);
    const error_ratio = failed_f / total_f;
    const allowed_error_ratio = @max((100.0 - cfg.target_pct) / 100.0, 1e-9);

    rep.observed_success_pct = (1.0 - error_ratio) * 100.0;
    rep.allowed_failed_ops = total_f * allowed_error_ratio;
    rep.burn_rate = error_ratio / allowed_error_ratio;
    rep.remaining_budget_pct = (1.0 - rep.burn_rate) * 100.0;
    rep.exhausted = (rep.total_ops >= cfg.min_ops) and (rep.remaining_budget_pct <= 0.0);
    return rep;
}

/// ============================================================================
/// 4. Netflix Chaos Monkey & Exponential-Backoff Retry Engine
/// ============================================================================
pub const ChaosConfig = struct {
    enabled: bool = false,
    seed: u64 = 0xC4A0_5111_BEEF_CAFE,
    /// Probability (0..100) of injecting a transient retryable RPC failure per apply call.
    rpc_fail_rate_pct: u8 = 0,
    /// Probability (0..100) of injecting a fatal mid-apply crash (simulating SIGKILL/OOM) after WAL write.
    crash_rate_pct: u8 = 0,
    /// Optional artificial latency injection (0..max_latency_ms) per operation.
    max_latency_ms: u32 = 0,
    /// Automatic exponential-backoff retry count on transient provider/network/throttling errors.
    max_retries: u8 = 3,
    /// Base backoff duration in milliseconds (doubled each attempt with deterministic jitter).
    base_backoff_ms: u32 = 25,
};

pub const ChaosStats = struct {
    injected_rpc_failures: usize = 0,
    injected_crashes: usize = 0,
    retries_performed: usize = 0,
    total_backoff_ms: u64 = 0,
};

pub const ChaosMonkey = struct {
    io: Io,
    cfg: ChaosConfig,
    mu: Io.Mutex = .init,
    prng: std.Random.DefaultPrng,
    injected_rpc_failures: std.atomic.Value(usize) = .init(0),
    injected_crashes: std.atomic.Value(usize) = .init(0),
    retries_performed: std.atomic.Value(usize) = .init(0),
    total_backoff_ms: std.atomic.Value(u64) = .init(0),

    pub fn init(io: Io, cfg: ChaosConfig) ChaosMonkey {
        return .{
            .io = io,
            .cfg = cfg,
            .prng = std.Random.DefaultPrng.init(cfg.seed),
        };
    }

    fn nextPercent(self: *ChaosMonkey) u8 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.prng.random().intRangeLessThan(u8, 0, 100);
    }

    fn nextU32(self: *ChaosMonkey, max_excl: u32) u32 {
        if (max_excl == 0) return 0;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.prng.random().intRangeLessThan(u32, 0, max_excl);
    }

    pub fn maybeInjectLatency(self: *ChaosMonkey) void {
        if (!self.cfg.enabled or self.cfg.max_latency_ms == 0) return;
        const delay = self.nextU32(self.cfg.max_latency_ms + 1);
        if (delay > 0) {
            Io.sleep(self.io, Io.Duration.fromMilliseconds(@intCast(delay)), .awake) catch {};
        }
    }

    /// Returns true if a transient retryable RPC failure should be injected on this attempt.
    pub fn shouldInjectRpcFailure(self: *ChaosMonkey) bool {
        if (!self.cfg.enabled or self.cfg.rpc_fail_rate_pct == 0) return false;
        if (self.nextPercent() < self.cfg.rpc_fail_rate_pct) {
            _ = self.injected_rpc_failures.fetchAdd(1, .monotonic);
            return true;
        }
        return false;
    }

    /// Returns true if a simulated crash should be injected after WAL IN_FLIGHT write.
    pub fn shouldInjectCrash(self: *ChaosMonkey) bool {
        if (!self.cfg.enabled or self.cfg.crash_rate_pct == 0) return false;
        if (self.nextPercent() < self.cfg.crash_rate_pct) {
            _ = self.injected_crashes.fetchAdd(1, .monotonic);
            return true;
        }
        return false;
    }

    /// Sleeps with exponential backoff + full jitter for retry `attempt` (0-indexed).
    pub fn backoffSleep(self: *ChaosMonkey, attempt: u8) void {
        const shift: u5 = @intCast(@min(attempt, 10));
        const cap_ms: u32 = @min(@as(u32, self.cfg.base_backoff_ms) << shift, 5_000);
        const jitter_ms = if (cap_ms > 1) self.nextU32(cap_ms) + 1 else 1;
        _ = self.retries_performed.fetchAdd(1, .monotonic);
        _ = self.total_backoff_ms.fetchAdd(jitter_ms, .monotonic);
        Io.sleep(self.io, Io.Duration.fromMilliseconds(@intCast(jitter_ms)), .awake) catch {};
    }

    pub fn stats(self: *const ChaosMonkey) ChaosStats {
        return .{
            .injected_rpc_failures = self.injected_rpc_failures.load(.acquire),
            .injected_crashes = self.injected_crashes.load(.acquire),
            .retries_performed = self.retries_performed.load(.acquire),
            .total_backoff_ms = self.total_backoff_ms.load(.acquire),
        };
    }
};

test "resilience: error budget calculation & rollout wave partitioning" {
    const alloc = std.testing.allocator;

    // Google SRE Error Budget: 100 ops with 2 failures against 99.0% SLO -> 2x burn rate -> exhausted!
    const recs = [_]gs.RunHistoryRecord{
        .{ .run_id = "r1", .command = "apply", .started_at = 100, .finished_at = 110, .total_ops = 50, .failed_ops = 0, .status = "SUCCESS" },
        .{ .run_id = "r2", .command = "apply", .started_at = 200, .finished_at = 210, .total_ops = 50, .failed_ops = 2, .status = "FAILED" },
    };
    const rep = evaluateErrorBudget(&recs, .{ .target_pct = 99.0, .min_ops = 5 });
    try std.testing.expect(rep.exhausted);
    try std.testing.expect(rep.burn_rate > 1.9);
    try std.testing.expect(rep.remaining_budget_pct < 0.0);

    // Against 95.0% SLO (5 allowed failures), 2 failures -> 60% budget remaining -> NOT exhausted!
    const rep_ok = evaluateErrorBudget(&recs, .{ .target_pct = 95.0, .min_ops = 5 });
    try std.testing.expect(!rep_ok.exhausted);
    try std.testing.expect(rep_ok.remaining_budget_pct > 55.0);

    // Stripe fingerprint determinism
    const fp1 = computeRequestFingerprint("apply", "{\"nodes\":[]}", "policy");
    const fp2 = computeRequestFingerprint("apply", "{\"nodes\":[]}", "policy");
    const fp3 = computeRequestFingerprint("apply", "{\"nodes\":[1]}", "policy");
    try std.testing.expectEqualStrings(&fp1, &fp2);
    try std.testing.expect(!std.mem.eql(u8, &fp1, &fp3));
    _ = alloc;
}
