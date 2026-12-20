const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const planner = @import("planner.zig");
const dag = @import("dag.zig");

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

/// Partitions mutating planned nodes into ordered rollout waves (Cloudflare staged-deployment model),
/// while strictly preserving forward-DAG (`$ref` / `depends_on`) and reverse-DAG (`DELETE`) ordering
/// across wave boundaries.
pub fn buildRolloutWaves(
    alloc: Allocator,
    plan: *const planner.GraphPlan,
    fwd_edges: []const dag.Edge,
    rev_edges: []const dag.Edge,
    cfg: RolloutConfig,
) ![]RolloutWave {
    var muts: std.ArrayList(*const planner.PlannedNode) = .empty;
    defer muts.deinit(alloc);
    for (plan.items) |*item| {
        if (item.action.isMutation() or item.deferred_data) try muts.append(alloc, item);
    }
    if (muts.items.len == 0) return try alloc.alloc(RolloutWave, 0);

    var id_to_idx: std.StringHashMapUnmanaged(usize) = .{};
    defer id_to_idx.deinit(alloc);
    for (muts.items, 0..) |m, i| {
        try id_to_idx.put(alloc, m.node_id, i);
    }

    const wave_of = try alloc.alloc(usize, muts.items.len);
    defer alloc.free(wave_of);
    @memset(wave_of, 0);

    var labels: std.ArrayList([]const u8) = .empty;
    defer {
        for (labels.items) |l| alloc.free(l);
        labels.deinit(alloc);
    }

    switch (cfg.mode) {
        .all => {
            try labels.append(alloc, try alloc.dupe(u8, "all"));
        },
        .canary => {
            // Order candidate nodes in valid DAG order (leaves first for pure DELETEs,
            // roots first for CREATE/UPDATE/REPLACE) before slicing Wave 0 canary nodes.
            var ordered_indices: std.ArrayList(usize) = .empty;
            defer ordered_indices.deinit(alloc);

            var del_ids: std.ArrayList([]const u8) = .empty;
            defer del_ids.deinit(alloc);
            var fwd_ids: std.ArrayList([]const u8) = .empty;
            defer fwd_ids.deinit(alloc);

            for (muts.items) |m| {
                if (m.action == .DELETE) {
                    try del_ids.append(alloc, m.node_id);
                } else {
                    try fwd_ids.append(alloc, m.node_id);
                }
            }

            if (del_ids.items.len > 0) {
                const dw = try dag.computeWaves(alloc, del_ids.items, rev_edges);
                defer {
                    for (dw) |w| alloc.free(w);
                    alloc.free(dw);
                }
                for (dw) |w| {
                    for (w) |nid| {
                        if (id_to_idx.get(nid)) |idx| try ordered_indices.append(alloc, idx);
                    }
                }
            }
            if (fwd_ids.items.len > 0) {
                const fw = try dag.computeWaves(alloc, fwd_ids.items, fwd_edges);
                defer {
                    for (fw) |w| alloc.free(w);
                    alloc.free(fw);
                }
                for (fw) |w| {
                    for (w) |nid| {
                        if (id_to_idx.get(nid)) |idx| try ordered_indices.append(alloc, idx);
                    }
                }
            }

            const c_cnt = @min(@max(cfg.canary_count, 1), ordered_indices.items.len);
            try labels.append(alloc, try alloc.dupe(u8, "canary"));
            if (c_cnt < ordered_indices.items.len) {
                try labels.append(alloc, try alloc.dupe(u8, "fleet"));
                for (ordered_indices.items[c_cnt..]) |idx| {
                    wave_of[idx] = 1;
                }
            }
        },
        .by_region, .by_account => {
            var key_to_wave: std.StringHashMapUnmanaged(usize) = .{};
            defer key_to_wave.deinit(alloc);
            var keys: std.ArrayList([]const u8) = .empty;
            defer keys.deinit(alloc);

            for (muts.items) |m| {
                const key = if (cfg.mode == .by_region) m.region else m.account_id;
                const gop = try key_to_wave.getOrPut(alloc, key);
                if (!gop.found_existing) {
                    gop.value_ptr.* = 0;
                    try keys.append(alloc, key);
                }
            }
            std.mem.sort([]const u8, keys.items, {}, struct {
                fn lt(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            }.lt);

            const pfx = if (cfg.mode == .by_region) "region:" else "account:";
            for (keys.items, 0..) |k, wi| {
                try key_to_wave.put(alloc, k, wi);
                try labels.append(alloc, try std.fmt.allocPrint(alloc, "{s}{s}", .{ pfx, k }));
            }
            for (muts.items, 0..) |m, i| {
                const key = if (cfg.mode == .by_region) m.region else m.account_id;
                wave_of[i] = key_to_wave.get(key).?;
            }
        },
        .by_env => {
            var present: [4]bool = .{ false, false, false, false };
            for (muts.items) |m| present[envRank(m.node_id)] = true;
            var rank_to_wave: [4]usize = .{ 0, 0, 0, 0 };
            for (0..4) |r_idx| {
                if (!present[r_idx]) continue;
                rank_to_wave[r_idx] = labels.items.len;
                try labels.append(alloc, try alloc.dupe(u8, envLabel(@intCast(r_idx))));
            }
            for (muts.items, 0..) |m, i| {
                wave_of[i] = rank_to_wave[envRank(m.node_id)];
            }
        },
    }

    // Fixed-point cross-wave DAG relaxation:
    // - Forward edges (u -> v): dependent v must run in a wave >= upstream u (when neither is pure DELETE).
    // - Reverse edges (dep -> upstream): upstream DELETE must run in a wave >= dependent dep.
    if (labels.items.len > 1) {
        var iter: usize = 0;
        while (iter < muts.items.len) : (iter += 1) {
            var changed = false;
            for (fwd_edges) |e| {
                const u = id_to_idx.get(e.from) orelse continue;
                const v = id_to_idx.get(e.to) orelse continue;
                if (muts.items[u].action != .DELETE and muts.items[v].action != .DELETE) {
                    if (wave_of[v] < wave_of[u]) {
                        wave_of[v] = wave_of[u];
                        changed = true;
                    }
                }
            }
            for (rev_edges) |e| {
                const dep = id_to_idx.get(e.from) orelse continue;
                const upstream = id_to_idx.get(e.to) orelse continue;
                const upstream_node = muts.items[upstream];
                const upstream_destroys = upstream_node.action == .DELETE or
                    (upstream_node.action == .REPLACE and upstream_node.prior_state_json != null);
                if (upstream_destroys) {
                    if (wave_of[upstream] < wave_of[dep]) {
                        wave_of[upstream] = wave_of[dep];
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }
    }

    var waves: std.ArrayList(RolloutWave) = .empty;
    errdefer {
        for (waves.items) |*w| w.deinit(alloc);
        waves.deinit(alloc);
    }

    for (labels.items, 0..) |lbl, wi| {
        var count: usize = 0;
        for (wave_of) |w| {
            if (w == wi) count += 1;
        }
        if (count == 0) continue;

        var ids = try alloc.alloc([]const u8, count);
        var filled: usize = 0;
        errdefer {
            for (ids[0..filled]) |s| alloc.free(s);
            alloc.free(ids);
        }
        for (muts.items, 0..) |m, i| {
            if (wave_of[i] == wi) {
                ids[filled] = try alloc.dupe(u8, m.node_id);
                filled += 1;
            }
        }
        try waves.append(alloc, .{
            .label = try alloc.dupe(u8, lbl),
            .node_ids = ids,
        });
    }

    return try waves.toOwnedSlice(alloc);
}

/// ============================================================================
/// 3. Netflix Chaos Monkey & Exponential-Backoff Retry Engine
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

test "resilience: Stripe request fingerprint determinism" {
    const fp1 = computeRequestFingerprint("apply", "{\"nodes\":[]}", "policy");
    const fp2 = computeRequestFingerprint("apply", "{\"nodes\":[]}", "policy");
    const fp3 = computeRequestFingerprint("apply", "{\"nodes\":[1]}", "policy");
    try std.testing.expectEqualStrings(&fp1, &fp2);
    try std.testing.expect(!std.mem.eql(u8, &fp1, &fp3));
}
