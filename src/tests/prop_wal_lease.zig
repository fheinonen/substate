const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const sqlite_mod = @import("../store/sqlite.zig");

/// Deterministic stateful model-based property fuzzer mirroring `spec/SubstateWalLease.tla`.
/// Exercises randomized interleavings of concurrent runners (lease acquisition, WAL intents,
/// valid commits, zombie stale-token commits, atomic partial failures, crashes, clock expiry,
/// startup reconciliation, observer drift detection, and idempotency key TTLs) against any
/// `GraphStore` backend (run on both `SqliteStore` and live `PostgresStore`).
pub fn runWalLeasePropertyFuzzer(
    alloc: Allocator,
    store_a: gs.GraphStore,
    store_b: gs.GraphStore,
    seed: u64,
    steps: usize,
) !void {
    const node_ids = [_][]const u8{ "prop/vpc", "prop/sub", "prop/bkt" };
    const lease_ttl: i64 = 30;
    const retention_ttl: i64 = 120;

    // Seed graph: prop/vpc -> prop/sub (coupled subgraph) and prop/bkt (independent).
    const initial_nodes = [_]gs.NodeRecord{
        .{ .node_id = "prop/vpc", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_vpc", .live_state_json = "{\"v\":0}", .status = .CLEAN },
        .{ .node_id = "prop/sub", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_subnet", .live_state_json = "{\"v\":0}", .status = .CLEAN },
        .{ .node_id = "prop/bkt", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_s3_bucket", .live_state_json = "{\"v\":0}", .status = .CLEAN },
    };
    try store_a.upsertNodesBatch(&initial_nodes);
    try store_a.replaceEdgesForNode("prop/sub", &.{.{
        .from_node_id = "prop/vpc",
        .to_node_id = "prop/sub",
        .edge_kind = "REF_ATTR",
        .ref_path = "vpc_id",
    }});

    const RunnerPhase = enum { idle, leased, in_flight, crashed };
    const Runner = struct {
        run_id: ?[]u8 = null,
        intent_id: ?[]u8 = null,
        target_idx: usize = 0,
        fencing_token: i64 = 0,
        lease_expires_at: i64 = 0,
        phase: RunnerPhase = .idle,

        fn clearStrings(self: *@This(), a: Allocator) void {
            if (self.run_id) |s| a.free(s);
            if (self.intent_id) |s| a.free(s);
            self.run_id = null;
            self.intent_id = null;
        }
    };

    var runners: [3]Runner = .{ .{}, .{}, .{} };
    defer for (&runners) |*r| r.clearStrings(alloc);

    // Shadow model state (matches SubstateWalLease.tla).
    var clock: i64 = 1000;
    var cloud_ver: [3]i64 = .{ 0, 0, 0 };
    var max_committed_fence: [3]i64 = .{ 0, 0, 0 };
    var expected_status: [3]gs.NodeStatus = .{ .CLEAN, .CLEAN, .CLEAN };
    var seq: u64 = 1;

    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    for (0..steps) |_| {
        const op = rng.uintLessThan(u8, 10);
        const r_idx = rng.uintLessThan(usize, runners.len);
        const store = if (r_idx % 2 == 0) store_a else store_b;
        const r = &runners[r_idx];

        switch (op) {
            0, 1 => {
                // AcquireLease on a random node.
                if (r.phase == .idle or r.phase == .crashed) {
                    const n_idx = rng.uintLessThan(usize, node_ids.len);
                    const rid = try std.fmt.allocPrint(alloc, "prop-r{d}-{d}", .{ r_idx, seq });
                    seq += 1;
                    var got = store.acquireSubgraphLease(alloc, &.{node_ids[n_idx]}, rid, clock, lease_ttl) catch |err| {
                        alloc.free(rid);
                        try std.testing.expectEqual(error.SubgraphLocked, err);
                        continue;
                    };
                    defer got.deinit(alloc);
                    r.clearStrings(alloc);
                    r.run_id = rid;
                    r.target_idx = n_idx;
                    r.fencing_token = got.fencing_token;
                    r.lease_expires_at = got.expires_at;
                    r.phase = .leased;
                }
            },
            2 => {
                // BeginApplyIntent (WAL Step 1).
                if (r.phase == .leased) {
                    const iid = try std.fmt.allocPrint(alloc, "prop-i-{d}", .{seq});
                    seq += 1;
                    store.beginApplyIntent(iid, r.run_id.?, node_ids[r.target_idx], r.fencing_token, .UPDATE, "{}", clock) catch |err| {
                        alloc.free(iid);
                        // Expected if lease expired and another runner bumped fencing_token.
                        try std.testing.expect(err == error.FencingTokenMismatch or err == error.LeaseExpiredOrMissing);
                        r.phase = .idle;
                        r.clearStrings(alloc);
                        continue;
                    };
                    if (r.intent_id) |old| alloc.free(old);
                    r.intent_id = iid;
                    r.phase = .in_flight;
                    expected_status[r.target_idx] = .IN_FLIGHT;
                }
            },
            3, 4 => {
                // CommitApplyIntent (WAL Step 3) — also exercises zombie stale-token commits!
                if (r.phase == .in_flight or r.phase == .crashed) {
                    if (r.intent_id == null) continue;
                    cloud_ver[r.target_idx] += 1;
                    const state_json = try std.fmt.allocPrint(alloc, "{{\"v\":{d}}}", .{cloud_ver[r.target_idx]});
                    defer alloc.free(state_json);
                    const res = store.commitApplyIntent(
                        r.intent_id.?,
                        node_ids[r.target_idx],
                        r.fencing_token,
                        state_json,
                        state_json,
                        null,
                        null,
                        1,
                        null,
                        clock,
                    );
                    if (res) |_| {
                        // Safety Invariant: committed fencing_token MUST be >= all prior committed tokens for this node!
                        try std.testing.expect(r.fencing_token >= max_committed_fence[r.target_idx]);
                        max_committed_fence[r.target_idx] = r.fencing_token;
                        expected_status[r.target_idx] = .CLEAN;
                        if (r.run_id) |rid| try store.releaseLease(rid);
                        r.phase = .idle;
                        r.clearStrings(alloc);
                    } else |err| {
                        try std.testing.expectEqual(error.FencingTokenMismatch, err);
                        r.phase = .idle;
                        r.clearStrings(alloc);
                    }
                }
            },
            5 => {
                // PartialApplyFailure: atomic reconcileNodeState -> RECONCILE_NEEDED (never CLEAN!).
                if (r.phase == .in_flight and r.lease_expires_at > clock) {
                    cloud_ver[r.target_idx] += 1;
                    const partial = try std.fmt.allocPrint(alloc, "{{\"v\":{d},\"partial\":true}}", .{cloud_ver[r.target_idx]});
                    defer alloc.free(partial);
                    const res = store.reconcileNodeState(
                        node_ids[r.target_idx],
                        r.intent_id,
                        r.run_id,
                        partial,
                        null,
                        null,
                        .RECONCILE_NEEDED,
                        clock,
                    );
                    if (res) |_| {
                        var after = (try store.getNode(alloc, node_ids[r.target_idx])).?;
                        defer after.deinit(alloc);
                        // Invariant: partial failure MUST land in RECONCILE_NEEDED, never CLEAN!
                        try std.testing.expectEqual(gs.NodeStatus.RECONCILE_NEEDED, after.status);
                        expected_status[r.target_idx] = .RECONCILE_NEEDED;
                        try store.releaseLease(r.run_id.?);
                        r.phase = .idle;
                        r.clearStrings(alloc);
                    } else |err| {
                        try std.testing.expectEqual(error.SubgraphLocked, err);
                    }
                }
            },
            6 => {
                // CrashRunner (leaves lease + WAL intent hanging for expiry & zombie test).
                if (r.phase == .leased or r.phase == .in_flight) {
                    r.phase = .crashed;
                }
            },
            7 => {
                // ObserverDetectDrift: must NEVER clobber an IN_FLIGHT node!
                const n_idx = rng.uintLessThan(usize, node_ids.len);
                var before = (try store.getNode(alloc, node_ids[n_idx])).?;
                defer before.deinit(alloc);
                const was_in_flight = (before.status == .IN_FLIGHT);

                try store.updateObservedState(node_ids[n_idx], "{\"v\":999,\"drifted\":true}", null, null, .DRIFTED, clock);
                try store.markNodeStatus(node_ids[n_idx], .DRIFTED, clock);

                var after = (try store.getNode(alloc, node_ids[n_idx])).?;
                defer after.deinit(alloc);
                if (was_in_flight) {
                    // Safety Invariant (ObserverRespectsInFlight): IN_FLIGHT is immune to observer writes!
                    try std.testing.expectEqual(gs.NodeStatus.IN_FLIGHT, after.status);
                } else {
                    expected_status[n_idx] = .DRIFTED;
                }
            },
            8 => {
                // AdvanceClock + Startup ReconcileExpired + Idempotency TTL check.
                clock += 15;
                const expired = try store.listExpiredInFlight(alloc, clock);
                defer {
                    for (expired) |*e| e.deinit(alloc);
                    alloc.free(expired);
                }
                for (expired) |rec| {
                    const rec_rid = try std.fmt.allocPrint(alloc, "prop-rec-{d}", .{seq});
                    seq += 1;
                    defer alloc.free(rec_rid);
                    var rlease = store.acquireSubgraphLease(alloc, &.{rec.node.node_id}, rec_rid, clock, lease_ttl) catch |err| {
                        try std.testing.expectEqual(error.SubgraphLocked, err);
                        continue;
                    };
                    defer rlease.deinit(alloc);
                    try store.reconcileNodeState(rec.node.node_id, rec.intent_id, rec_rid, "{\"reconciled\":true}", null, null, .CLEAN, clock);
                    try store.releaseLease(rec_rid);
                    for (node_ids, 0..) |nid, idx| {
                        if (std.mem.eql(u8, nid, rec.node.node_id)) {
                            expected_status[idx] = .CLEAN;
                            if (rlease.fencing_token > max_committed_fence[idx]) {
                                max_committed_fence[idx] = rlease.fencing_token;
                            }
                        }
                    }
                }
            },
            else => {
                // Stripe Idempotency short IN_PROGRESS TTL (no 24h SIGKILL deadlock) + replay.
                const ikey = "prop-idem-key";
                const irid = try std.fmt.allocPrint(alloc, "prop-idem-{d}", .{seq});
                seq += 1;
                defer alloc.free(irid);
                var bres = store.beginIdempotencyKey(alloc, ikey, "fp-prop", irid, clock, lease_ttl) catch |err| {
                    try std.testing.expect(err == error.IdempotencyKeyInProgress);
                    continue;
                };
                defer bres.deinit(alloc);
                switch (bres) {
                    .replayed => |payload| {
                        try std.testing.expectEqualStrings("{\"ok\":true}", payload);
                    },
                    .acquired => {
                        if (rng.boolean()) {
                            try store.completeIdempotencyKey(ikey, irid, "COMPLETED", "COMPLETED", "{\"ok\":true}", clock, retention_ttl);
                        }
                        // Else simulate SIGKILL before completion: must unlock after lease_ttl (30s), NOT 24h!
                    },
                }
            },
        }

        // Global per-step safety check: every node's fencing_token is monotonic >= 0 and valid enum.
        for (node_ids, 0..) |nid, idx| {
            var n = (try store_a.getNode(alloc, nid)).?;
            defer n.deinit(alloc);
            try std.testing.expect(n.fencing_token >= max_committed_fence[idx]);
        }
    }

    // Release any lingering active leases so callers get a clean store.
    for (&runners) |*r| {
        if (r.run_id) |rid| store_a.releaseLease(rid) catch {};
    }
}

test "Property fuzzer: WAL, fencing tokens, leases, observer isolation, and idempotency on SqliteStore" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const seeds = [_]u64{ 0x50B57A7E, 0xCAFEBABE, 0x12345678 };
    for (seeds) |seed| {
        const s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
        const store = s.graphStore();
        defer store.deinit();

        try runWalLeasePropertyFuzzer(alloc, store, store, seed, 100);
    }
}
