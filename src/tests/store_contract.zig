const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const sqlite_mod = @import("../store/sqlite.zig");
const migrate_mod = @import("../store/migrate.zig");

/// Backend-agnostic GraphStore contract suite.
/// Must pass identically against both SqliteStore and PostgresStore so SQLite/Postgres
/// semantics can never silently diverge (e.g., moveNode edge preservation, reconcile_pauses,
/// fencing-token enforcement, observer heartbeats, and idempotency TTLs).
pub fn runGraphStoreContractSuite(
    alloc: Allocator,
    io: Io,
    store_a: gs.GraphStore,
    store_b: gs.GraphStore,
) !void {
    // 1. Node upsert, getNode, getNodesByIds, listNodesByAccount, provider_version preservation.
    const seed_nodes = [_]gs.NodeRecord{
        .{
            .node_id = "contract/vpc",
            .account_id = "111122223333",
            .region = "eu-north-1",
            .provider_key = "aws:acct1",
            .provider_version = "6.75.0",
            .type_name = "aws_vpc",
            .schema_version = 1,
            .desired_config_json = "{\"cidr_block\":\"10.0.0.0/16\"}",
            .live_state_json = "{\"id\":\"vpc-contract\"}",
            .private_state_blob = "eyJ2IjoxfQ==",
            .identity_json = "{\"arn\":\"arn:aws:ec2:eu-north-1:111122223333:vpc/vpc-contract\"}",
            .status = .CLEAN,
            .last_observed_at = 1000,
        },
        .{
            .node_id = "contract/sub",
            .account_id = "111122223333",
            .region = "eu-north-1",
            .provider_key = "aws:acct1",
            .provider_version = "6.75.0",
            .type_name = "aws_subnet",
            .schema_version = 1,
            .desired_config_json = "{\"cidr_block\":\"10.0.1.0/24\"}",
            .live_state_json = "{\"id\":\"sub-contract\"}",
            .status = .CLEAN,
            .last_observed_at = 1000,
        },
        .{
            .node_id = "contract/other",
            .account_id = "222233334444",
            .region = "us-east-1",
            .provider_key = "aws:acct2",
            .type_name = "aws_s3_bucket",
            .live_state_json = "{\"id\":\"bkt-contract\"}",
            .status = .CLEAN,
            .last_observed_at = 1000,
        },
    };
    try store_a.upsertNodesBatch(&seed_nodes);

    {
        var vpc = (try store_a.getNode(alloc, "contract/vpc")).?;
        defer vpc.deinit(alloc);
        try std.testing.expectEqualStrings("6.75.0", vpc.provider_version.?);
        try std.testing.expectEqualStrings("eyJ2IjoxfQ==", vpc.private_state_blob.?);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, vpc.status);
    }

    {
        const subset = try store_a.getNodesByIds(alloc, &.{ "contract/vpc", "contract/other" });
        defer {
            for (subset) |*n| n.deinit(alloc);
            alloc.free(subset);
        }
        try std.testing.expectEqual(@as(usize, 2), subset.len);
    }

    {
        const acct2 = try store_a.listNodesByAccount(alloc, "222233334444");
        defer {
            for (acct2) |*n| n.deinit(alloc);
            alloc.free(acct2);
        }
        try std.testing.expectEqual(@as(usize, 1), acct2.len);
        try std.testing.expectEqualStrings("contract/other", acct2[0].node_id);
    }

    // 2. Edges + recursive CTE subgraph + moveNode edge preservation (catches Postgres moveNode regression!).
    try store_a.replaceEdgesForNode("contract/sub", &.{.{
        .from_node_id = "contract/vpc",
        .to_node_id = "contract/sub",
        .edge_kind = "REF_ATTR",
        .ref_path = "vpc_id",
    }});

    try std.testing.expect(try store_a.moveNode("contract/vpc", "contract/vpc_v2"));
    try std.testing.expect((try store_a.getNode(alloc, "contract/vpc")) == null);
    {
        var moved = (try store_a.getNode(alloc, "contract/vpc_v2")).?;
        defer moved.deinit(alloc);
        try std.testing.expectEqualStrings("{\"id\":\"vpc-contract\"}", moved.live_state_json.?);
    }
    // Dependency edge MUST survive moveNode so subgraph locking from vpc_v2 still locks contract/sub!
    {
        const sub = try store_a.computeSubgraph(alloc, &.{"contract/vpc_v2"});
        defer {
            for (sub) |id| alloc.free(id);
            alloc.free(sub);
        }
        try std.testing.expectEqual(@as(usize, 2), sub.len);
    }
    // Moving onto an existing node with live state must refuse cleanly (return false).
    try std.testing.expect(!(try store_a.moveNode("contract/vpc_v2", "contract/sub")));

    // 3. Disjoint subgraph leases, collision rejection, renewLease, WAL intent, and zombie writer fencing.
    var lease_a = try store_a.acquireSubgraphLease(alloc, &.{"contract/vpc_v2"}, "contract-run-a", 2000, 30);
    defer lease_a.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), lease_a.locked_node_ids.len);
    try std.testing.expect(try store_a.hasActiveLeases(2010));

    var lease_other = try store_b.acquireSubgraphLease(alloc, &.{"contract/other"}, "contract-run-other", 2000, 30);
    defer lease_other.deinit(alloc);
    try std.testing.expect(lease_other.fencing_token > 0);

    try std.testing.expectError(
        error.SubgraphLocked,
        store_b.acquireSubgraphLease(alloc, &.{"contract/sub"}, "contract-run-collide", 2010, 30),
    );

    try store_a.renewLease("contract-run-a", lease_a.fencing_token, 2020, 30);
    try store_a.beginApplyIntent("contract-intent-a", "contract-run-a", "contract/vpc_v2", lease_a.fencing_token, .UPDATE, "{\"v\":2}", 2021);

    // Observer cannot clobber IN_FLIGHT node while lease is active.
    try store_b.updateObservedState("contract/vpc_v2", "{\"id\":\"clobber\"}", null, null, .DRIFTED, 2025);
    try store_b.markNodeStatus("contract/vpc_v2", .DRIFTED, 2025);
    {
        var inf = (try store_b.getNode(alloc, "contract/vpc_v2")).?;
        defer inf.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.IN_FLIGHT, inf.status);
    }

    // After lease expires at t=2050, listExpiredInFlight surfaces contract/vpc_v2 and runner B takes over.
    {
        const expired = try store_b.listExpiredInFlight(alloc, 2055);
        defer {
            for (expired) |*r| r.deinit(alloc);
            alloc.free(expired);
        }
        try std.testing.expectEqual(@as(usize, 1), expired.len);
        try std.testing.expectEqualStrings("contract/vpc_v2", expired[0].node.node_id);
        try std.testing.expectEqual(gs.WalOperation.UPDATE, expired[0].operation);
    }

    var lease_b = try store_b.acquireSubgraphLease(alloc, &.{"contract/vpc_v2"}, "contract-run-b", 2060, 30);
    defer lease_b.deinit(alloc);
    try std.testing.expect(lease_b.fencing_token > lease_a.fencing_token);
    try store_b.beginApplyIntent("contract-intent-b", "contract-run-b", "contract/vpc_v2", lease_b.fencing_token, .UPDATE, "{\"v\":3}", 2061);
    try store_b.commitApplyIntent("contract-intent-b", "contract/vpc_v2", lease_b.fencing_token, "{\"v\":3}", "{\"id\":\"vpc-v3\"}", "eyJ2IjozfQ==", null, 2, "6.76.0", 2062);

    // Zombie writer with stale fencing token MUST fail closed.
    try std.testing.expectError(
        error.FencingTokenMismatch,
        store_a.commitApplyIntent("contract-intent-a", "contract/vpc_v2", lease_a.fencing_token, "{}", "{\"id\":\"stale\"}", null, null, 1, null, 2063),
    );
    try store_b.releaseLease("contract-run-b");
    try store_b.releaseLease("contract-run-other");

    // 4. Observer heartbeats + fail-safe error invalidation.
    try std.testing.expect(!(try store_a.hasActiveObserver(3000)));
    try store_a.recordObserverHeartbeat("obs-1", "poll", false, 3000, 3000, 120);
    try std.testing.expect(try store_a.hasActiveObserver(3050));
    try store_a.recordObserverHeartbeat("obs-1", "error", false, 0, 0, 0);
    try std.testing.expect(!(try store_a.hasActiveObserver(3051)));

    // 5. Reconcile pauses lifecycle + TTL expiry + clear.
    try store_a.setReconcilePause("contract/", "INC-CONTRACT", 4000, 600);
    {
        const active = try store_a.listActiveReconcilePauses(alloc, 4100);
        defer {
            for (active) |*p| p.deinit(alloc);
            alloc.free(active);
        }
        try std.testing.expectEqual(@as(usize, 1), active.len);
        try std.testing.expectEqualStrings("contract/", active[0].prefix);
        try std.testing.expectEqualStrings("INC-CONTRACT", active[0].reason);
    }
    {
        const expired = try store_a.listActiveReconcilePauses(alloc, 4601);
        defer {
            for (expired) |*p| p.deinit(alloc);
            alloc.free(expired);
        }
        try std.testing.expectEqual(@as(usize, 0), expired.len);
    }

    // 6. Idempotency key lifecycle: acquire, in-progress reject, fingerprint conflict, complete, replay.
    var idem1 = try store_a.beginIdempotencyKey(alloc, "contract-idem", "fp-a", "run-i1", 5000, 30);
    defer idem1.deinit(alloc);
    try std.testing.expect(idem1 == .acquired);
    try std.testing.expectError(error.IdempotencyKeyInProgress, store_b.beginIdempotencyKey(alloc, "contract-idem", "fp-a", "run-i2", 5010, 30));
    try std.testing.expectError(error.IdempotencyKeyConflict, store_b.beginIdempotencyKey(alloc, "contract-idem", "fp-WRONG", "run-i2", 5010, 30));
    try store_a.completeIdempotencyKey("contract-idem", "run-i1", "COMPLETED", "COMPLETED", "{\"created\":1}", 5015, 3600);
    var idem_rep = try store_b.beginIdempotencyKey(alloc, "contract-idem", "fp-a", "run-i3", 5020, 30);
    defer idem_rep.deinit(alloc);
    try std.testing.expect(idem_rep == .replayed);
    try std.testing.expectEqualStrings("{\"created\":1}", idem_rep.replayed);

    // 7. Migration parity into fresh SQLite destination (verifies nodes, edges, WAL, idempotency, AND reconcile_pauses!).
    const now_sec: i64 = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, 1_000_000_000));
    try store_a.setReconcilePause("prod/", "INC-MIGRATE", now_sec, 3600);
    const dst_s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const dst = dst_s.graphStore();
    defer dst.deinit();
    const mrep = try migrate_mod.migrateStore(alloc, io, store_a, dst);
    try std.testing.expect(mrep.parity.in_sync);
    try std.testing.expect(mrep.reconcile_pauses_copied >= 1);
    const dst_pauses = try dst.listActiveReconcilePauses(alloc, now_sec + 1);
    defer {
        for (dst_pauses) |*p| p.deinit(alloc);
        alloc.free(dst_pauses);
    }
    try std.testing.expectEqual(@as(usize, 1), dst_pauses.len);
    try std.testing.expectEqualStrings("prod/", dst_pauses[0].prefix);

    // 8. forgetNode cleans node + edges.
    try store_a.forgetNode("contract/sub");
    try std.testing.expect((try store_a.getNode(alloc, "contract/sub")) == null);
    try store_a.clearReconcilePause(null);
}

test "GraphStore contract suite passes on SqliteStore" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const s = try sqlite_mod.SqliteStore.open(alloc, io, ":memory:");
    const store = s.graphStore();
    defer store.deinit();

    try runGraphStoreContractSuite(alloc, io, store, store);
}

test "NodeStatus and WalOperation fail closed on unknown database strings" {
    try std.testing.expectError(error.DatabaseError, gs.NodeStatus.fromString("CORRUPTED"));
    try std.testing.expectError(error.DatabaseError, gs.NodeStatus.fromString(""));
    try std.testing.expectError(error.DatabaseError, gs.WalOperation.fromString("REPLACE"));
    try std.testing.expectError(error.DatabaseError, gs.WalOperation.fromString(""));
    try std.testing.expectEqual(gs.NodeStatus.CLEAN, try gs.NodeStatus.fromString("CLEAN"));
    try std.testing.expectEqual(gs.WalOperation.DELETE, try gs.WalOperation.fromString("DELETE"));
}
