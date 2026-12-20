const std = @import("std");
const Allocator = std.mem.Allocator;

pub const DagError = error{
    CycleDetected,
    OutOfMemory,
};

pub const Edge = struct {
    from: []const u8,
    to: []const u8,
};

/// Returns node IDs in deterministic topological order (dependencies before dependents).
/// Detects cycles and returns `error.CycleDetected`.
pub fn topoSort(alloc: Allocator, node_ids: []const []const u8, edges: []const Edge) DagError![][]const u8 {
    var in_degree: std.StringHashMapUnmanaged(usize) = .{};
    defer in_degree.deinit(alloc);

    var adj: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{};
    defer {
        var it = adj.valueIterator();
        while (it.next()) |list| list.deinit(alloc);
        adj.deinit(alloc);
    }

    for (node_ids) |id| {
        try in_degree.put(alloc, id, 0);
        try adj.put(alloc, id, .empty);
    }

    for (edges) |e| {
        if (!in_degree.contains(e.from) or !in_degree.contains(e.to)) continue;
        if (std.mem.eql(u8, e.from, e.to)) return error.CycleDetected;
        const list = adj.getPtr(e.from).?;
        // Avoid duplicate edges inflating in-degree.
        var dup = false;
        for (list.items) |existing| {
            if (std.mem.eql(u8, existing, e.to)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            try list.append(alloc, e.to);
            in_degree.getPtr(e.to).?.* += 1;
        }
    }

    var ready: std.ArrayList([]const u8) = .empty;
    defer ready.deinit(alloc);

    for (node_ids) |id| {
        if (in_degree.get(id).? == 0) {
            try ready.append(alloc, id);
        }
    }
    sortStrings(ready.items);

    var result: std.ArrayList([]const u8) = .empty;
    errdefer result.deinit(alloc);

    while (ready.items.len > 0) {
        const cur = ready.orderedRemove(0);
        try result.append(alloc, cur);

        const neighbors = adj.get(cur).?;
        var added = false;
        for (neighbors.items) |nxt| {
            const deg_ptr = in_degree.getPtr(nxt).?;
            deg_ptr.* -= 1;
            if (deg_ptr.* == 0) {
                try ready.append(alloc, nxt);
                added = true;
            }
        }
        if (added) sortStrings(ready.items);
    }

    if (result.items.len != node_ids.len) {
        return error.CycleDetected;
    }
    return try result.toOwnedSlice(alloc);
}

/// Groups nodes into parallel execution waves: all nodes in wave `k` have their
/// dependencies satisfied by waves `0..k-1`, so every node inside a wave can execute concurrently.
pub fn computeWaves(alloc: Allocator, node_ids: []const []const u8, edges: []const Edge) DagError![][][]const u8 {
    var in_degree: std.StringHashMapUnmanaged(usize) = .{};
    defer in_degree.deinit(alloc);

    var adj: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{};
    defer {
        var it = adj.valueIterator();
        while (it.next()) |list| list.deinit(alloc);
        adj.deinit(alloc);
    }

    for (node_ids) |id| {
        try in_degree.put(alloc, id, 0);
        try adj.put(alloc, id, .empty);
    }

    for (edges) |e| {
        if (!in_degree.contains(e.from) or !in_degree.contains(e.to)) continue;
        if (std.mem.eql(u8, e.from, e.to)) return error.CycleDetected;
        const list = adj.getPtr(e.from).?;
        var dup = false;
        for (list.items) |existing| {
            if (std.mem.eql(u8, existing, e.to)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            try list.append(alloc, e.to);
            in_degree.getPtr(e.to).?.* += 1;
        }
    }

    var current: std.ArrayList([]const u8) = .empty;
    defer current.deinit(alloc);
    for (node_ids) |id| {
        if (in_degree.get(id).? == 0) try current.append(alloc, id);
    }

    var waves: std.ArrayList([][]const u8) = .empty;
    errdefer {
        for (waves.items) |w| alloc.free(w);
        waves.deinit(alloc);
    }

    var visited: usize = 0;
    while (current.items.len > 0) {
        sortStrings(current.items);
        const wave = try alloc.dupe([]const u8, current.items);
        try waves.append(alloc, wave);
        visited += wave.len;

        current.clearRetainingCapacity();
        for (wave) |cur| {
            for (adj.get(cur).?.items) |nxt| {
                const deg = in_degree.getPtr(nxt).?;
                deg.* -= 1;
                if (deg.* == 0) {
                    try current.append(alloc, nxt);
                }
            }
        }
    }

    if (visited != node_ids.len) return error.CycleDetected;
    return try waves.toOwnedSlice(alloc);
}

/// Computes all transitive downstream dependents of `seeds` (including `seeds`).
pub fn transitiveDependents(
    alloc: Allocator,
    seeds: []const []const u8,
    edges: []const Edge,
) Allocator.Error![][]const u8 {
    var visited: std.StringHashMapUnmanaged(void) = .{};
    defer visited.deinit(alloc);

    var queue: std.ArrayList([]const u8) = .empty;
    defer queue.deinit(alloc);

    for (seeds) |s| {
        if (!visited.contains(s)) {
            try visited.put(alloc, s, {});
            try queue.append(alloc, s);
        }
    }

    var idx: usize = 0;
    while (idx < queue.items.len) : (idx += 1) {
        const cur = queue.items[idx];
        for (edges) |e| {
            if (std.mem.eql(u8, e.from, cur) and !visited.contains(e.to)) {
                try visited.put(alloc, e.to, {});
                try queue.append(alloc, e.to);
            }
        }
    }

    const out = try alloc.dupe([]const u8, queue.items);
    sortStrings(out);
    return out;
}

/// Maps a Terraform AWS resource type name (e.g. `aws_s3_bucket`, `aws_vpc`, `aws_organizations_organizational_unit`)
/// to its logical AWS API service bucket (`s3`, `ec2`, `organizations`, `iam`, etc.) for per-(account, service) throttling.
pub fn extractAwsService(type_name: []const u8) []const u8 {
    const rest = if (std.mem.startsWith(u8, type_name, "aws_"))
        type_name[4..]
    else
        return type_name;

    // EC2 networking resources share the EC2 API rate-limit bucket in AWS.
    const ec2_prefixes = [_][]const u8{
        "vpc",
        "subnet",
        "route",
        "internet_gateway",
        "nat_gateway",
        "security_group",
        "network_acl",
        "eip",
        "instance",
        "ec2",
    };
    for (ec2_prefixes) |p| {
        if (std.mem.startsWith(u8, rest, p)) return "ec2";
    }

    if (std.mem.indexOfScalar(u8, rest, '_')) |u| {
        return rest[0..u];
    }
    return rest;
}

fn sortStrings(items: [][]const u8) void {
    std.mem.sort([]const u8, items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
}

test "DAG topoSort, cycle detection, and parallel waves" {
    const alloc = std.testing.allocator;
    const nodes = [_][]const u8{ "route", "subnet", "vpc", "igw" };
    const edges = [_]Edge{
        .{ .from = "vpc", .to = "subnet" },
        .{ .from = "vpc", .to = "igw" },
        .{ .from = "igw", .to = "route" },
    };

    const sorted = try topoSort(alloc, &nodes, &edges);
    defer alloc.free(sorted);
    try std.testing.expectEqualStrings("vpc", sorted[0]);
    var pos_igw: usize = 0;
    var pos_route: usize = 0;
    var pos_subnet: usize = 0;
    for (sorted, 0..) |s, idx| {
        if (std.mem.eql(u8, s, "igw")) pos_igw = idx;
        if (std.mem.eql(u8, s, "route")) pos_route = idx;
        if (std.mem.eql(u8, s, "subnet")) pos_subnet = idx;
    }
    try std.testing.expect(pos_igw < pos_route);
    try std.testing.expect(pos_subnet > 0);

    const waves = try computeWaves(alloc, &nodes, &edges);
    defer {
        for (waves) |w| alloc.free(w);
        alloc.free(waves);
    }
    try std.testing.expectEqual(@as(usize, 3), waves.len);
    try std.testing.expectEqual(@as(usize, 1), waves[0].len); // vpc
    try std.testing.expectEqual(@as(usize, 2), waves[1].len); // igw, subnet in parallel
    try std.testing.expectEqual(@as(usize, 1), waves[2].len); // route

    const cyclic = [_]Edge{
        .{ .from = "vpc", .to = "subnet" },
        .{ .from = "subnet", .to = "vpc" },
    };
    try std.testing.expectError(error.CycleDetected, topoSort(alloc, &nodes, &cyclic));

    try std.testing.expectEqualStrings("ec2", extractAwsService("aws_subnet"));
    try std.testing.expectEqualStrings("s3", extractAwsService("aws_s3_bucket"));
    try std.testing.expectEqualStrings("organizations", extractAwsService("aws_organizations_organizational_unit"));
}
