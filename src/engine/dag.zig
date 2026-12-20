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

const IndexedGraph = struct {
    in_degree: []u32,
    adj: []std.ArrayList(u32),

    fn init(alloc: Allocator, node_ids: []const []const u8, edges: []const Edge) DagError!IndexedGraph {
        const n = node_ids.len;
        var id_to_idx: std.StringHashMapUnmanaged(u32) = .{};
        defer id_to_idx.deinit(alloc);
        try id_to_idx.ensureTotalCapacity(alloc, @intCast(n));

        for (node_ids, 0..) |id, i| {
            id_to_idx.putAssumeCapacity(id, @intCast(i));
        }

        const in_degree = try alloc.alloc(u32, n);
        errdefer alloc.free(in_degree);
        @memset(in_degree, 0);

        const adj = try alloc.alloc(std.ArrayList(u32), n);
        errdefer {
            for (adj) |*list| list.deinit(alloc);
            alloc.free(adj);
        }
        for (adj) |*list| list.* = .empty;

        var seen_edges: std.AutoHashMapUnmanaged(u64, void) = .{};
        defer seen_edges.deinit(alloc);
        try seen_edges.ensureTotalCapacity(alloc, @intCast(edges.len));

        for (edges) |e| {
            const u = id_to_idx.get(e.from) orelse continue;
            const v = id_to_idx.get(e.to) orelse continue;
            if (u == v) return error.CycleDetected;
            const key: u64 = (@as(u64, u) << 32) | @as(u64, v);
            const gop = seen_edges.getOrPutAssumeCapacity(key);
            if (!gop.found_existing) {
                try adj[u].append(alloc, v);
                in_degree[v] += 1;
            }
        }

        return .{ .in_degree = in_degree, .adj = adj };
    }

    fn deinit(self: *IndexedGraph, alloc: Allocator) void {
        alloc.free(self.in_degree);
        for (self.adj) |*list| list.deinit(alloc);
        alloc.free(self.adj);
    }
};

/// Binary min-heap of node indices ordered lexicographically by `node_ids[idx]`.
const IndexMinHeap = struct {
    items: std.ArrayList(u32) = .empty,
    node_ids: []const []const u8,

    fn deinit(self: *IndexMinHeap, alloc: Allocator) void {
        self.items.deinit(alloc);
    }

    fn less(self: *const IndexMinHeap, a: u32, b: u32) bool {
        return std.mem.order(u8, self.node_ids[a], self.node_ids[b]) == .lt;
    }

    fn push(self: *IndexMinHeap, alloc: Allocator, idx: u32) Allocator.Error!void {
        try self.items.append(alloc, idx);
        var i = self.items.items.len - 1;
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (!self.less(self.items.items[i], self.items.items[parent])) break;
            std.mem.swap(u32, &self.items.items[i], &self.items.items[parent]);
            i = parent;
        }
    }

    fn pop(self: *IndexMinHeap) ?u32 {
        if (self.items.items.len == 0) return null;
        const top = self.items.items[0];
        const last = self.items.pop().?;
        if (self.items.items.len > 0) {
            self.items.items[0] = last;
            var i: usize = 0;
            const len = self.items.items.len;
            while (true) {
                const left = 2 * i + 1;
                const right = 2 * i + 2;
                var smallest = i;
                if (left < len and self.less(self.items.items[left], self.items.items[smallest])) {
                    smallest = left;
                }
                if (right < len and self.less(self.items.items[right], self.items.items[smallest])) {
                    smallest = right;
                }
                if (smallest == i) break;
                std.mem.swap(u32, &self.items.items[i], &self.items.items[smallest]);
                i = smallest;
            }
        }
        return top;
    }
};

/// Returns node IDs in deterministic topological order (dependencies before dependents)
/// in O((V + E) log V) time. Detects cycles and returns `error.CycleDetected`.
pub fn topoSort(alloc: Allocator, node_ids: []const []const u8, edges: []const Edge) DagError![][]const u8 {
    var g = try IndexedGraph.init(alloc, node_ids, edges);
    defer g.deinit(alloc);

    var heap = IndexMinHeap{ .node_ids = node_ids };
    defer heap.deinit(alloc);

    for (g.in_degree, 0..) |deg, i| {
        if (deg == 0) try heap.push(alloc, @intCast(i));
    }

    var result = try alloc.alloc([]const u8, node_ids.len);
    errdefer alloc.free(result);
    var out_len: usize = 0;

    while (heap.pop()) |u| {
        result[out_len] = node_ids[u];
        out_len += 1;
        for (g.adj[u].items) |v| {
            g.in_degree[v] -= 1;
            if (g.in_degree[v] == 0) {
                try heap.push(alloc, v);
            }
        }
    }

    if (out_len != node_ids.len) return error.CycleDetected;
    return result;
}

/// Groups nodes into parallel execution waves in O((V + E) log V) time: all nodes in wave `k`
/// have their dependencies satisfied by waves `0..k-1`, so every node inside a wave can run concurrently.
pub fn computeWaves(alloc: Allocator, node_ids: []const []const u8, edges: []const Edge) DagError![][][]const u8 {
    var g = try IndexedGraph.init(alloc, node_ids, edges);
    defer g.deinit(alloc);

    var current: std.ArrayList(u32) = .empty;
    defer current.deinit(alloc);
    var next: std.ArrayList(u32) = .empty;
    defer next.deinit(alloc);

    for (g.in_degree, 0..) |deg, i| {
        if (deg == 0) try current.append(alloc, @intCast(i));
    }

    var waves: std.ArrayList([][]const u8) = .empty;
    errdefer {
        for (waves.items) |w| alloc.free(w);
        waves.deinit(alloc);
    }

    var visited: usize = 0;
    while (current.items.len > 0) {
        const wave = try alloc.alloc([]const u8, current.items.len);
        for (current.items, 0..) |u, idx| wave[idx] = node_ids[u];
        sortStrings(wave);
        try waves.append(alloc, wave);
        visited += wave.len;

        next.clearRetainingCapacity();
        for (current.items) |u| {
            for (g.adj[u].items) |v| {
                g.in_degree[v] -= 1;
                if (g.in_degree[v] == 0) {
                    try next.append(alloc, v);
                }
            }
        }
        std.mem.swap(std.ArrayList(u32), &current, &next);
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
    var adj: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{};
    defer {
        var it = adj.valueIterator();
        while (it.next()) |l| l.deinit(alloc);
        adj.deinit(alloc);
    }
    for (edges) |e| {
        const gop = try adj.getOrPut(alloc, e.from);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(alloc, e.to);
    }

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
        if (adj.get(cur)) |neighbors| {
            for (neighbors.items) |nxt| {
                if (!visited.contains(nxt)) {
                    try visited.put(alloc, nxt, {});
                    try queue.append(alloc, nxt);
                }
            }
        }
    }

    const out = try alloc.dupe([]const u8, queue.items);
    sortStrings(out);
    return out;
}

/// Maps any Terraform/OpenTofu resource type name to its logical API service bucket for
/// per-(account, service) rate-limit isolation:
/// - AWS (`aws_s3_bucket`, `aws_vpc`) -> `s3`, `ec2`, `organizations`, etc.
/// - Other clouds/providers (`google_compute_instance`, `azurerm_storage_account`,
///   `cloudflare_record`, `kubernetes_deployment_v1`) -> `<provider>_<service>`
///   (`google_compute`, `azurerm_storage`, `cloudflare_record`, `kubernetes_deployment`).
pub fn extractProviderService(type_name: []const u8) []const u8 {
    if (std.mem.startsWith(u8, type_name, "aws_")) {
        const rest = type_name[4..];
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

    // Generic `<provider>_<service>_...` -> `<provider>_<service>`.
    if (std.mem.indexOfScalar(u8, type_name, '_')) |first_u| {
        const after_first = first_u + 1;
        if (std.mem.indexOfScalarPos(u8, type_name, after_first, '_')) |second_u| {
            return type_name[0..second_u];
        }
    }
    return type_name;
}

/// Backwards-compatible alias for `extractProviderService`.
pub fn extractAwsService(type_name: []const u8) []const u8 {
    return extractProviderService(type_name);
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
    try std.testing.expectEqualStrings("google_compute", extractProviderService("google_compute_instance"));
    try std.testing.expectEqualStrings("azurerm_storage", extractProviderService("azurerm_storage_account"));
    try std.testing.expectEqualStrings("cloudflare_record", extractProviderService("cloudflare_record"));
    try std.testing.expectEqualStrings("kubernetes_deployment", extractProviderService("kubernetes_deployment_v1"));
    try std.testing.expectEqualStrings("random_id", extractProviderService("random_id"));
}
