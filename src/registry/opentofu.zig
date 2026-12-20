const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const OPENTOFU_REGISTRY_BASE = "https://registry.opentofu.org/v1/providers";
pub const DEFAULT_AWS_NAMESPACE = "hashicorp";
pub const DEFAULT_AWS_TYPE = "aws";
pub const DEFAULT_AWS_VERSION = "6.75.0";

pub fn hostOsName() []const u8 {
    return switch (builtin.os.tag) {
        .linux => "linux",
        .macos => "darwin",
        .windows => "windows",
        else => "linux",
    };
}

pub fn hostArchName() []const u8 {
    return switch (builtin.cpu.arch) {
        .x86_64 => "amd64",
        .aarch64 => "arm64",
        else => "amd64",
    };
}

/// Builds the OpenTofu Registry provider download metadata URL:
/// `https://registry.opentofu.org/v1/providers/<namespace>/<type>/<version>/download/<os>/<arch>`
pub fn downloadMetadataUrl(
    alloc: Allocator,
    namespace: []const u8,
    provider_type: []const u8,
    version: []const u8,
) ![]u8 {
    return std.fmt.allocPrint(
        alloc,
        "{s}/{s}/{s}/{s}/download/{s}/{s}",
        .{ OPENTOFU_REGISTRY_BASE, namespace, provider_type, version, hostOsName(), hostArchName() },
    );
}

/// Downloads and caches a pinned provider binary from the OpenTofu Registry via `scripts/fetch-provider.sh`
/// (with SHA256 verification) and returns the resolved executable path.
pub fn fetchProviderBinary(
    alloc: Allocator,
    io: Io,
    namespace: []const u8,
    provider_type: []const u8,
    version: []const u8,
) ![]u8 {
    var child = try std.process.spawn(io, .{
        .argv = &.{ "bash", "scripts/fetch-provider.sh", namespace, provider_type, version },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    errdefer child.kill(io);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);

    if (child.stdout) |stdout_file| {
        var buf: [4096]u8 = undefined;
        while (true) {
            var slices = [_][]u8{&buf};
            const n = stdout_file.readStreaming(io, &slices) catch break;
            if (n == 0) break;
            try out.appendSlice(alloc, buf[0..n]);
        }
        stdout_file.close(io);
        child.stdout = null;
    }

    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return error.ProviderFetchFailed,
        else => return error.ProviderFetchFailed,
    }

    const trimmed = std.mem.trim(u8, out.items, " \r\n\t");
    if (trimmed.len == 0) return error.ProviderFetchFailed;
    return try alloc.dupe(u8, trimmed);
}

pub const Semver = struct {
    major: u64 = 0,
    minor: u64 = 0,
    patch: u64 = 0,
    parts: u8 = 0,
    prerelease: bool = false,

    pub fn cmp(a: Semver, b: Semver) std.math.Order {
        if (a.major != b.major) return std.math.order(a.major, b.major);
        if (a.minor != b.minor) return std.math.order(a.minor, b.minor);
        return std.math.order(a.patch, b.patch);
    }
};

pub fn parseSemver(raw: []const u8) ?Semver {
    var s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return null;
    if (s[0] == 'v' or s[0] == 'V') s = s[1..];
    var prerelease = false;
    if (std.mem.indexOfScalar(u8, s, '+')) |plus| s = s[0..plus];
    if (std.mem.indexOfScalar(u8, s, '-')) |dash| {
        prerelease = true;
        s = s[0..dash];
    }
    var it = std.mem.splitScalar(u8, s, '.');
    const p0 = it.next() orelse return null;
    const major = std.fmt.parseInt(u64, p0, 10) catch return null;
    var minor: u64 = 0;
    var patch: u64 = 0;
    var parts: u8 = 1;
    if (it.next()) |p1| {
        minor = std.fmt.parseInt(u64, p1, 10) catch return null;
        parts = 2;
        if (it.next()) |p2| {
            patch = std.fmt.parseInt(u64, p2, 10) catch return null;
            parts = 3;
        }
    }
    if (it.next() != null) return null;
    return .{ .major = major, .minor = minor, .patch = patch, .parts = parts, .prerelease = prerelease };
}

pub fn isExactPinnedVersion(raw: []const u8) bool {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return false;
    for (s) |ch| {
        if (!std.ascii.isDigit(ch) and ch != '.') return false;
    }
    const sv = parseSemver(s) orelse return false;
    return sv.parts == 3 and !sv.prerelease;
}

/// Evaluates Terraform/OpenTofu version constraint strings such as:
/// `"6.75.0"`, `"= 3.6.0"`, `"~> 3.6"`, `"~> 6.75.0"`, `">= 6.0, < 7.0"`, `"!= 6.74.0"`, or `""`.
pub fn satisfiesConstraint(ver: Semver, constraint_raw: []const u8) bool {
    const trimmed = std.mem.trim(u8, constraint_raw, " \t\r\n");
    if (trimmed.len == 0 or std.mem.eql(u8, trimmed, "latest")) return !ver.prerelease;

    var parts = std.mem.splitScalar(u8, trimmed, ',');
    while (parts.next()) |clause_raw| {
        const clause = std.mem.trim(u8, clause_raw, " \t\r\n");
        if (clause.len == 0) continue;

        if (std.mem.startsWith(u8, clause, "~>")) {
            const target = parseSemver(clause[2..]) orelse return false;
            if (ver.cmp(target) == .lt) return false;
            if (target.parts <= 2) {
                // ~> 3.6 => >= 3.6.0, < 4.0.0
                if (ver.major != target.major) return false;
            } else {
                // ~> 6.75.0 => >= 6.75.0, < 6.76.0
                if (ver.major != target.major or ver.minor != target.minor) return false;
            }
        } else if (std.mem.startsWith(u8, clause, ">=")) {
            const target = parseSemver(clause[2..]) orelse return false;
            if (ver.cmp(target) == .lt) return false;
        } else if (std.mem.startsWith(u8, clause, "<=")) {
            const target = parseSemver(clause[2..]) orelse return false;
            if (ver.cmp(target) == .gt) return false;
        } else if (std.mem.startsWith(u8, clause, "!=")) {
            const target = parseSemver(clause[2..]) orelse return false;
            if (ver.cmp(target) == .eq) return false;
        } else if (std.mem.startsWith(u8, clause, ">")) {
            const target = parseSemver(clause[1..]) orelse return false;
            if (ver.cmp(target) != .gt) return false;
        } else if (std.mem.startsWith(u8, clause, "<")) {
            const target = parseSemver(clause[1..]) orelse return false;
            if (ver.cmp(target) != .lt) return false;
        } else if (std.mem.startsWith(u8, clause, "=")) {
            const target = parseSemver(clause[1..]) orelse return false;
            if (ver.cmp(target) != .eq) return false;
        } else {
            const target = parseSemver(clause) orelse return false;
            if (ver.cmp(target) != .eq) return false;
        }
    }
    return true;
}

/// Resolves a version constraint against the OpenTofu Registry `/versions` API, returning the
/// highest matching stable version. Exact 3-part versions (e.g. `"6.75.0"`) skip the network query.
pub fn resolveProviderVersion(
    alloc: Allocator,
    io: Io,
    namespace: []const u8,
    provider_type: []const u8,
    constraint: []const u8,
) ![]u8 {
    const trimmed = std.mem.trim(u8, constraint, " \t\r\n");
    if (isExactPinnedVersion(trimmed)) {
        return try alloc.dupe(u8, trimmed);
    }
    if (trimmed.len == 0 and std.mem.eql(u8, namespace, DEFAULT_AWS_NAMESPACE) and std.mem.eql(u8, provider_type, DEFAULT_AWS_TYPE)) {
        return try alloc.dupe(u8, DEFAULT_AWS_VERSION);
    }

    const url = try std.fmt.allocPrint(alloc, "{s}/{s}/{s}/versions", .{ OPENTOFU_REGISTRY_BASE, namespace, provider_type });
    defer alloc.free(url);

    var child = try std.process.spawn(io, .{
        .argv = &.{ "curl", "-fsSL", url },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    errdefer child.kill(io);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    if (child.stdout) |stdout_file| {
        var buf: [4096]u8 = undefined;
        while (true) {
            var slices = [_][]u8{&buf};
            const n = stdout_file.readStreaming(io, &slices) catch break;
            if (n == 0) break;
            try out.appendSlice(alloc, buf[0..n]);
        }
        stdout_file.close(io);
        child.stdout = null;
    }
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return error.ProviderVersionResolveFailed,
        else => return error.ProviderVersionResolveFailed,
    }

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const parsed = std.json.parseFromSlice(std.json.Value, arena.allocator(), out.items, .{}) catch {
        return error.ProviderVersionResolveFailed;
    };
    const root = switch (parsed.value) {
        .object => |o| o,
        else => return error.ProviderVersionResolveFailed,
    };
    const versions_val = root.get("versions") orelse return error.ProviderVersionResolveFailed;
    if (versions_val != .array) return error.ProviderVersionResolveFailed;

    var best_ver: ?Semver = null;
    var best_str: ?[]const u8 = null;
    for (versions_val.array.items) |item| {
        if (item != .object) continue;
        const vv = item.object.get("version") orelse continue;
        if (vv != .string) continue;
        const sv = parseSemver(vv.string) orelse continue;
        if (sv.prerelease) continue;
        if (!satisfiesConstraint(sv, trimmed)) continue;
        if (best_ver == null or sv.cmp(best_ver.?) == .gt) {
            best_ver = sv;
            best_str = vv.string;
        }
    }
    if (best_str) |bs| return try alloc.dupe(u8, bs);
    return error.NoMatchingProviderVersion;
}

/// Parses `"namespace/type"` (or `"registry.opentofu.org/namespace/type"` / `"type"`),
/// resolves the version constraint, and downloads/caches the provider binary.
pub fn fetchProviderBinaryBySource(
    alloc: Allocator,
    io: Io,
    source_raw: []const u8,
    version_constraint: []const u8,
) ![]u8 {
    var src = std.mem.trim(u8, source_raw, " \t\r\n");
    if (std.mem.startsWith(u8, src, "registry.opentofu.org/")) {
        src = src["registry.opentofu.org/".len..];
    } else if (std.mem.startsWith(u8, src, "registry.terraform.io/")) {
        src = src["registry.terraform.io/".len..];
    }
    var ns: []const u8 = "hashicorp";
    var ptype: []const u8 = src;
    if (std.mem.indexOfScalar(u8, src, '/')) |sl| {
        ns = src[0..sl];
        ptype = src[sl + 1 ..];
    }
    if (ptype.len == 0) return error.ProviderFetchFailed;

    const resolved_ver = try resolveProviderVersion(alloc, io, ns, ptype, version_constraint);
    defer alloc.free(resolved_ver);
    return try fetchProviderBinary(alloc, io, ns, ptype, resolved_ver);
}

test "OpenTofu registry download metadata URL formatting and semver constraints" {
    const alloc = std.testing.allocator;
    const url = try downloadMetadataUrl(alloc, DEFAULT_AWS_NAMESPACE, DEFAULT_AWS_TYPE, DEFAULT_AWS_VERSION);
    defer alloc.free(url);
    try std.testing.expect(std.mem.startsWith(u8, url, "https://registry.opentofu.org/v1/providers/hashicorp/aws/6.75.0/download/"));

    try std.testing.expect(isExactPinnedVersion("6.75.0"));
    try std.testing.expect(!isExactPinnedVersion("~> 6.75"));
    try std.testing.expect(!isExactPinnedVersion(""));

    const v362 = parseSemver("3.6.2").?;
    const v370 = parseSemver("3.7.0").?;
    const v400 = parseSemver("4.0.0").?;
    try std.testing.expect(satisfiesConstraint(v362, "~> 3.6"));
    try std.testing.expect(satisfiesConstraint(v370, "~> 3.6"));
    try std.testing.expect(!satisfiesConstraint(v400, "~> 3.6"));
    try std.testing.expect(satisfiesConstraint(v362, "~> 3.6.0"));
    try std.testing.expect(!satisfiesConstraint(v370, "~> 3.6.0"));
    try std.testing.expect(satisfiesConstraint(v362, ">= 3.5.0, < 4.0.0, != 3.6.1"));
    try std.testing.expect(!satisfiesConstraint(v362, ">= 3.5.0, != 3.6.2"));
}
