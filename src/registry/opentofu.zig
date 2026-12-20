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

test "OpenTofu registry download metadata URL formatting" {
    const alloc = std.testing.allocator;
    const url = try downloadMetadataUrl(alloc, DEFAULT_AWS_NAMESPACE, DEFAULT_AWS_TYPE, DEFAULT_AWS_VERSION);
    defer alloc.free(url);
    try std.testing.expect(std.mem.startsWith(u8, url, "https://registry.opentofu.org/v1/providers/hashicorp/aws/6.75.0/download/"));
}
