const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("../store/graph_store.zig");
const ir_mod = @import("../ir/graph_ir.zig");
const planner = @import("planner.zig");
const scheduler = @import("scheduler.zig");
const executor = @import("executor.zig");

pub const ObserveOptions = struct {
    max_batch: usize = 50,
    rate_limit_per_sec: f64 = 5.0,
    max_concurrency: usize = 4,
    drifted_only: bool = false,
    singleflight: ?*ReadSingleflight = null,
    observer_id: []const u8 = "substate-observe",
    heartbeat_ttl_sec: i64 = 180,
    sqs_enabled: bool = false,
};

pub const ObserveSummary = struct {
    polled: usize = 0,
    drifted: usize = 0,
    clean: usize = 0,
    coalesced: usize = 0,
    errors: usize = 0,
};

pub const ReadOutcome = struct {
    polled: bool = false,
    drifted: bool = false,
    coalesced: bool = false,
    had_error: bool = false,
};

/// Singleflight read coalescer (`R-12`): guarantees at most one concurrent `resource.read`
/// RPC is in-flight per `node_id` across overlapping observe sweeps or EventBridge bursts.
/// Concurrent callers for the same `node_id` await and share the leader's result.
pub const ReadSingleflight = struct {
    const Call = struct {
        done: bool = false,
        err: ?anyerror = null,
        polled: bool = false,
        drifted: bool = false,
        had_error: bool = false,
        waiters: usize = 0,
        cond: Io.Condition = .init,
    };

    alloc: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    inflight: std.StringHashMapUnmanaged(*Call) = .empty,
    coalesced_total: std.atomic.Value(usize) = .init(0),

    pub fn init(alloc: Allocator, io: Io) ReadSingleflight {
        return .{ .alloc = alloc, .io = io };
    }

    pub fn deinit(self: *ReadSingleflight) void {
        var it = self.inflight.iterator();
        while (it.next()) |e| {
            self.alloc.free(e.key_ptr.*);
            self.alloc.destroy(e.value_ptr.*);
        }
        self.inflight.deinit(self.alloc);
    }

    pub fn do(
        self: *ReadSingleflight,
        node_id: []const u8,
        ctx: anytype,
        comptime workFn: fn (@TypeOf(ctx)) anyerror!ReadOutcome,
    ) !ReadOutcome {
        self.mu.lockUncancelable(self.io);
        if (self.inflight.get(node_id)) |call| {
            call.waiters += 1;
            _ = self.coalesced_total.fetchAdd(1, .monotonic);
            while (!call.done) {
                call.cond.waitUncancelable(self.io, &self.mu);
            }
            const res = ReadOutcome{
                .polled = call.polled,
                .drifted = call.drifted,
                .coalesced = true,
                .had_error = call.had_error,
            };
            const err = call.err;
            call.waiters -= 1;
            if (call.waiters == 0) {
                self.alloc.destroy(call);
            }
            self.mu.unlock(self.io);
            if (err) |e| return e;
            return res;
        }

        const call = self.alloc.create(Call) catch |err| {
            self.mu.unlock(self.io);
            return err;
        };
        call.* = .{};
        const key = self.alloc.dupe(u8, node_id) catch |err| {
            self.alloc.destroy(call);
            self.mu.unlock(self.io);
            return err;
        };
        self.inflight.put(self.alloc, key, call) catch |err| {
            self.alloc.free(key);
            self.alloc.destroy(call);
            self.mu.unlock(self.io);
            return err;
        };
        self.mu.unlock(self.io);

        const result = workFn(ctx);

        self.mu.lockUncancelable(self.io);
        if (self.inflight.fetchRemove(key)) |kv| {
            self.alloc.free(kv.key);
        }
        if (result) |ok| {
            call.polled = ok.polled;
            call.drifted = ok.drifted;
            call.had_error = ok.had_error;
        } else |e| {
            call.err = e;
        }
        call.done = true;
        if (call.waiters == 0) {
            self.alloc.destroy(call);
        } else {
            call.cond.broadcast(self.io);
        }
        self.mu.unlock(self.io);

        return result;
    }
};

pub const IngestOptions = struct {
    /// Cloud principal prefixes to ignore when ingesting change events:
    /// - AWS CloudTrail: IAM ARN/ID prefixes (e.g. `arn:aws:iam::111122223333:role/substate-deployer`,
    ///   checked against `detail.userIdentity.arn`, `principalId`, and `sessionContext.sessionIssuer.arn`).
    /// - Azure Event Grid / Activity Log: Entra ID Application ID (`appid`), Object ID (`objectidentifier` /
    ///   `oid` / `authorization.evidence.principalId`), UPN, or `caller` (matched case-insensitively).
    ignore_principals: []const []const u8 = &.{},
};

/// Parses an RFC3339 timestamp (e.g. CloudTrail `2026-12-20T18:55:12Z`,
/// `2026-12-20T18:55:12.123Z`, or `2026-12-20T20:55:12+02:00`) into Unix epoch seconds.
pub fn parseRfc3339Unix(raw: []const u8) ?i64 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len < 20) return null;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't' and s[10] != ' ') or s[13] != ':' or s[16] != ':') {
        return null;
    }

    const year = std.fmt.parseInt(i64, s[0..4], 10) catch return null;
    const month = std.fmt.parseInt(i64, s[5..7], 10) catch return null;
    const day = std.fmt.parseInt(i64, s[8..10], 10) catch return null;
    const hour = std.fmt.parseInt(i64, s[11..13], 10) catch return null;
    const minute = std.fmt.parseInt(i64, s[14..16], 10) catch return null;
    const second = std.fmt.parseInt(i64, s[17..19], 10) catch return null;

    if (month < 1 or month > 12 or day < 1 or day > 31) return null;
    if (hour < 0 or hour > 23 or minute < 0 or minute > 59 or second < 0 or second > 60) return null;

    var pos: usize = 19;
    if (pos < s.len and s[pos] == '.') {
        pos += 1;
        const frac_start = pos;
        while (pos < s.len and s[pos] >= '0' and s[pos] <= '9') : (pos += 1) {}
        if (pos == frac_start) return null;
    }

    if (pos >= s.len) return null;
    var tz_offset_sec: i64 = 0;
    if (s[pos] == 'Z' or s[pos] == 'z') {
        if (pos + 1 != s.len) return null;
    } else if (s[pos] == '+' or s[pos] == '-') {
        const sign: i64 = if (s[pos] == '+') 1 else -1;
        if (pos + 6 != s.len or s[pos + 3] != ':') return null;
        const tz_h = std.fmt.parseInt(i64, s[pos + 1 .. pos + 3], 10) catch return null;
        const tz_m = std.fmt.parseInt(i64, s[pos + 4 .. pos + 6], 10) catch return null;
        if (tz_h < 0 or tz_h > 23 or tz_m < 0 or tz_m > 59) return null;
        tz_offset_sec = sign * (tz_h * 3600 + tz_m * 60);
    } else {
        return null;
    }

    // Howard Hinnant's civil-to-days algorithm (exact proleptic Gregorian calendar).
    const yr: i64 = if (month <= 2) year - 1 else year;
    const era: i64 = @divFloor(yr, 400);
    const yoe: i64 = yr - era * 400;
    const mp: i64 = if (month > 2) month - 3 else month + 9;
    const doy: i64 = @divFloor(153 * mp + 2, 5) + day - 1;
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days: i64 = era * 146097 + doe - 719468;

    return days * 86400 + hour * 3600 + minute * 60 + second - tz_offset_sec;
}

fn matchesPrincipalBoundary(candidate: []const u8, pref: []const u8) bool {
    if (pref.len == 0) return false;
    if (pref[pref.len - 1] == '/') {
        return std.mem.startsWith(u8, candidate, pref);
    }
    if (std.mem.eql(u8, candidate, pref)) return true;
    return candidate.len > pref.len and
        std.mem.startsWith(u8, candidate, pref) and
        candidate[pref.len] == '/';
}

fn matchesAnyPrefix(candidate: []const u8, prefixes: []const []const u8) bool {
    for (prefixes) |raw_pref| {
        const pref = std.mem.trim(u8, raw_pref, " \t\r\n");
        if (pref.len == 0) continue;
        if (matchesPrincipalBoundary(candidate, pref)) return true;
        // Also match STS assumed-role ARNs when caller configured an IAM role ARN.
        var sts_buf: [512]u8 = undefined;
        if (iamRoleToAssumedRolePrefixBuf(&sts_buf, pref)) |sts_pref| {
            if (std.mem.startsWith(u8, candidate, sts_pref)) return true;
        }
    }
    return false;
}

fn iamRoleToAssumedRolePrefixBuf(buf: []u8, prefix: []const u8) ?[]const u8 {
    const iam_marker = ":iam::";
    const role_marker = ":role/";
    const iam_idx = std.mem.indexOf(u8, prefix, iam_marker) orelse return null;
    const after_iam = prefix[iam_idx + iam_marker.len ..];
    const role_idx = std.mem.indexOf(u8, after_iam, role_marker) orelse return null;
    const partition_prefix = prefix[0..iam_idx];
    const acct = after_iam[0..role_idx];
    const role_name = after_iam[role_idx + role_marker.len ..];
    if (acct.len == 0 or role_name.len == 0) return null;
    const suffix = if (role_name[role_name.len - 1] == '/') "" else "/";
    return std.fmt.bufPrint(buf, "{s}:sts::{s}:assumed-role/{s}{s}", .{ partition_prefix, acct, role_name, suffix }) catch null;
}

fn isIgnoredPrincipal(root: std.json.ObjectMap, ignore_principals: []const []const u8) bool {
    if (ignore_principals.len == 0) return false;
    const det_val = root.get("detail") orelse return false;
    const det = switch (det_val) {
        .object => |o| o,
        else => return false,
    };
    const ui_val = det.get("userIdentity") orelse return false;
    const ui = switch (ui_val) {
        .object => |o| o,
        else => return false,
    };

    if (ui.get("arn")) |v| {
        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
    }
    if (ui.get("principalId")) |v| {
        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
    }
    if (ui.get("sessionContext")) |sc_val| {
        if (sc_val == .object) {
            if (sc_val.object.get("sessionIssuer")) |si_val| {
                if (si_val == .object) {
                    if (si_val.object.get("arn")) |v| {
                        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
                    }
                    if (si_val.object.get("principalId")) |v| {
                        if (v == .string and matchesAnyPrefix(v.string, ignore_principals)) return true;
                    }
                }
            }
        }
    }
    return false;
}

fn extractEventTimestamp(root: std.json.ObjectMap) ?i64 {
    if (root.get("detail")) |det_val| {
        if (det_val == .object) {
            if (det_val.object.get("eventTime")) |et| {
                if (et == .string) {
                    if (parseRfc3339Unix(et.string)) |ts| return ts;
                }
            }
        }
    }
    if (root.get("time")) |t| {
        if (t == .string) {
            if (parseRfc3339Unix(t.string)) |ts| return ts;
        }
    }
    return null;
}

/// Ingests an AWS EventBridge / CloudTrail JSON event and marks matching resource nodes
/// in the `GraphStore` as `DRIFTED` so the background observer prioritizes them for
/// immediate `resource.read` refresh.
pub fn ingestCloudTrailEvent(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
) !usize {
    return ingestCloudTrailEventWithOptions(alloc, io, store, event_json, .{});
}

/// Ingests an AWS EventBridge / CloudTrail JSON event with self-echo suppression:
/// 1. Skips events initiated by any IAM principal matching `opts.ignore_principals`.
/// 2. Skips delayed CloudTrail echoes whose `detail.eventTime` (or top-level `time`)
///    is `<= node.last_observed_at` on already-`CLEAN` nodes (e.g., `substate apply`'s
///    own mutation arriving 10-60s late via EventBridge/SQS).
pub fn ingestCloudTrailEventWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
    opts: IngestOptions,
) !usize {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, event_json, .{}) catch {
        return error.InvalidEventJson;
    };
    const root = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidEventJson,
    };

    if (isIgnoredPrincipal(root, opts.ignore_principals)) return 0;

    // Defense-in-depth: ignore read-only and failed/denied CloudTrail calls even if an
    // EventBridge rule omitted `"readOnly":[false]` or `"errorCode":[{"exists":false}]`.
    if (root.get("detail")) |det| {
        if (det == .object) {
            if (det.object.get("readOnly")) |ro| {
                if (ro == .bool and ro.bool) return 0;
            }
            if (det.object.get("errorCode")) |ec| {
                if (ec == .string and ec.string.len > 0) return 0;
            }
        }
    }

    const event_time = extractEventTimestamp(root);

    const event_account: ?[]const u8 = if (root.get("account")) |av|
        if (av == .string) av.string else null
    else
        null;

    // Collect all candidate resource identifiers mentioned in `detail` (bucketName, vpcId, subnetId,
    // resources[].ARN, queueUrl, dBClusterIdentifier, etc.) excluding actor `userIdentity`.
    var needles: std.ArrayList([]const u8) = .empty;
    if (root.get("detail")) |det| {
        try collectIdentifierStrings(a, det, &needles);
    }
    if (root.get("resources")) |res_arr| {
        if (res_arr == .array) {
            for (res_arr.array.items) |r| {
                if (r == .string and r.string.len >= 4) try needles.append(a, r.string);
            }
        }
    }
    if (needles.items.len == 0) return 0;

    // O(log N) indexed lookup against `node_external_ids` — avoids loading or scanning
    // `live_state_json` for unmanaged resources or unrelated nodes in large accounts.
    const matched_ids = try store.findNodeIdsByExternalIds(alloc, event_account, needles.items);
    defer {
        for (matched_ids) |id| alloc.free(id);
        alloc.free(matched_ids);
    }
    if (matched_ids.len == 0) return 0;

    const nodes = try store.getNodesByIds(alloc, matched_ids);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }

    const now = executor.nowUnixSeconds(io);
    var marked: usize = 0;

    for (nodes) |node| {
        if (event_account) |acc| {
            if (!std.mem.eql(u8, node.account_id, acc)) continue;
        }
        if (node.status == .IN_FLIGHT) continue;
        if (node.live_state_json == null) continue;

        // Causality filter: suppress delayed CloudTrail echoes from `substate apply`.
        // When `ignore_principals` is configured, deployer calls are already filtered by IAM ARN,
        // so only strictly older events (`et < last_observed_at`) are suppressed — catching
        // same-second out-of-band human edits. Without `ignore_principals`, fall back to `<=`.
        if (event_time) |et| {
            if (node.status == .CLEAN and node.last_observed_at > 0) {
                const is_stale_echo = if (opts.ignore_principals.len > 0)
                    et < node.last_observed_at
                else
                    et <= node.last_observed_at;
                if (is_stale_echo) continue;
            }
        }

        try store.markNodeStatus(node.node_id, .DRIFTED, now);
        marked += 1;
    }
    return marked;
}

fn containsAsciiIgnoreCase(haystack: []const u8, needle_lower: []const u8) bool {
    if (needle_lower.len == 0 or haystack.len < needle_lower.len) return false;
    var i: usize = 0;
    while (i + needle_lower.len <= haystack.len) : (i += 1) {
        var match = true;
        for (needle_lower, 0..) |nc, j| {
            if (std.ascii.toLower(haystack[i + j]) != nc) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

fn isIdentifierKey(k: []const u8) bool {
    const patterns = [_][]const u8{
        "id",
        "arn",
        "bucket",
        "name",
        "url",
        "key",
        "identifier",
        "domain",
        "alias",
        "cluster",
        "queue",
        "topic",
        "table",
        "function",
        "stream",
        "distribution",
        "zone",
        "secret",
        "policy",
        "group",
        "role",
        "volume",
        "snapshot",
        "vpc",
        "subnet",
        "instance",
        "target",
    };
    for (patterns) |pat| {
        if (containsAsciiIgnoreCase(k, pat)) return true;
    }
    return false;
}

fn collectIdentifierStrings(a: Allocator, val: std.json.Value, out: *std.ArrayList([]const u8)) Allocator.Error!void {
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                // Skip CloudTrail envelope metadata and actor `userIdentity` (so an IAM role
                // mutating an S3 bucket does not falsely mark the IAM role node DRIFTED).
                if (std.mem.eql(u8, k, "userIdentity") or
                    std.mem.eql(u8, k, "eventName") or
                    std.mem.eql(u8, k, "eventSource") or
                    std.mem.eql(u8, k, "eventID") or
                    std.mem.eql(u8, k, "eventTime") or
                    std.mem.eql(u8, k, "eventVersion") or
                    std.mem.eql(u8, k, "eventCategory") or
                    std.mem.eql(u8, k, "requestID") or
                    std.mem.eql(u8, k, "eventType") or
                    std.mem.eql(u8, k, "userAgent") or
                    std.mem.eql(u8, k, "sourceIPAddress") or
                    std.mem.eql(u8, k, "awsRegion") or
                    std.mem.eql(u8, k, "tlsDetails") or
                    std.mem.eql(u8, k, "recipientAccountId") or
                    std.mem.eql(u8, k, "accountId")) continue;

                if (e.value_ptr.* == .string and e.value_ptr.string.len >= 4) {
                    if (isIdentifierKey(k)) {
                        try out.append(a, e.value_ptr.string);
                    }
                } else {
                    try collectIdentifierStrings(a, e.value_ptr.*, out);
                }
            }
        },
        .array => |arr| {
            for (arr.items) |item| try collectIdentifierStrings(a, item, out);
        },
        else => {},
    }
}

// ==================== Multi-Cloud & Azure Event Grid / Activity Log Ingestion ====================

fn startsWithAsciiIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    if (haystack.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

fn endsWithAsciiIgnoreCase(haystack: []const u8, suffix: []const u8) bool {
    if (haystack.len < suffix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[haystack.len - suffix.len ..], suffix);
}

fn matchesAnyPrefixIgnoreCase(candidate: []const u8, prefixes: []const []const u8) bool {
    for (prefixes) |raw_pref| {
        const pref = std.mem.trim(u8, raw_pref, " \t\r\n");
        if (pref.len == 0) continue;
        if (startsWithAsciiIgnoreCase(candidate, pref)) return true;
    }
    return false;
}

fn indexOfAsciiIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len == 0 or haystack.len < needle.len) return null;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return i;
    }
    return null;
}

/// Checks if `needle` appears as an exact JSON string literal inside `haystack` (ASCII case-insensitive),
/// bounded immediately by `"` (or `\"` inside nested escaped JSON). Prevents ARM prefix collisions
/// (e.g., `/subscriptions/.../resourceGroups/rg` will NOT match child resources inside `rg`,
/// and `.../storageAccounts/app` will NOT match `.../storageAccounts/app2`).
fn containsQuotedAsciiIgnoreCase(haystack: []const u8, raw_needle: []const u8) bool {
    const needle = std.mem.trimEnd(u8, raw_needle, "/");
    if (needle.len == 0 or haystack.len < needle.len + 2) return false;
    var i: usize = 1;
    while (i + needle.len < haystack.len) : (i += 1) {
        if (haystack[i - 1] != '"') continue;
        const after = i + needle.len;
        const end_bounded = haystack[after] == '"' or
            (haystack[after] == '\\' and after + 1 < haystack.len and haystack[after + 1] == '"');
        if (!end_bounded) continue;
        if (std.ascii.eqlIgnoreCase(haystack[i..after], needle)) return true;
    }
    return false;
}

fn getJsonStringOrValueField(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| if (s.len > 0) s else null,
        .object => |sub| blk: {
            const inner = sub.get("value") orelse break :blk null;
            break :blk switch (inner) {
                .string => |s| if (s.len > 0) s else null,
                else => null,
            };
        },
        else => null,
    };
}

fn checkAzureClaimsIgnored(claims: std.json.ObjectMap, ignore_principals: []const []const u8) bool {
    const claim_keys = [_][]const u8{
        "appid",
        "http://schemas.microsoft.com/identity/claims/objectidentifier",
        "oid",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
        "upn",
        "unique_name",
        "name",
    };
    for (claim_keys) |ck| {
        if (claims.get(ck)) |v| {
            if (v == .string and matchesAnyPrefixIgnoreCase(v.string, ignore_principals)) return true;
        }
    }
    return false;
}

fn checkAzureAuthIgnored(auth: std.json.ObjectMap, ignore_principals: []const []const u8) bool {
    if (auth.get("evidence")) |ev_val| {
        if (ev_val == .object) {
            if (ev_val.object.get("principalId")) |pid| {
                if (pid == .string and matchesAnyPrefixIgnoreCase(pid.string, ignore_principals)) return true;
            }
        }
    }
    return false;
}

fn isIgnoredAzurePrincipal(root: std.json.ObjectMap, ignore_principals: []const []const u8) bool {
    if (ignore_principals.len == 0) return false;

    if (root.get("caller")) |v| {
        if (v == .string and matchesAnyPrefixIgnoreCase(v.string, ignore_principals)) return true;
    }
    if (root.get("claims")) |cv| {
        if (cv == .object and checkAzureClaimsIgnored(cv.object, ignore_principals)) return true;
    }
    if (root.get("authorization")) |av| {
        if (av == .object and checkAzureAuthIgnored(av.object, ignore_principals)) return true;
    }
    if (root.get("identity")) |idv| {
        if (idv == .object) {
            if (idv.object.get("claims")) |cv| {
                if (cv == .object and checkAzureClaimsIgnored(cv.object, ignore_principals)) return true;
            }
            if (idv.object.get("authorization")) |av| {
                if (av == .object and checkAzureAuthIgnored(av.object, ignore_principals)) return true;
            }
        }
    }
    if (root.get("data")) |dv| {
        if (dv == .object) {
            if (dv.object.get("claims")) |cv| {
                if (cv == .object and checkAzureClaimsIgnored(cv.object, ignore_principals)) return true;
            }
            if (dv.object.get("authorization")) |av| {
                if (av == .object and checkAzureAuthIgnored(av.object, ignore_principals)) return true;
            }
        }
    }
    return false;
}

fn isReadOnlyAzureOperation(op: []const u8) bool {
    if (endsWithAsciiIgnoreCase(op, "/read")) return true;
    if (endsWithAsciiIgnoreCase(op, "/action")) {
        const before_action = op[0 .. op.len - "/action".len];
        const verb = if (std.mem.lastIndexOfScalar(u8, before_action, '/')) |idx|
            before_action[idx + 1 ..]
        else
            before_action;
        const ro_prefixes = [_][]const u8{
            "list",
            "get",
            "validate",
            "check",
            "preview",
            "export",
            "whatif",
            "query",
            "search",
            "read",
            "fetch",
            "describe",
            "lookup",
        };
        for (ro_prefixes) |pfx| {
            if (startsWithAsciiIgnoreCase(verb, pfx)) return true;
        }
    }
    return false;
}

fn isMutatingSucceededAzureEvent(root: std.json.ObjectMap) bool {
    const data_obj: ?std.json.ObjectMap = if (root.get("data")) |dv|
        if (dv == .object) dv.object else null
    else
        null;

    // 1. Event Grid / CloudEvents eventType check: only Resource*Success represents completed mutations.
    const ev_type: ?[]const u8 = if (root.get("eventType")) |v|
        if (v == .string) v.string else null
    else if (root.get("type")) |v|
        if (v == .string) v.string else null
    else
        null;

    if (ev_type) |et| {
        if (startsWithAsciiIgnoreCase(et, "Microsoft.Resources.Resource")) {
            const is_success = std.ascii.eqlIgnoreCase(et, "Microsoft.Resources.ResourceWriteSuccess") or
                std.ascii.eqlIgnoreCase(et, "Microsoft.Resources.ResourceDeleteSuccess") or
                std.ascii.eqlIgnoreCase(et, "Microsoft.Resources.ResourceActionSuccess");
            if (!is_success) return false;
        }
    }

    // 2. Status check: ignore Started / Accepted / Failed / Canceled events.
    const status_str: ?[]const u8 = (if (data_obj) |d| getJsonStringOrValueField(d, "status") else null) orelse
        getJsonStringOrValueField(root, "status") orelse
        getJsonStringOrValueField(root, "resultType");
    if (status_str) |st| {
        if (!std.ascii.eqlIgnoreCase(st, "Succeeded") and !std.ascii.eqlIgnoreCase(st, "Success")) {
            return false;
        }
    }

    // 3. HTTP method check: ignore GET / HEAD calls.
    const http_obj: ?std.json.ObjectMap = (if (data_obj) |d|
        if (d.get("httpRequest")) |hv| (if (hv == .object) hv.object else null) else null
    else
        null) orelse (if (root.get("httpRequest")) |hv|
        if (hv == .object) hv.object else null
    else
        null);
    if (http_obj) |ho| {
        if (ho.get("method")) |mv| {
            if (mv == .string) {
                if (std.ascii.eqlIgnoreCase(mv.string, "GET") or std.ascii.eqlIgnoreCase(mv.string, "HEAD")) {
                    return false;
                }
            }
        }
    }

    // 4. Operation / authorization action check: filter `/read` and read-only `list*`/`get*`/`validate*` actions.
    const op_name: ?[]const u8 = (if (data_obj) |d| getJsonStringOrValueField(d, "operationName") else null) orelse
        getJsonStringOrValueField(root, "operationName");
    if (op_name) |op| {
        if (isReadOnlyAzureOperation(op)) return false;
    }

    const auth_action: ?[]const u8 = blk: {
        if (data_obj) |d| {
            if (d.get("authorization")) |av| {
                if (av == .object) {
                    if (getJsonStringOrValueField(av.object, "action")) |act| break :blk act;
                }
            }
        }
        if (root.get("authorization")) |av| {
            if (av == .object) {
                if (getJsonStringOrValueField(av.object, "action")) |act| break :blk act;
            }
        }
        break :blk null;
    };
    if (auth_action) |act| {
        if (isReadOnlyAzureOperation(act)) return false;
    }

    return true;
}

fn extractAzureEventTimestamp(root: std.json.ObjectMap) ?i64 {
    const ts_keys = [_][]const u8{ "eventTime", "time", "eventTimestamp", "submissionTimestamp" };
    for (ts_keys) |k| {
        if (root.get(k)) |v| {
            if (v == .string) {
                if (parseRfc3339Unix(v.string)) |ts| return ts;
            }
        }
    }
    return null;
}

fn extractAzureSubscriptionIdFromUri(uri: []const u8) ?[]const u8 {
    const pfx = "/subscriptions/";
    if (!startsWithAsciiIgnoreCase(uri, pfx)) return null;
    const rest = uri[pfx.len..];
    const end = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    if (end == 0) return null;
    return rest[0..end];
}

/// If `uri` is a sub-resource under a top-level Azure ARM provider resource
/// (e.g. `.../providers/Microsoft.Network/networkSecurityGroups/nsg1/securityRules/allow-ssh`),
/// returns the parent provider resource URI (`.../networkSecurityGroups/nsg1`).
/// Never walks above a provider resource (never returns a resource group or subscription scope).
fn extractAzureParentProviderResourceUri(raw_uri: []const u8) ?[]const u8 {
    const uri = std.mem.trimEnd(u8, raw_uri, "/");
    const prov_marker = "/providers/";
    const prov_idx = indexOfAsciiIgnoreCase(uri, prov_marker) orelse return null;
    var pos = prov_idx + prov_marker.len;
    // Skip 3 segments: <Namespace>/<ResourceType>/<ResourceName>
    var seg: usize = 0;
    while (seg < 3) : (seg += 1) {
        const next_slash = std.mem.indexOfScalarPos(u8, uri, pos, '/');
        if (seg < 2) {
            pos = (next_slash orelse return null) + 1;
        } else {
            const end_idx = next_slash orelse return null; // already top-level resource
            if (end_idx + 1 >= uri.len) return null;
            return uri[0..end_idx];
        }
    }
    return null;
}

fn isAzureEventObject(root: std.json.ObjectMap) bool {
    if (root.get("records")) |rv| {
        if (rv == .array) return true;
    }
    if (root.get("eventType")) |v| {
        if (v == .string and startsWithAsciiIgnoreCase(v.string, "Microsoft.")) return true;
    }
    if (root.get("specversion") != null) {
        if (root.get("type")) |v| {
            if (v == .string and startsWithAsciiIgnoreCase(v.string, "Microsoft.")) return true;
        }
    }
    if (root.get("resourceId")) |v| {
        if (v == .string and startsWithAsciiIgnoreCase(v.string, "/subscriptions/")) return true;
    }
    if (root.get("eventTimestamp") != null) return true;
    if (root.get("data")) |dv| {
        if (dv == .object) {
            if (dv.object.get("resourceUri") != null or dv.object.get("subscriptionId") != null) return true;
        }
    }
    return false;
}

fn ingestSingleAzureEventObject(
    alloc: Allocator,
    a: Allocator,
    io: Io,
    store: gs.GraphStore,
    root: std.json.ObjectMap,
    opts: IngestOptions,
) !usize {
    if (isIgnoredAzurePrincipal(root, opts.ignore_principals)) return 0;
    if (!isMutatingSucceededAzureEvent(root)) return 0;

    const data_obj: ?std.json.ObjectMap = if (root.get("data")) |dv|
        if (dv == .object) dv.object else null
    else
        null;

    // Collect canonical ARM target resource URIs (excluding actor claims / identity).
    var primary_uris: std.ArrayList([]const u8) = .empty;
    if (data_obj) |d| {
        if (d.get("resourceUri")) |v| {
            if (v == .string and v.string.len >= 4) try primary_uris.append(a, std.mem.trimEnd(u8, v.string, "/"));
        }
    }
    if (root.get("resourceId")) |v| {
        if (v == .string and v.string.len >= 4) try primary_uris.append(a, std.mem.trimEnd(u8, v.string, "/"));
    }
    if (root.get("subject")) |v| {
        if (v == .string and startsWithAsciiIgnoreCase(v.string, "/subscriptions/")) {
            try primary_uris.append(a, std.mem.trimEnd(u8, v.string, "/"));
        }
    }
    // Fallback to authorization.scope ONLY if no explicit resourceUri/resourceId/subject was present.
    if (primary_uris.items.len == 0) {
        if (data_obj) |d| {
            if (d.get("authorization")) |av| {
                if (av == .object) {
                    if (av.object.get("scope")) |sv| {
                        if (sv == .string and startsWithAsciiIgnoreCase(sv.string, "/subscriptions/")) {
                            try primary_uris.append(a, std.mem.trimEnd(u8, sv.string, "/"));
                        }
                    }
                }
            }
        }
    }
    if (primary_uris.items.len == 0) return 0;

    // Normalize Azure tag writes (`<target-arm-id>/providers/Microsoft.Resources/tags/default`)
    // directly to the target ARM resource URI.
    const tags_suffix = "/providers/Microsoft.Resources/tags/default";
    const initial_len = primary_uris.items.len;
    for (primary_uris.items[0..initial_len]) |uri| {
        if (endsWithAsciiIgnoreCase(uri, tags_suffix)) {
            const target = uri[0 .. uri.len - tags_suffix.len];
            if (target.len >= 4) try primary_uris.append(a, target);
        }
    }

    // Collect top-level parent provider resource URIs for fallback (e.g. inline NSG securityRules or VNet subnets).
    var parent_uris: std.ArrayList([]const u8) = .empty;
    for (primary_uris.items) |uri| {
        if (extractAzureParentProviderResourceUri(uri)) |parent| {
            try parent_uris.append(a, parent);
        }
    }

    const event_time = extractAzureEventTimestamp(root);

    const event_sub: ?[]const u8 = (if (data_obj) |d|
        if (d.get("subscriptionId")) |sv| (if (sv == .string and sv.string.len > 0) sv.string else null) else null
    else
        null) orelse (if (root.get("subscriptionId")) |sv|
        if (sv == .string and sv.string.len > 0) sv.string else null
    else
        null) orelse extractAzureSubscriptionIdFromUri(primary_uris.items[0]);

    const now = executor.nowUnixSeconds(io);

    // Prefer indexed lookup by subscription ID; if that yields no match (e.g., mixed estate where
    // some nodes use default account_id `"111122223333"` or different UUID casing), fall back to
    // scanning all nodes while still enforcing full `/subscriptions/<id>/...` URI isolation.
    if (event_sub) |sub| {
        const sub_nodes = try store.listNodesByAccount(alloc, sub);
        defer {
            for (sub_nodes) |*n| n.deinit(alloc);
            alloc.free(sub_nodes);
        }
        var marked = try markMatchingAzureNodes(store, sub_nodes, sub, event_time, now, opts, primary_uris.items);
        if (marked == 0 and parent_uris.items.len > 0) {
            marked = try markMatchingAzureNodes(store, sub_nodes, sub, event_time, now, opts, parent_uris.items);
        }
        if (marked > 0) return marked;
    }

    const all_nodes = try store.listNodes(alloc);
    defer {
        for (all_nodes) |*n| n.deinit(alloc);
        alloc.free(all_nodes);
    }

    var marked = try markMatchingAzureNodes(store, all_nodes, event_sub, event_time, now, opts, primary_uris.items);
    if (marked == 0 and parent_uris.items.len > 0) {
        marked = try markMatchingAzureNodes(store, all_nodes, event_sub, event_time, now, opts, parent_uris.items);
    }
    return marked;
}

fn markMatchingAzureNodes(
    store: gs.GraphStore,
    nodes: []const gs.NodeRecord,
    event_sub: ?[]const u8,
    event_time: ?i64,
    now: i64,
    opts: IngestOptions,
    uris: []const []const u8,
) !usize {
    var marked: usize = 0;
    for (nodes) |node| {
        if (event_sub) |sub| {
            if (node.account_id.len > 0 and
                !std.mem.eql(u8, node.account_id, "111122223333") and
                !std.ascii.eqlIgnoreCase(node.account_id, sub)) continue;
        }
        if (node.status == .IN_FLIGHT) continue;
        const live = node.live_state_json orelse continue;

        if (event_time) |et| {
            if (node.status == .CLEAN and node.last_observed_at > 0) {
                const is_stale_echo = if (opts.ignore_principals.len > 0)
                    et < node.last_observed_at
                else
                    et <= node.last_observed_at;
                if (is_stale_echo) continue;
            }
        }

        var matched = false;
        for (uris) |needle| {
            if (containsQuotedAsciiIgnoreCase(live, needle)) {
                matched = true;
                break;
            }
        }
        if (matched) {
            try store.markNodeStatus(node.node_id, .DRIFTED, now);
            marked += 1;
        }
    }
    return marked;
}

/// Ingests an Azure Event Grid, CloudEvents v1.0, or Azure Monitor Activity Log JSON payload
/// (single event object, array of events, or `{"records": [...]}` Diagnostic Settings batch)
/// and marks matching tracked resource nodes `DRIFTED`.
pub fn ingestAzureEvent(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
) !usize {
    return ingestAzureEventWithOptions(alloc, io, store, event_json, .{});
}

/// Ingests an Azure Event Grid, CloudEvents v1.0, or Azure Monitor Activity Log JSON payload
/// with full self-echo suppression (`ignore_principals` + timestamp causality), read-only &
/// failure filtering, case-insensitive quoted ARM URI matching, tag normalization, and
/// sub-resource parent fallback.
pub fn ingestAzureEventWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
    opts: IngestOptions,
) !usize {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, event_json, .{}) catch {
        return error.InvalidEventJson;
    };

    switch (parsed.value) {
        .object => |root| {
            if (root.get("records")) |rv| {
                if (rv != .array) return error.InvalidEventJson;
                var total: usize = 0;
                for (rv.array.items) |item| {
                    const obj = switch (item) {
                        .object => |o| o,
                        else => return error.InvalidEventJson,
                    };
                    total += try ingestSingleAzureEventObject(alloc, a, io, store, obj, opts);
                }
                return total;
            }
            return try ingestSingleAzureEventObject(alloc, a, io, store, root, opts);
        },
        .array => |arr| {
            var total: usize = 0;
            for (arr.items) |item| {
                const obj = switch (item) {
                    .object => |o| o,
                    else => return error.InvalidEventJson,
                };
                total += try ingestSingleAzureEventObject(alloc, a, io, store, obj, opts);
            }
            return total;
        },
        else => return error.InvalidEventJson,
    }
}

/// Auto-detects AWS CloudTrail/EventBridge vs Azure Event Grid / CloudEvents / Activity Log JSON
/// and marks matching tracked nodes `DRIFTED`.
pub fn ingestEvent(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
) !usize {
    return ingestEventWithOptions(alloc, io, store, event_json, .{});
}

/// Auto-detecting multi-cloud event ingestion with self-echo suppression (`ignore_principals` + causality).
pub fn ingestEventWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    event_json: []const u8,
    opts: IngestOptions,
) !usize {
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, event_json, .{}) catch {
        return error.InvalidEventJson;
    };

    switch (parsed.value) {
        .array => return ingestAzureEventWithOptions(alloc, io, store, event_json, opts),
        .object => |obj| {
            if (isAzureEventObject(obj)) {
                return ingestAzureEventWithOptions(alloc, io, store, event_json, opts);
            }
            return ingestCloudTrailEventWithOptions(alloc, io, store, event_json, opts);
        },
        else => return error.InvalidEventJson,
    }
}

/// Runs one prioritized observation sweep over the unified graph:
/// - Prioritizes `DRIFTED` and `RECONCILE_NEEDED` nodes first, then oldest `last_observed_at`.
/// - Calls `resource.read` under low-rate per-(account, service) throttling.
/// - Marks nodes `DRIFTED` when live cloud state differs from stored `live_state_json`,
///   or `CLEAN` when verified in sync.
pub fn runObserveSweep(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    providers: *planner.ProviderManager,
    opts: ObserveOptions,
) !ObserveSummary {
    const nodes = try store.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }

    // Filter to live resources (skip IN_FLIGHT and uncreated nodes).
    var candidates: std.ArrayList(*const gs.NodeRecord) = .empty;
    defer candidates.deinit(alloc);
    for (nodes) |*n| {
        if (n.live_state_json == null or n.status == .IN_FLIGHT) continue;
        if (opts.drifted_only and n.status != .DRIFTED and n.status != .RECONCILE_NEEDED) continue;
        try candidates.append(alloc, n);
    }

    // Sort by priority: DRIFTED / RECONCILE_NEEDED first, then oldest last_observed_at.
    std.mem.sort(*const gs.NodeRecord, candidates.items, {}, struct {
        fn lessThan(_: void, a: *const gs.NodeRecord, b: *const gs.NodeRecord) bool {
            const pa: u8 = switch (a.status) {
                .DRIFTED => 0,
                .RECONCILE_NEEDED => 1,
                .CLEAN => 2,
                .IN_FLIGHT => 3,
            };
            const pb: u8 = switch (b.status) {
                .DRIFTED => 0,
                .RECONCILE_NEEDED => 1,
                .CLEAN => 2,
                .IN_FLIGHT => 3,
            };
            if (pa != pb) return pa < pb;
            return a.last_observed_at < b.last_observed_at;
        }
    }.lessThan);

    const limit = @min(candidates.items.len, opts.max_batch);
    if (limit == 0) {
        if (opts.heartbeat_ttl_sec > 0) {
            const hb_now = executor.nowUnixSeconds(io);
            try store.recordObserverHeartbeat(
                opts.observer_id,
                if (opts.drifted_only) "drifted_only" else "poll",
                opts.sqs_enabled,
                hb_now,
                if (!opts.drifted_only) hb_now else 0,
                opts.heartbeat_ttl_sec,
            );
        }
        return .{};
    }

    var sched = scheduler.AdaptiveScheduler.init(
        alloc,
        io,
        .{ .capacity = @max(opts.rate_limit_per_sec, 1.0), .refill_per_sec = opts.rate_limit_per_sec },
        opts.max_concurrency,
    );
    defer sched.deinit();

    const SweepCtx = struct {
        alloc: Allocator,
        io: Io,
        store: gs.GraphStore,
        providers: *planner.ProviderManager,
        nodes_by_id: *const std.StringHashMapUnmanaged(*const gs.NodeRecord),
        live_states: *const std.StringHashMapUnmanaged([]const u8),
        singleflight: ?*ReadSingleflight = null,
        polled: std.atomic.Value(usize) = .init(0),
        drifted: std.atomic.Value(usize) = .init(0),
        clean: std.atomic.Value(usize) = .init(0),
        coalesced: std.atomic.Value(usize) = .init(0),
        errors: std.atomic.Value(usize) = .init(0),

        const Self = @This();
        const OneCtx = struct {
            sweep: *Self,
            node: *const gs.NodeRecord,
        };

        fn executeRead(c: OneCtx) !ReadOutcome {
            const self = c.sweep;
            const node = c.node;

            _ = self.providers.ensureOpen(node.provider_key) catch {
                return .{ .polled = false, .drifted = false, .had_error = true };
            };
            var rres = self.providers.client.resourceRead(.{
                .provider_key = node.provider_key,
                .type_name = node.type_name,
                .current_state_json = node.live_state_json.?,
                .private_b64 = node.private_state_blob,
                .current_identity_json = node.identity_json,
            }) catch {
                return .{ .polled = false, .drifted = false, .had_error = true };
            };
            defer rres.deinit();
            if (rres.has_error_diag) return .{ .polled = false, .drifted = false, .had_error = true };

            var is_drifted = if (rres.new_state_json) |ns|
                !ir_mod.jsonEqual(self.alloc, node.live_state_json.?, ns)
            else
                true;

            // Filter benign ReadResource computed-field normalizations by confirming with
            // resource.plan against stored desired_config_json when available.
            if (is_drifted) {
                if (rres.new_state_json) |ns| {
                    if (node.desired_config_json) |desired_cfg| {
                        const resolved_cfg = try ir_mod.resolveConfigRefs(self.alloc, desired_cfg, self.live_states);
                        defer self.alloc.free(resolved_cfg);
                        var pres = try self.providers.client.resourcePlan(.{
                            .provider_key = node.provider_key,
                            .type_name = node.type_name,
                            .prior_state_json = ns,
                            .config_json = resolved_cfg,
                            .prior_private_b64 = rres.private_b64 orelse node.private_state_blob,
                            .prior_identity_json = rres.new_identity_json orelse node.identity_json,
                        });
                        defer pres.deinit();
                        if (!pres.has_error_diag and pres.requires_replace.len == 0) {
                            if (pres.planned_state_json) |ps| {
                                if (ir_mod.jsonEqual(self.alloc, ns, ps) and !ir_mod.containsUnknown(self.alloc, ps)) {
                                    is_drifted = false;
                                }
                            }
                        }
                    }
                }
            }

            const next_status: gs.NodeStatus = if (is_drifted) .DRIFTED else .CLEAN;
            try self.store.updateObservedState(
                node.node_id,
                rres.new_state_json,
                rres.private_b64,
                rres.new_identity_json,
                next_status,
                executor.nowUnixSeconds(self.io),
            );
            return .{ .polled = true, .drifted = is_drifted };
        }

        fn pollOne(task: scheduler.AdaptiveScheduler.Task) !void {
            const self: *@This() = @ptrCast(@alignCast(task.ctx));
            const node = self.nodes_by_id.get(task.id).?;
            const one_ctx = OneCtx{ .sweep = self, .node = node };
            const outcome = (if (self.singleflight) |sf|
                sf.do(node.node_id, one_ctx, executeRead)
            else
                executeRead(one_ctx)) catch {
                _ = self.errors.fetchAdd(1, .monotonic);
                return;
            };

            if (outcome.coalesced) {
                _ = self.coalesced.fetchAdd(1, .monotonic);
                return;
            }
            if (outcome.had_error) {
                _ = self.errors.fetchAdd(1, .monotonic);
                return;
            }
            if (!outcome.polled) return;
            _ = self.polled.fetchAdd(1, .monotonic);
            if (outcome.drifted) {
                _ = self.drifted.fetchAdd(1, .monotonic);
            } else {
                _ = self.clean.fetchAdd(1, .monotonic);
            }
        }
    };

    var live_states: std.StringHashMapUnmanaged([]const u8) = .{};
    defer live_states.deinit(alloc);
    for (nodes) |*n| {
        if (n.live_state_json) |ls| {
            try live_states.put(alloc, n.node_id, ls);
        }
    }

    var by_id: std.StringHashMapUnmanaged(*const gs.NodeRecord) = .{};
    defer by_id.deinit(alloc);
    const tasks = try alloc.alloc(scheduler.AdaptiveScheduler.Task, limit);
    defer alloc.free(tasks);

    var ctx = SweepCtx{
        .alloc = alloc,
        .io = io,
        .store = store,
        .providers = providers,
        .nodes_by_id = &by_id,
        .live_states = &live_states,
        .singleflight = opts.singleflight,
    };

    for (candidates.items[0..limit], 0..) |node, i| {
        try by_id.put(alloc, node.node_id, node);
        tasks[i] = .{
            .id = node.node_id,
            .account_id = node.account_id,
            .type_name = node.type_name,
            .ctx = &ctx,
        };
    }

    try sched.runBatch(tasks, SweepCtx.pollOne);

    const err_count = ctx.errors.load(.acquire);
    // Only renew the healthy observer heartbeat when every observed node succeeded cleanly.
    // On partial read failures (e.g. AccessDenied / dead provider), immediately invalidate
    // this observer's heartbeat (`ttl_sec = 0`, `mode = "error"`) so `substate plan` fails
    // safe to live refresh right away and `substate observe-health` / `/healthz` report unhealthy.
    if (opts.heartbeat_ttl_sec > 0) {
        if (err_count == 0) {
            const hb_now = executor.nowUnixSeconds(io);
            try store.recordObserverHeartbeat(
                opts.observer_id,
                if (opts.drifted_only) "drifted_only" else "poll",
                opts.sqs_enabled,
                hb_now,
                if (!opts.drifted_only) hb_now else 0,
                opts.heartbeat_ttl_sec,
            );
        } else {
            store.recordObserverHeartbeat(
                opts.observer_id,
                "error",
                opts.sqs_enabled,
                0,
                0,
                0,
            ) catch {};
        }
    }

    return .{
        .polled = ctx.polled.load(.acquire),
        .drifted = ctx.drifted.load(.acquire),
        .clean = ctx.clean.load(.acquire),
        .coalesced = ctx.coalesced.load(.acquire),
        .errors = err_count,
    };
}

// ==================== Option B: EventBridge -> SQS Consumer ====================

pub const SqsPollOptions = struct {
    queue_url: []const u8,
    region: []const u8 = "eu-north-1",
    aws_profile: ?[]const u8 = null,
    max_messages: u8 = 10,
    wait_time_sec: u8 = 20, // SQS long polling (AGENTS.md cost guardrail #4)
    ignore_principals: []const []const u8 = &.{},
};

pub const SqsPollSummary = struct {
    messages_received: usize = 0,
    nodes_marked_drifted: usize = 0,
    messages_deleted: usize = 0,
    ingest_errors: usize = 0,
};

pub const SqsParseOutcome = struct {
    messages_received: usize,
    nodes_marked_drifted: usize,
    ingest_errors: usize = 0,
    receipt_handles: [][]const u8,

    pub fn deinit(self: *SqsParseOutcome, alloc: Allocator) void {
        for (self.receipt_handles) |rh| alloc.free(rh);
        alloc.free(self.receipt_handles);
    }
};

/// Parses an AWS SQS `receive-message` JSON response, ingests each message body through
/// `ingestCloudTrailEvent`, and returns the receipt handles to delete in a single batch.
pub fn processSqsReceivePayload(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    sqs_json: []const u8,
) !SqsParseOutcome {
    return processSqsReceivePayloadWithOptions(alloc, io, store, sqs_json, .{});
}

/// Parses an AWS SQS `receive-message` JSON response with CloudTrail self-echo filtering
/// (`eventTime` causality and `opts.ignore_principals`). Receipt handles are returned ONLY
/// for messages ingested cleanly (including legitimately filtered self-echoes / readOnly
/// calls); messages that fail parsing or store writes are left undeleted in SQS so the
/// queue's visibility timeout can retry them or redrive them to a DLQ.
pub fn processSqsReceivePayloadWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    sqs_json: []const u8,
    opts: IngestOptions,
) !SqsParseOutcome {
    const trimmed = std.mem.trim(u8, sqs_json, " \r\n\t");
    if (trimmed.len == 0) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .ingest_errors = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    }

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, trimmed, .{}) catch {
        return error.InvalidSqsJson;
    };
    const root = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidSqsJson,
    };

    const msgs_val = root.get("Messages") orelse {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .ingest_errors = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    };
    if (msgs_val != .array) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .ingest_errors = 0,
            .receipt_handles = try alloc.alloc([]const u8, 0),
        };
    }

    var handles: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (handles.items) |h| alloc.free(h);
        handles.deinit(alloc);
    }

    var received: usize = 0;
    var marked: usize = 0;
    var ingest_errors: usize = 0;

    for (msgs_val.array.items) |msg_val| {
        if (msg_val != .object) continue;
        received += 1;

        const body_str: ?[]const u8 = if (msg_val.object.get("Body")) |body_val|
            if (body_val == .string and body_val.string.len > 0) body_val.string else null
        else
            null;

        if (body_str == null) {
            ingest_errors += 1;
            std.log.warn("SQS message missing valid Body; leaving in queue for retry/DLQ", .{});
            continue;
        }

        const msg_marked = ingestCloudTrailEventWithOptions(alloc, io, store, body_str.?, opts) catch |err| {
            ingest_errors += 1;
            std.log.warn("SQS message ingest failed ({s}); leaving in queue for retry/DLQ", .{@errorName(err)});
            continue;
        };
        marked += msg_marked;

        if (msg_val.object.get("ReceiptHandle")) |rh_val| {
            if (rh_val == .string and rh_val.string.len > 0) {
                try handles.append(alloc, try alloc.dupe(u8, rh_val.string));
            }
        }
    }

    return .{
        .messages_received = received,
        .nodes_marked_drifted = marked,
        .ingest_errors = ingest_errors,
        .receipt_handles = try handles.toOwnedSlice(alloc),
    };
}

/// Long-polls Amazon SQS (`receive-message`, batch up to 10, `WaitTimeSeconds=20`),
/// marks matching GraphStore nodes `DRIFTED`, and deletes cleanly processed messages via
/// `delete-message-batch` in a single request (leaving errored messages for retry/DLQ).
pub fn pollSqsQueueOnce(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    opts: SqsPollOptions,
) !SqsPollSummary {
    const max_str = try std.fmt.allocPrint(alloc, "{d}", .{@min(@max(opts.max_messages, 1), 10)});
    defer alloc.free(max_str);
    const wait_str = try std.fmt.allocPrint(alloc, "{d}", .{@min(opts.wait_time_sec, 20)});
    defer alloc.free(wait_str);

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    try argv.appendSlice(alloc, &.{
        "aws",
        "sqs",
        "receive-message",
        "--queue-url",
        opts.queue_url,
        "--region",
        opts.region,
        "--max-number-of-messages",
        max_str,
        "--wait-time-seconds",
        wait_str,
        "--output",
        "json",
    });
    if (opts.aws_profile) |prof| {
        try argv.appendSlice(alloc, &.{ "--profile", prof });
    }

    const recv_out = try runAwsCaptureStdout(alloc, io, argv.items);
    defer alloc.free(recv_out);

    var outcome = try processSqsReceivePayloadWithOptions(alloc, io, store, recv_out, .{
        .ignore_principals = opts.ignore_principals,
    });
    defer outcome.deinit(alloc);

    var deleted: usize = 0;
    if (outcome.receipt_handles.len > 0) {
        var entries_buf: std.Io.Writer.Allocating = .init(alloc);
        defer entries_buf.deinit();
        const ew = &entries_buf.writer;
        try ew.writeByte('[');
        for (outcome.receipt_handles, 0..) |rh, idx| {
            if (idx > 0) try ew.writeByte(',');
            try ew.print("{{\"Id\":\"m{d}\",\"ReceiptHandle\":", .{idx});
            try std.json.Stringify.value(rh, .{}, ew);
            try ew.writeByte('}');
        }
        try ew.writeByte(']');

        var del_argv: std.ArrayList([]const u8) = .empty;
        defer del_argv.deinit(alloc);
        try del_argv.appendSlice(alloc, &.{
            "aws",
            "sqs",
            "delete-message-batch",
            "--queue-url",
            opts.queue_url,
            "--region",
            opts.region,
            "--entries",
            entries_buf.written(),
            "--output",
            "json",
        });
        if (opts.aws_profile) |prof| {
            try del_argv.appendSlice(alloc, &.{ "--profile", prof });
        }

        const del_out = try runAwsCaptureStdout(alloc, io, del_argv.items);
        alloc.free(del_out);
        deleted = outcome.receipt_handles.len;
    }

    return .{
        .messages_received = outcome.messages_received,
        .nodes_marked_drifted = outcome.nodes_marked_drifted,
        .messages_deleted = deleted,
        .ingest_errors = outcome.ingest_errors,
    };
}

fn runCliCaptureStdout(alloc: Allocator, io: Io, argv: []const []const u8, cli_err: anyerror) ![]u8 {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    var waited = false;
    errdefer if (!waited) child.kill(io);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    if (child.stdout) |stdout_file| {
        var buf: [8192]u8 = undefined;
        while (true) {
            var slices = [_][]u8{&buf};
            const n = stdout_file.readStreaming(io, &slices) catch break;
            if (n == 0) break;
            try out.appendSlice(alloc, buf[0..n]);
        }
        stdout_file.close(io);
        child.stdout = null;
    }

    waited = true;
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return cli_err,
        else => return cli_err,
    }
    return try out.toOwnedSlice(alloc);
}

fn runAwsCaptureStdout(alloc: Allocator, io: Io, argv: []const []const u8) ![]u8 {
    return runCliCaptureStdout(alloc, io, argv, error.AwsCliFailed);
}

// ==================== Option B (Azure): Event Grid -> Azure Storage Queue Consumer ====================

pub const AzureQueuePollOptions = struct {
    storage_account: []const u8 = "",
    queue_name: []const u8,
    /// Storage data-plane auth mode when no connection string or SAS token is provided:
    /// `"login"` (passwordless Entra ID / Managed Identity, default) or `"key"`.
    auth_mode: []const u8 = "login",
    connection_string: ?[]const u8 = null,
    sas_token: ?[]const u8 = null,
    max_messages: u8 = 16, // Azure Storage Queue supports 1..32 per receive
    visibility_timeout_sec: u32 = 60,
    ignore_principals: []const []const u8 = &.{},
};

pub const AzureQueuePollSummary = struct {
    messages_received: usize = 0,
    nodes_marked_drifted: usize = 0,
    messages_deleted: usize = 0,
    ingest_errors: usize = 0,
};

pub const AzureQueueMessageReceipt = struct {
    id: []const u8,
    pop_receipt: []const u8,
};

pub const AzureQueueParseOutcome = struct {
    messages_received: usize,
    nodes_marked_drifted: usize,
    ingest_errors: usize = 0,
    receipts: []AzureQueueMessageReceipt,

    pub fn deinit(self: *AzureQueueParseOutcome, alloc: Allocator) void {
        for (self.receipts) |r| {
            alloc.free(r.id);
            alloc.free(r.pop_receipt);
        }
        alloc.free(self.receipts);
    }
};

fn decodeAzureQueueMessageContent(a: Allocator, raw_content: []const u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, raw_content, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidEventJson;
    if (trimmed[0] == '{' or trimmed[0] == '[') return trimmed;

    // Event Grid delivers Storage Queue payloads as Base64-encoded UTF-8 JSON by default.
    var compact: std.ArrayList(u8) = .empty;
    for (trimmed) |ch| {
        if (ch != ' ' and ch != '\t' and ch != '\r' and ch != '\n') {
            try compact.append(a, ch);
        }
    }
    const b64 = compact.items;
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return error.InvalidEventJson;
    const decoded = try a.alloc(u8, dec_len);
    std.base64.standard.Decoder.decode(decoded, b64) catch return error.InvalidEventJson;
    return decoded;
}

/// Parses an `az storage message get --output json` response, auto-decoding Base64 or raw JSON
/// Event Grid / CloudEvents / Activity Log payloads, and returns receipts only for cleanly
/// ingested messages.
pub fn processAzureQueuePayload(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    queue_json: []const u8,
) !AzureQueueParseOutcome {
    return processAzureQueuePayloadWithOptions(alloc, io, store, queue_json, .{});
}

/// Parses an `az storage message get --output json` response with Azure self-echo suppression
/// (`eventTime` causality and `opts.ignore_principals`). Message receipts are returned ONLY for
/// cleanly ingested messages (including legitimately filtered self-echoes / read-only / failed
/// ARM events); messages that fail Base64 decoding, JSON parsing, or store writes are left
/// undeleted so the queue's visibility timeout retries them.
pub fn processAzureQueuePayloadWithOptions(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    queue_json: []const u8,
    opts: IngestOptions,
) !AzureQueueParseOutcome {
    const trimmed = std.mem.trim(u8, queue_json, " \r\n\t");
    if (trimmed.len == 0) {
        return .{
            .messages_received = 0,
            .nodes_marked_drifted = 0,
            .ingest_errors = 0,
            .receipts = try alloc.alloc(AzureQueueMessageReceipt, 0),
        };
    }

    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, a, trimmed, .{}) catch {
        return error.InvalidAzureQueueJson;
    };
    const msgs = switch (parsed.value) {
        .array => |arr| arr.items,
        else => return error.InvalidAzureQueueJson,
    };

    var receipts: std.ArrayList(AzureQueueMessageReceipt) = .empty;
    errdefer {
        for (receipts.items) |r| {
            alloc.free(r.id);
            alloc.free(r.pop_receipt);
        }
        receipts.deinit(alloc);
    }

    var received: usize = 0;
    var marked: usize = 0;
    var ingest_errors: usize = 0;

    for (msgs) |msg_val| {
        if (msg_val != .object) continue;
        received += 1;

        const content_raw: ?[]const u8 = if (msg_val.object.get("content")) |cv|
            if (cv == .string and cv.string.len > 0) cv.string else null
        else
            null;

        if (content_raw == null) {
            ingest_errors += 1;
            std.log.warn("Azure Storage Queue message missing valid content; leaving in queue for retry", .{});
            continue;
        }

        const decoded_json = decodeAzureQueueMessageContent(a, content_raw.?) catch |err| {
            ingest_errors += 1;
            std.log.warn("Azure Storage Queue message decode failed ({s}); leaving in queue for retry", .{@errorName(err)});
            continue;
        };

        const msg_marked = ingestAzureEventWithOptions(alloc, io, store, decoded_json, opts) catch |err| {
            ingest_errors += 1;
            std.log.warn("Azure Storage Queue message ingest failed ({s}); leaving in queue for retry", .{@errorName(err)});
            continue;
        };
        marked += msg_marked;

        const msg_id: ?[]const u8 = if (msg_val.object.get("id")) |v|
            if (v == .string and v.string.len > 0) v.string else null
        else
            null;
        const pop_receipt: ?[]const u8 = if (msg_val.object.get("popReceipt")) |v|
            if (v == .string and v.string.len > 0) v.string else null
        else
            null;

        if (msg_id != null and pop_receipt != null) {
            const id_dup = try alloc.dupe(u8, msg_id.?);
            errdefer alloc.free(id_dup);
            const pr_dup = try alloc.dupe(u8, pop_receipt.?);
            errdefer alloc.free(pr_dup);
            try receipts.append(alloc, .{ .id = id_dup, .pop_receipt = pr_dup });
        }
    }

    return .{
        .messages_received = received,
        .nodes_marked_drifted = marked,
        .ingest_errors = ingest_errors,
        .receipts = try receipts.toOwnedSlice(alloc),
    };
}

fn appendAzureStorageAuthArgs(
    alloc: Allocator,
    argv: *std.ArrayList([]const u8),
    opts: AzureQueuePollOptions,
) !void {
    if (opts.connection_string) |cs| {
        if (cs.len > 0) {
            try argv.appendSlice(alloc, &.{ "--connection-string", cs });
            return;
        }
    }
    if (opts.storage_account.len == 0) return error.MissingAzureStorageAccount;
    try argv.appendSlice(alloc, &.{ "--account-name", opts.storage_account });
    if (opts.sas_token) |sas| {
        if (sas.len > 0) {
            try argv.appendSlice(alloc, &.{ "--sas-token", sas });
            return;
        }
    }
    try argv.appendSlice(alloc, &.{ "--auth-mode", opts.auth_mode });
}

/// Polls an Azure Storage Queue (`az storage message get`, up to 32 messages), marks matching
/// GraphStore nodes `DRIFTED`, and deletes cleanly processed messages via `az storage message delete`
/// (leaving errored messages in the queue until visibility timeout expires for retry).
pub fn pollAzureQueueOnce(
    alloc: Allocator,
    io: Io,
    store: gs.GraphStore,
    opts: AzureQueuePollOptions,
) !AzureQueuePollSummary {
    const max_str = try std.fmt.allocPrint(alloc, "{d}", .{@min(@max(opts.max_messages, 1), 32)});
    defer alloc.free(max_str);
    const vis_str = try std.fmt.allocPrint(alloc, "{d}", .{@min(@max(opts.visibility_timeout_sec, 1), 604800)});
    defer alloc.free(vis_str);

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    try argv.appendSlice(alloc, &.{
        "az",
        "storage",
        "message",
        "get",
        "--queue-name",
        opts.queue_name,
        "--num-messages",
        max_str,
        "--visibility-timeout",
        vis_str,
        "--only-show-errors",
        "--output",
        "json",
    });
    try appendAzureStorageAuthArgs(alloc, &argv, opts);

    const recv_out = try runCliCaptureStdout(alloc, io, argv.items, error.AzureCliFailed);
    defer alloc.free(recv_out);

    var outcome = try processAzureQueuePayloadWithOptions(alloc, io, store, recv_out, .{
        .ignore_principals = opts.ignore_principals,
    });
    defer outcome.deinit(alloc);

    var deleted: usize = 0;
    for (outcome.receipts) |rcpt| {
        var del_argv: std.ArrayList([]const u8) = .empty;
        defer del_argv.deinit(alloc);
        try del_argv.appendSlice(alloc, &.{
            "az",
            "storage",
            "message",
            "delete",
            "--queue-name",
            opts.queue_name,
            "--id",
            rcpt.id,
            "--pop-receipt",
            rcpt.pop_receipt,
            "--only-show-errors",
            "--output",
            "none",
        });
        try appendAzureStorageAuthArgs(alloc, &del_argv, opts);

        const del_out = try runCliCaptureStdout(alloc, io, del_argv.items, error.AzureCliFailed);
        alloc.free(del_out);
        deleted += 1;
    }

    return .{
        .messages_received = outcome.messages_received,
        .nodes_marked_drifted = outcome.nodes_marked_drifted,
        .messages_deleted = deleted,
        .ingest_errors = outcome.ingest_errors,
    };
}

test "CloudTrail EventBridge event marks matching node DRIFTED" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/audit-logs",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"prod-audit-logs-1111\",\"bucket\":\"prod-audit-logs-1111\"}",
        .status = .CLEAN,
    });

    const event =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "region": "eu-north-1",
        \\  "detail": {
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "prod-audit-logs-1111" }
        \\  }
        \\}
    ;

    const marked = try ingestCloudTrailEvent(alloc, io, store, event);
    try std.testing.expectEqual(@as(usize, 1), marked);

    var node = (try store.getNode(alloc, "s3/audit-logs")).?;
    defer node.deinit(alloc);
    try std.testing.expectEqual(gs.NodeStatus.DRIFTED, node.status);
}

test "SQS ReceiveMessage batch parses EventBridge CloudTrail payload and returns receipt handles" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/drift-target",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"substate-obs-bucket\",\"bucket\":\"substate-obs-bucket\"}",
        .status = .CLEAN,
    });

    const sqs_payload =
        \\{
        \\  "Messages": [
        \\    {
        \\      "MessageId": "msg-1",
        \\      "ReceiptHandle": "rh-abc-123",
        \\      "Body": "{\"source\":\"aws.s3\",\"account\":\"111122223333\",\"region\":\"eu-north-1\",\"detail\":{\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"requestParameters\":{\"bucketName\":\"substate-obs-bucket\"}}}"
        \\    }
        \\  ]
        \\}
    ;

    var res = try processSqsReceivePayload(alloc, io, store, sqs_payload);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 1), res.messages_received);
    try std.testing.expectEqual(@as(usize, 1), res.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 1), res.receipt_handles.len);
    try std.testing.expectEqualStrings("rh-abc-123", res.receipt_handles[0]);

    var node = (try store.getNode(alloc, "s3/drift-target")).?;
    defer node.deinit(alloc);
    try std.testing.expectEqual(gs.NodeStatus.DRIFTED, node.status);
}

test "ReadSingleflight coalesces concurrent observer reads for the same node_id into a single execution" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var sf = ReadSingleflight.init(alloc, io);
    defer sf.deinit();

    const Shared = struct {
        sf: *ReadSingleflight,
        io: Io,
        exec_calls: std.atomic.Value(usize) = .init(0),
        coalesced: std.atomic.Value(usize) = .init(0),
        drifted_seen: std.atomic.Value(usize) = .init(0),

        fn work(self: *@This()) !ReadOutcome {
            _ = self.exec_calls.fetchAdd(1, .monotonic);
            Io.sleep(self.io, Io.Duration.fromMilliseconds(80), .awake) catch {};
            return .{ .polled = true, .drifted = true };
        }

        fn worker(self: *@This()) void {
            const out = self.sf.do("s3/hot-bucket", self, work) catch return;
            if (out.coalesced) _ = self.coalesced.fetchAdd(1, .monotonic);
            if (out.drifted) _ = self.drifted_seen.fetchAdd(1, .monotonic);
        }
    };

    var shared = Shared{ .sf = &sf, .io = io };
    var threads: [6]std.Thread = undefined;
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Shared.worker, .{&shared});
    }
    for (&threads) |t| t.join();

    try std.testing.expectEqual(@as(usize, 1), shared.exec_calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 5), shared.coalesced.load(.acquire));
    try std.testing.expectEqual(@as(usize, 6), shared.drifted_seen.load(.acquire));
}

test "parseRfc3339Unix parses CloudTrail UTC, fractional seconds, leap days, and offsets" {
    try std.testing.expectEqual(@as(?i64, 0), parseRfc3339Unix("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T12:34:56Z"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T12:34:56.789Z"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T14:34:56+02:00"));
    try std.testing.expectEqual(@as(?i64, 1709210096), parseRfc3339Unix("2024-02-29T07:34:56-05:00"));
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339Unix("not-a-timestamp"));
    try std.testing.expectEqual(@as(?i64, null), parseRfc3339Unix("2024-13-01T00:00:00Z"));
}

test "CloudTrail eventTime causality ignores delayed echoes from substate apply and catches newer drift" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    // Node committed CLEAN by `substate apply` at 2026-12-20T18:00:10Z (1797789610).
    const commit_ts = parseRfc3339Unix("2026-12-20T18:00:10Z").?;
    try store.upsertNode(.{
        .node_id = "s3/app-bucket",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"echo-test-bucket\",\"bucket\":\"echo-test-bucket\"}",
        .status = .CLEAN,
        .last_observed_at = commit_ts,
    });

    // 1. Delayed CloudTrail echo from substate's own apply (eventTime 18:00:08Z <= commit_ts) -> ignored!
    const delayed_echo =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "time": "2026-12-20T18:00:45Z",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:08Z",
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "echo-test-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestCloudTrailEvent(alloc, io, store, delayed_echo));
    {
        var n = (try store.getNode(alloc, "s3/app-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, n.status);
    }

    // 2. Exact same-second eventTime (18:00:10Z == commit_ts) -> also ignored!
    const same_sec_echo =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:10Z",
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "echo-test-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestCloudTrailEvent(alloc, io, store, same_sec_echo));

    // 3. Real out-of-band Console edit AFTER apply (18:00:12Z > commit_ts) -> marked DRIFTED!
    const real_drift =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:12Z",
        \\    "eventName": "PutBucketTagging",
        \\    "requestParameters": { "bucketName": "echo-test-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEvent(alloc, io, store, real_drift));
    {
        var n = (try store.getNode(alloc, "s3/app-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n.status);
    }
}

test "ignore_principals suppresses deployer role events while catching human edits and deleting SQS echoes" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/ci-bucket",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"ci-managed-bucket\",\"bucket\":\"ci-managed-bucket\"}",
        .status = .CLEAN,
        .last_observed_at = 1000,
    });

    const ignore = [_][]const u8{
        "arn:aws:iam::111122223333:role/substate-ci-deployer",
    };

    // 1. Deployer role event (matched via sessionContext.sessionIssuer.arn) via SQS ->
    //    0 nodes marked drifted, AND receipt handle still returned so SQS deletes the message!
    const sqs_deployer =
        \\{
        \\  "Messages": [
        \\    {
        \\      "MessageId": "m-ci",
        \\      "ReceiptHandle": "rh-ci-echo",
        \\      "Body": "{\"source\":\"aws.s3\",\"account\":\"111122223333\",\"detail\":{\"eventTime\":\"2026-12-20T18:05:00Z\",\"eventName\":\"PutBucketTagging\",\"userIdentity\":{\"type\":\"AssumedRole\",\"arn\":\"arn:aws:sts::111122223333:assumed-role/substate-ci-deployer/run-99\",\"sessionContext\":{\"sessionIssuer\":{\"arn\":\"arn:aws:iam::111122223333:role/substate-ci-deployer\"}}},\"requestParameters\":{\"bucketName\":\"ci-managed-bucket\"}}}"
        \\    }
        \\  ]
        \\}
    ;
    var res_ci = try processSqsReceivePayloadWithOptions(alloc, io, store, sqs_deployer, .{
        .ignore_principals = &ignore,
    });
    defer res_ci.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), res_ci.messages_received);
    try std.testing.expectEqual(@as(usize, 0), res_ci.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 1), res_ci.receipt_handles.len);
    try std.testing.expectEqualStrings("rh-ci-echo", res_ci.receipt_handles[0]);
    {
        var n = (try store.getNode(alloc, "s3/ci-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, n.status);
    }

    // 2. Human Console user event with the SAME ignore list -> marked DRIFTED!
    const human_event =
        \\{
        \\  "source": "aws.s3",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:06:00Z",
        \\    "eventName": "PutBucketTagging",
        \\    "userIdentity": {
        \\      "type": "IAMUser",
        \\      "arn": "arn:aws:iam::111122223333:user/human-operator"
        \\    },
        \\    "requestParameters": { "bucketName": "ci-managed-bucket" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEventWithOptions(alloc, io, store, human_event, .{
        .ignore_principals = &ignore,
    }));
    {
        var n = (try store.getNode(alloc, "s3/ci-bucket")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n.status);
    }
}

test "SQS batch leaves failed messages undeleted for retry/DLQ while deleting succeeded siblings" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "s3/good-bucket",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"good-bucket-1\",\"bucket\":\"good-bucket-1\"}",
        .status = .CLEAN,
    });

    const sqs_payload =
        \\{
        \\  "Messages": [
        \\    {
        \\      "MessageId": "m-corrupt",
        \\      "ReceiptHandle": "rh-corrupt-keep",
        \\      "Body": "{not valid json"
        \\    },
        \\    {
        \\      "MessageId": "m-empty",
        \\      "ReceiptHandle": "rh-empty-keep",
        \\      "Body": ""
        \\    },
        \\    {
        \\      "MessageId": "m-good",
        \\      "ReceiptHandle": "rh-good-delete",
        \\      "Body": "{\"source\":\"aws.s3\",\"account\":\"111122223333\",\"detail\":{\"eventName\":\"PutBucketTagging\",\"readOnly\":false,\"requestParameters\":{\"bucketName\":\"good-bucket-1\"}}}"
        \\    }
        \\  ]
        \\}
    ;

    var res = try processSqsReceivePayload(alloc, io, store, sqs_payload);
    defer res.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 3), res.messages_received);
    try std.testing.expectEqual(@as(usize, 1), res.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 2), res.ingest_errors);
    try std.testing.expectEqual(@as(usize, 1), res.receipt_handles.len);
    try std.testing.expectEqualStrings("rh-good-delete", res.receipt_handles[0]);
}

test "CloudTrail ingest filters readOnly, excludes userIdentity, matches resources[].ARN & queueUrl, and catches same-second human edits" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const ts = parseRfc3339Unix("2026-12-20T18:00:10Z").?;
    try store.upsertNode(.{
        .node_id = "iam/operator-role",
        .account_id = "111122223333",
        .region = "us-east-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_iam_role",
        .live_state_json = "{\"arn\":\"arn:aws:iam::111122223333:role/human-admin\",\"name\":\"human-admin\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });
    try store.upsertNode(.{
        .node_id = "sqs/orders",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_sqs_queue",
        .live_state_json = "{\"url\":\"https://sqs.eu-north-1.amazonaws.com/111122223333/orders\",\"arn\":\"arn:aws:sqs:eu-north-1:111122223333:orders\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });
    try store.upsertNode(.{
        .node_id = "kms/data-key",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_kms_key",
        .live_state_json = "{\"arn\":\"arn:aws:kms:eu-north-1:111122223333:key/1234abcd-5678\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });

    const ignore = [_][]const u8{"arn:aws:iam::111122223333:role/substate-ci-deployer"};

    // 1. readOnly=true event is ignored defensively.
    const ro_ev =
        \\{
        \\  "source": "aws.sqs",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:01:00Z",
        \\    "eventName": "GetQueueAttributes",
        \\    "readOnly": true,
        \\    "requestParameters": { "queueUrl": "https://sqs.eu-north-1.amazonaws.com/111122223333/orders" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestCloudTrailEventWithOptions(alloc, io, store, ro_ev, .{
        .ignore_principals = &ignore,
    }));

    // 2. Same-second human mutation on SQS queueUrl: marks sqs/orders DRIFTED, and does NOT
    //    falsely mark iam/operator-role DRIFTED even though its ARN is in userIdentity!
    const sqs_ev =
        \\{
        \\  "source": "aws.sqs",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:00:10Z",
        \\    "eventName": "SetQueueAttributes",
        \\    "readOnly": false,
        \\    "userIdentity": { "arn": "arn:aws:iam::111122223333:role/human-admin" },
        \\    "requestParameters": { "queueUrl": "https://sqs.eu-north-1.amazonaws.com/111122223333/orders" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEventWithOptions(alloc, io, store, sqs_ev, .{
        .ignore_principals = &ignore,
    }));
    {
        var role = (try store.getNode(alloc, "iam/operator-role")).?;
        defer role.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, role.status);
        var q = (try store.getNode(alloc, "sqs/orders")).?;
        defer q.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, q.status);
    }

    // 3. Uppercase `detail.resources[].ARN` matches KMS key node.
    const kms_ev =
        \\{
        \\  "source": "aws.kms",
        \\  "account": "111122223333",
        \\  "detail": {
        \\    "eventTime": "2026-12-20T18:02:00Z",
        \\    "eventName": "DisableKey",
        \\    "readOnly": false,
        \\    "resources": [
        \\      { "ARN": "arn:aws:kms:eu-north-1:111122223333:key/1234abcd-5678", "accountId": "111122223333" }
        \\    ]
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestCloudTrailEventWithOptions(alloc, io, store, kms_ev, .{
        .ignore_principals = &ignore,
    }));
    {
        var k = (try store.getNode(alloc, "kms/data-key")).?;
        defer k.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, k.status);
    }
}

test "Azure Event Grid matches case-insensitive ARM URIs without Resource Group or prefix collisions" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const sub = "00000000-0000-0000-0000-000000000000";
    try store.upsertNode(.{
        .node_id = "azure/rg/prod",
        .account_id = sub,
        .region = "swedencentral",
        .provider_key = "azurerm:prod",
        .type_name = "azurerm_resource_group",
        .live_state_json = "{\"id\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod\",\"name\":\"rg-prod\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "azure/sa/app",
        .account_id = sub,
        .region = "swedencentral",
        .provider_key = "azurerm:prod",
        .type_name = "azurerm_storage_account",
        .live_state_json = "{\"id\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stapp\",\"name\":\"stapp\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "azure/sa/app2",
        .account_id = sub,
        .region = "swedencentral",
        .provider_key = "azurerm:prod",
        .type_name = "azurerm_storage_account",
        .live_state_json = "{\"id\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stapp2\",\"name\":\"stapp2\"}",
        .status = .CLEAN,
    });

    // 1. Editing the Resource Group itself (lowercase `resourcegroups`) must mark ONLY azure/rg/prod,
    //    NOT child storage accounts inside rg-prod!
    const rg_ev =
        \\{
        \\  "id": "eg-1",
        \\  "topic": "/subscriptions/00000000-0000-0000-0000-000000000000",
        \\  "subject": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-prod",
        \\  "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        \\  "eventTime": "2026-12-20T18:10:00.1234567Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-prod",
        \\    "operationName": "Microsoft.Resources/subscriptions/resourceGroups/write",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000"
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestEvent(alloc, io, store, rg_ev));
    {
        var rg = (try store.getNode(alloc, "azure/rg/prod")).?;
        defer rg.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, rg.status);
        var sa1 = (try store.getNode(alloc, "azure/sa/app")).?;
        defer sa1.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, sa1.status);
        var sa2 = (try store.getNode(alloc, "azure/sa/app2")).?;
        defer sa2.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, sa2.status);
    }

    // 2. Editing `stapp` (with mixed casing) marks ONLY azure/sa/app, NOT `stapp2`!
    const sa_ev =
        \\{
        \\  "id": "eg-2",
        \\  "topic": "/subscriptions/00000000-0000-0000-0000-000000000000",
        \\  "subject": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/RG-PROD/providers/microsoft.storage/storageaccounts/stapp",
        \\  "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        \\  "eventTime": "2026-12-20T18:11:00Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/RG-PROD/providers/microsoft.storage/storageaccounts/stapp",
        \\    "operationName": "Microsoft.Storage/storageAccounts/write",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000"
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestAzureEvent(alloc, io, store, sa_ev));
    {
        var sa1 = (try store.getNode(alloc, "azure/sa/app")).?;
        defer sa1.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, sa1.status);
        var sa2 = (try store.getNode(alloc, "azure/sa/app2")).?;
        defer sa2.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, sa2.status);
    }
}

test "Azure tag normalization, sub-resource parent fallback, CloudEvents v1.0, and Activity Log records" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    // Intentionally store with default account_id to verify graceful fallback when `--account` was omitted.
    try store.upsertNode(.{
        .node_id = "azure/nsg/web",
        .account_id = "111122223333",
        .region = "swedencentral",
        .provider_key = "azurerm:default",
        .type_name = "azurerm_network_security_group",
        .live_state_json = "{\"id\":\"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-web\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "azure/nsg/app",
        .account_id = "11111111-2222-3333-4444-555555555555",
        .region = "swedencentral",
        .provider_key = "azurerm:default",
        .type_name = "azurerm_network_security_group",
        .live_state_json = "{\"id\":\"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-app\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "azure/nsg/app-rule-https",
        .account_id = "11111111-2222-3333-4444-555555555555",
        .region = "swedencentral",
        .provider_key = "azurerm:default",
        .type_name = "azurerm_network_security_rule",
        .live_state_json = "{\"id\":\"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-app/securityRules/allow-https\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "azure/kv/secrets",
        .account_id = "11111111-2222-3333-4444-555555555555",
        .region = "swedencentral",
        .provider_key = "azurerm:default",
        .type_name = "azurerm_key_vault",
        .live_state_json = "{\"id\":\"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-prod\"}",
        .status = .CLEAN,
    });

    // 1. Out-of-band inline security rule added on nsg-web (no standalone rule node) -> falls back to parent nsg-web!
    const cloudevent_inline_rule =
        \\[{
        \\  "specversion": "1.0",
        \\  "type": "Microsoft.Resources.ResourceWriteSuccess",
        \\  "source": "/subscriptions/11111111-2222-3333-4444-555555555555",
        \\  "subject": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/rogue-ssh",
        \\  "time": "2026-12-20T18:20:00Z",
        \\  "id": "ce-1",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/rogue-ssh",
        \\    "operationName": "Microsoft.Network/networkSecurityGroups/securityRules/write",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "11111111-2222-3333-4444-555555555555"
        \\  }
        \\}]
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestEvent(alloc, io, store, cloudevent_inline_rule));
    {
        var nsg = (try store.getNode(alloc, "azure/nsg/web")).?;
        defer nsg.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, nsg.status);
    }

    // 2. Mutation on tracked standalone child rule `allow-https` marks ONLY the child rule, NOT parent nsg-app!
    const child_rule_ev =
        \\{
        \\  "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        \\  "eventTime": "2026-12-20T18:21:00Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-app/securityRules/allow-https",
        \\    "operationName": "Microsoft.Network/networkSecurityGroups/securityRules/write",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "11111111-2222-3333-4444-555555555555"
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestAzureEvent(alloc, io, store, child_rule_ev));
    {
        var rule = (try store.getNode(alloc, "azure/nsg/app-rule-https")).?;
        defer rule.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, rule.status);
        var parent = (try store.getNode(alloc, "azure/nsg/app")).?;
        defer parent.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.CLEAN, parent.status);
    }

    // 3. Azure Activity Log Diagnostic Settings `{"records": [...]}` tag write on Key Vault
    //    (`/providers/Microsoft.Resources/tags/default` normalized to Key Vault ARM ID).
    const activity_log_records =
        \\{
        \\  "records": [
        \\    {
        \\      "time": "2026-12-20T18:22:00Z",
        \\      "resourceId": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-prod/providers/Microsoft.Resources/tags/default",
        \\      "operationName": { "value": "Microsoft.Resources/tags/write", "localizedValue": "Write Tags" },
        \\      "resultType": "Success",
        \\      "caller": "operator@example.com"
        \\    }
        \\  ]
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestEvent(alloc, io, store, activity_log_records));
    {
        var kv = (try store.getNode(alloc, "azure/kv/secrets")).?;
        defer kv.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, kv.status);
    }
}

test "Azure ingest filters failures, read-only actions, deployer principals, and enforces causality" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const ts = parseRfc3339Unix("2026-12-20T18:00:10Z").?;
    try store.upsertNode(.{
        .node_id = "azure/sa/prod",
        .account_id = "00000000-0000-0000-0000-000000000000",
        .region = "swedencentral",
        .provider_key = "azurerm:prod",
        .type_name = "azurerm_storage_account",
        .live_state_json = "{\"id\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01\"}",
        .status = .CLEAN,
        .last_observed_at = ts,
    });

    const ignore = [_][]const u8{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"};

    // 1. Failed Event Grid event -> ignored!
    const failed_ev =
        \\{
        \\  "eventType": "Microsoft.Resources.ResourceWriteFailure",
        \\  "eventTime": "2026-12-20T18:05:00Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01",
        \\    "operationName": "Microsoft.Storage/storageAccounts/write",
        \\    "status": "Failed",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000"
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestAzureEventWithOptions(alloc, io, store, failed_ev, .{
        .ignore_principals = &ignore,
    }));

    // 2. Read-only `listKeys/action` ResourceActionSuccess -> ignored!
    const list_keys_ev =
        \\{
        \\  "eventType": "Microsoft.Resources.ResourceActionSuccess",
        \\  "eventTime": "2026-12-20T18:05:00Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01",
        \\    "operationName": "Microsoft.Storage/storageAccounts/listKeys/action",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000"
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestAzureEventWithOptions(alloc, io, store, list_keys_ev, .{
        .ignore_principals = &ignore,
    }));

    // 3. Deployer Service Principal (case-insensitive appid match) -> ignored!
    const sp_echo =
        \\{
        \\  "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        \\  "eventTime": "2026-12-20T18:05:00Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01",
        \\    "operationName": "Microsoft.Storage/storageAccounts/write",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000",
        \\    "claims": { "appid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestAzureEventWithOptions(alloc, io, store, sp_echo, .{
        .ignore_principals = &ignore,
    }));

    // 4. Stale echo (eventTime < last_observed_at) -> ignored!
    const stale_echo =
        \\{
        \\  "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        \\  "eventTime": "2026-12-20T18:00:09Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01",
        \\    "operationName": "Microsoft.Storage/storageAccounts/write",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000",
        \\    "claims": { "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "human@example.com" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try ingestAzureEventWithOptions(alloc, io, store, stale_echo, .{
        .ignore_principals = &ignore,
    }));

    // 5. Same-second human mutating action (`regenerateKey/action`) with `ignore_principals` set -> caught!
    const human_action =
        \\{
        \\  "eventType": "Microsoft.Resources.ResourceActionSuccess",
        \\  "eventTime": "2026-12-20T18:00:10Z",
        \\  "data": {
        \\    "resourceUri": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01",
        \\    "operationName": "Microsoft.Storage/storageAccounts/regenerateKey/action",
        \\    "status": "Succeeded",
        \\    "subscriptionId": "00000000-0000-0000-0000-000000000000",
        \\    "claims": { "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "human@example.com" }
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 1), try ingestAzureEventWithOptions(alloc, io, store, human_action, .{
        .ignore_principals = &ignore,
    }));
    {
        var n = (try store.getNode(alloc, "azure/sa/prod")).?;
        defer n.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n.status);
    }
}

test "Azure Storage Queue batch decodes Base64 Event Grid + raw JSON and preserves failed messages for retry" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    const sub = "00000000-0000-0000-0000-000000000000";
    try store.upsertNode(.{
        .node_id = "azure/sa/b64",
        .account_id = sub,
        .region = "swedencentral",
        .provider_key = "azurerm:prod",
        .type_name = "azurerm_storage_account",
        .live_state_json = "{\"id\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-q/providers/Microsoft.Storage/storageAccounts/stb64\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "azure/sa/raw",
        .account_id = sub,
        .region = "swedencentral",
        .provider_key = "azurerm:prod",
        .type_name = "azurerm_storage_account",
        .live_state_json = "{\"id\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-q/providers/Microsoft.Storage/storageAccounts/straw\"}",
        .status = .CLEAN,
    });

    const b64_event =
        \\{"eventType":"Microsoft.Resources.ResourceWriteSuccess","eventTime":"2026-12-20T18:30:00Z","data":{"resourceUri":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-q/providers/Microsoft.Storage/storageAccounts/stb64","operationName":"Microsoft.Storage/storageAccounts/write","status":"Succeeded","subscriptionId":"00000000-0000-0000-0000-000000000000"}}
    ;
    const enc_len = std.base64.standard.Encoder.calcSize(b64_event.len);
    const b64_buf = try alloc.alloc(u8, enc_len);
    defer alloc.free(b64_buf);
    const b64_str = std.base64.standard.Encoder.encode(b64_buf, b64_event);

    const queue_payload = try std.fmt.allocPrint(alloc,
        \\[
        \\  {{
        \\    "id": "msg-corrupt-b64",
        \\    "popReceipt": "pr-corrupt-keep",
        \\    "content": "!!!not-base64-or-json!!!"
        \\  }},
        \\  {{
        \\    "id": "msg-empty",
        \\    "popReceipt": "pr-empty-keep",
        \\    "content": ""
        \\  }},
        \\  {{
        \\    "id": "msg-b64-good",
        \\    "popReceipt": "pr-b64-delete",
        \\    "content": "{s}"
        \\  }},
        \\  {{
        \\    "id": "msg-raw-good",
        \\    "popReceipt": "pr-raw-delete",
        \\    "content": "{{\"eventType\":\"Microsoft.Resources.ResourceDeleteSuccess\",\"eventTime\":\"2026-12-20T18:31:00Z\",\"data\":{{\"resourceUri\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-q/providers/Microsoft.Storage/storageAccounts/straw\",\"operationName\":\"Microsoft.Storage/storageAccounts/delete\",\"status\":\"Succeeded\",\"subscriptionId\":\"00000000-0000-0000-0000-000000000000\"}}}}"
        \\  }}
        \\]
    , .{b64_str});
    defer alloc.free(queue_payload);

    var outcome = try processAzureQueuePayload(alloc, io, store, queue_payload);
    defer outcome.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 4), outcome.messages_received);
    try std.testing.expectEqual(@as(usize, 2), outcome.nodes_marked_drifted);
    try std.testing.expectEqual(@as(usize, 2), outcome.ingest_errors);
    try std.testing.expectEqual(@as(usize, 2), outcome.receipts.len);
    try std.testing.expectEqualStrings("msg-b64-good", outcome.receipts[0].id);
    try std.testing.expectEqualStrings("pr-b64-delete", outcome.receipts[0].pop_receipt);
    try std.testing.expectEqualStrings("msg-raw-good", outcome.receipts[1].id);
    try std.testing.expectEqualStrings("pr-raw-delete", outcome.receipts[1].pop_receipt);

    {
        var n1 = (try store.getNode(alloc, "azure/sa/b64")).?;
        defer n1.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n1.status);
        var n2 = (try store.getNode(alloc, "azure/sa/raw")).?;
        defer n2.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.DRIFTED, n2.status);
    }
}

// ==================== EventBridge & Lambda ESM Filter Generator ====================

pub const EventPatternScope = enum {
    all,
    regional,
    global,

    pub fn fromString(s: []const u8) ?EventPatternScope {
        if (std.mem.eql(u8, s, "all")) return .all;
        if (std.mem.eql(u8, s, "regional")) return .regional;
        if (std.mem.eql(u8, s, "global")) return .global;
        return null;
    }
};

pub const ObservePatternOptions = struct {
    scope: EventPatternScope = .all,
    ignore_principals: []const []const u8 = &.{},
    esm_filter: bool = false,
    include_canary: bool = true,
};

/// Maps a Terraform/OpenTofu AWS resource type (e.g. `aws_vpc`, `aws_s3_bucket`, `aws_db_cluster`)
/// to its CloudTrail `detail.eventSource` (e.g. `ec2.amazonaws.com`, `s3.amazonaws.com`, `rds.amazonaws.com`).
/// Returns null for non-AWS resource types.
pub fn awsTypeToEventSource(alloc: Allocator, type_name: []const u8) Allocator.Error!?[]u8 {
    if (!std.mem.startsWith(u8, type_name, "aws_")) return null;
    const rest = type_name[4..];

    // Special Terraform resource prefixes whose CloudTrail eventSource differs from the first token.
    const ec2_prefixes = [_][]const u8{
        "vpc",                 "subnet",         "security_group",         "instance",
        "route",               "ec2_",           "ebs_",                   "eip",
        "internet_gateway",    "nat_gateway",    "network_",               "launch_template",
        "key_pair",            "ami",            "placement_group",        "flow_log",
        "egress_only_",        "vpn_",           "customer_gateway",       "dx_",
        "default_vpc",         "default_subnet", "default_security_group", "default_route_table",
        "default_network_acl",
    };
    for (ec2_prefixes) |p| {
        if (std.mem.startsWith(u8, rest, p) and !std.mem.startsWith(u8, rest, "route53")) {
            return try alloc.dupe(u8, "ec2.amazonaws.com");
        }
    }

    if (std.mem.startsWith(u8, rest, "db_") or std.mem.startsWith(u8, rest, "rds_") or
        std.mem.startsWith(u8, rest, "docdb_") or std.mem.startsWith(u8, rest, "neptune_"))
    {
        return try alloc.dupe(u8, "rds.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "cloudwatch_event_") or std.mem.startsWith(u8, rest, "scheduler_")) {
        return try alloc.dupe(u8, "events.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "cloudwatch_log_")) {
        return try alloc.dupe(u8, "logs.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "cloudwatch_")) {
        return try alloc.dupe(u8, "monitoring.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "api_gateway_") or std.mem.startsWith(u8, rest, "apigatewayv2_")) {
        return try alloc.dupe(u8, "apigateway.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "lb") or std.mem.startsWith(u8, rest, "alb")) {
        return try alloc.dupe(u8, "elasticloadbalancing.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "efs_")) {
        return try alloc.dupe(u8, "elasticfilesystem.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "sfn_")) {
        return try alloc.dupe(u8, "states.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "opensearch_")) {
        return try alloc.dupe(u8, "es.amazonaws.com");
    }
    if (std.mem.startsWith(u8, rest, "appautoscaling_")) {
        return try alloc.dupe(u8, "application-autoscaling.amazonaws.com");
    }

    const sep = std.mem.indexOfScalar(u8, rest, '_') orelse rest.len;
    const svc = rest[0..sep];
    if (svc.len == 0) return null;
    return try std.fmt.allocPrint(alloc, "{s}.amazonaws.com", .{svc});
}

/// Returns true for AWS control-plane services whose CloudTrail management events emit in `us-east-1`.
pub fn isGlobalEventSource(event_source: []const u8) bool {
    const globals = [_][]const u8{
        "iam.amazonaws.com",
        "cloudfront.amazonaws.com",
        "route53.amazonaws.com",
        "organizations.amazonaws.com",
        "sts.amazonaws.com",
        "globalaccelerator.amazonaws.com",
        "support.amazonaws.com",
        "budgets.amazonaws.com",
    };
    for (globals) |g| {
        if (std.mem.eql(u8, event_source, g)) return true;
    }
    return false;
}

/// Converts an IAM role ARN (`arn:aws:iam::<acct>:role/<name>`) into the corresponding
/// boundary-safe STS assumed-role prefix (`arn:aws:sts::<acct>:assumed-role/<name>/`)
/// used in CloudTrail `detail.userIdentity.arn`.
fn iamRoleToAssumedRolePrefix(alloc: Allocator, prefix: []const u8) Allocator.Error!?[]u8 {
    const iam_marker = ":iam::";
    const role_marker = ":role/";
    const iam_idx = std.mem.indexOf(u8, prefix, iam_marker) orelse return null;
    const after_iam = prefix[iam_idx + iam_marker.len ..];
    const role_idx = std.mem.indexOf(u8, after_iam, role_marker) orelse return null;
    const partition_prefix = prefix[0..iam_idx];
    const acct = after_iam[0..role_idx];
    const role_name = after_iam[role_idx + role_marker.len ..];
    if (acct.len == 0 or role_name.len == 0) return null;
    const suffix = if (role_name[role_name.len - 1] == '/') "" else "/";
    return try std.fmt.allocPrint(alloc, "{s}:sts::{s}:assumed-role/{s}{s}", .{ partition_prefix, acct, role_name, suffix });
}

fn collectExpandedIgnorePrefixes(
    alloc: Allocator,
    ignore_principals: []const []const u8,
) Allocator.Error![][]const u8 {
    var prefixes: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (prefixes.items) |p| alloc.free(p);
        prefixes.deinit(alloc);
    }
    var seen: std.StringHashMapUnmanaged(void) = .{};
    defer seen.deinit(alloc);

    for (ignore_principals) |raw_p| {
        const p = std.mem.trim(u8, raw_p, " \r\n\t");
        if (p.len == 0) continue;
        if (try iamRoleToAssumedRolePrefix(alloc, p)) |sts_p| {
            // For IAM roles, CloudTrail `userIdentity.arn` always has the assumed-role form
            // `arn:aws:sts::<acct>:assumed-role/<role>/<session>`; trailing `/` prevents
            // `role/deploy` from falsely suppressing `role/deploy-admin`.
            if (!seen.contains(sts_p)) {
                try seen.put(alloc, sts_p, {});
                try prefixes.append(alloc, sts_p);
            } else {
                alloc.free(sts_p);
            }
            const role_with_slash = if (p[p.len - 1] == '/') try alloc.dupe(u8, p) else try std.fmt.allocPrint(alloc, "{s}/", .{p});
            if (!seen.contains(role_with_slash)) {
                try seen.put(alloc, role_with_slash, {});
                try prefixes.append(alloc, role_with_slash);
            } else {
                alloc.free(role_with_slash);
            }
        } else if (!seen.contains(p)) {
            const dup = try alloc.dupe(u8, p);
            try seen.put(alloc, dup, {});
            try prefixes.append(alloc, dup);
        }
    }
    return try prefixes.toOwnedSlice(alloc);
}

const PrincipalFilterMode = enum {
    none,
    eventbridge_or,
    esm_exclude_arn,
    esm_missing_arn,
};

fn writeEventDetailFilterJson(
    w: anytype,
    sources: []const []const u8,
    ignore_prefixes: []const []const u8,
    mode: PrincipalFilterMode,
) !void {
    try w.writeAll("{\"detail-type\":[\"AWS API Call via CloudTrail\"],\"detail\":{\"readOnly\":[false],\"errorCode\":[{\"exists\":false}],\"eventSource\":[");
    for (sources, 0..) |src, idx| {
        if (idx > 0) try w.writeByte(',');
        try std.json.Stringify.value(src, .{}, w);
    }
    try w.writeByte(']');

    switch (mode) {
        .none => {},
        .eventbridge_or => {
            if (ignore_prefixes.len > 0) {
                // Match events where `userIdentity.arn` is absent (e.g., AWSService control-plane
                // mutations) OR does not start with any ignored deployer principal prefix.
                try w.writeAll(",\"$or\":[{\"userIdentity\":{\"arn\":[{\"exists\":false}]}},{\"userIdentity\":{\"arn\":[{\"anything-but\":{\"prefix\":[");
                for (ignore_prefixes, 0..) |p, idx| {
                    if (idx > 0) try w.writeByte(',');
                    try std.json.Stringify.value(p, .{}, w);
                }
                try w.writeAll("]}}]}}]");
            }
        },
        .esm_exclude_arn => {
            if (ignore_prefixes.len > 0) {
                try w.writeAll(",\"userIdentity\":{\"arn\":[{\"anything-but\":{\"prefix\":[");
                for (ignore_prefixes, 0..) |p, idx| {
                    if (idx > 0) try w.writeByte(',');
                    try std.json.Stringify.value(p, .{}, w);
                }
                try w.writeAll("]}}]}");
            }
        },
        .esm_missing_arn => {
            try w.writeAll(",\"userIdentity\":{\"arn\":[{\"exists\":false}]}");
        },
    }
    try w.writeAll("}}");
}

/// Generates a minimal EventBridge `event_pattern` JSON (or Lambda SQS Event Source Mapping
/// `FilterCriteria` JSON when `opts.esm_filter == true`) containing ONLY the CloudTrail
/// `eventSource` services present in `store`, with `"readOnly":[false]`,
/// `"errorCode":[{"exists":false}]`, and optional boundary-safe `anything-but` exclusions
/// for CI deployer principals while preserving `AWSService` events without `userIdentity.arn`.
pub fn generateObservePatternJson(
    alloc: Allocator,
    store: gs.GraphStore,
    opts: ObservePatternOptions,
) ![]u8 {
    const nodes = try store.listNodes(alloc);
    defer {
        for (nodes) |*n| n.deinit(alloc);
        alloc.free(nodes);
    }

    var src_set: std.StringHashMapUnmanaged(void) = .{};
    defer src_set.deinit(alloc);
    var sources: std.ArrayList([]const u8) = .empty;
    defer {
        for (sources.items) |s| alloc.free(s);
        sources.deinit(alloc);
    }

    for (nodes) |n| {
        if (n.live_state_json == null) continue;
        const ev_src = (try awsTypeToEventSource(alloc, n.type_name)) orelse continue;
        const is_glob = isGlobalEventSource(ev_src);
        const keep = switch (opts.scope) {
            .all => true,
            .regional => !is_glob,
            .global => is_glob,
        };
        if (!keep or src_set.contains(ev_src)) {
            alloc.free(ev_src);
            continue;
        }
        try src_set.put(alloc, ev_src, {});
        try sources.append(alloc, ev_src);
    }

    std.mem.sort([]const u8, sources.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);

    const ignore_prefixes = try collectExpandedIgnorePrefixes(alloc, opts.ignore_principals);
    defer {
        for (ignore_prefixes) |p| alloc.free(p);
        alloc.free(ignore_prefixes);
    }

    var buf: std.Io.Writer.Allocating = .init(alloc);
    errdefer buf.deinit();
    const w = &buf.writer;

    if (!opts.esm_filter) {
        try writeEventDetailFilterJson(w, sources.items, ignore_prefixes, if (ignore_prefixes.len > 0) .eventbridge_or else .none);
    } else {
        // AWS Lambda SQS Event Source Mapping FilterCriteria wraps the SQS message JSON under `"body"`
        // and ORs up to 5 filter patterns at the top level (Lambda ESM does not use `$or`).
        try w.writeAll("{\"Filters\":[{\"Pattern\":");
        {
            var inner_buf: std.Io.Writer.Allocating = .init(alloc);
            defer inner_buf.deinit();
            const iw = &inner_buf.writer;
            try iw.writeAll("{\"body\":");
            try writeEventDetailFilterJson(iw, sources.items, ignore_prefixes, if (ignore_prefixes.len > 0) .esm_exclude_arn else .none);
            try iw.writeByte('}');
            try std.json.Stringify.value(inner_buf.written(), .{}, w);
        }
        try w.writeByte('}');

        if (ignore_prefixes.len > 0) {
            // Second OR'd filter preserves AWSService control-plane events that have no `userIdentity.arn`.
            try w.writeAll(",{\"Pattern\":");
            var inner_buf: std.Io.Writer.Allocating = .init(alloc);
            defer inner_buf.deinit();
            const iw = &inner_buf.writer;
            try iw.writeAll("{\"body\":");
            try writeEventDetailFilterJson(iw, sources.items, &.{}, .esm_missing_arn);
            try iw.writeByte('}');
            try std.json.Stringify.value(inner_buf.written(), .{}, w);
            try w.writeByte('}');
        }

        if (opts.include_canary) {
            try w.writeAll(",{\"Pattern\":");
            try std.json.Stringify.value("{\"body\":{\"source\":[\"substate.observe\"],\"detail-type\":[\"substate.observe.canary\"]}}", .{}, w);
            try w.writeByte('}');
        }
        try w.writeAll("]}");
    }

    return try buf.toOwnedSlice();
}

test "generateObservePatternJson derives minimal EventBridge & Lambda ESM filters from GraphStore" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
    const store = sqlite.graphStore();
    defer store.deinit();

    try store.upsertNode(.{
        .node_id = "net/vpc",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_vpc",
        .live_state_json = "{\"id\":\"vpc-01234567\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "s3/app",
        .account_id = "111122223333",
        .region = "eu-north-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_s3_bucket",
        .live_state_json = "{\"id\":\"my-app-bucket\",\"bucket\":\"my-app-bucket\"}",
        .status = .CLEAN,
    });
    try store.upsertNode(.{
        .node_id = "iam/app-role",
        .account_id = "111122223333",
        .region = "us-east-1",
        .provider_key = "aws:111122223333",
        .type_name = "aws_iam_role",
        .live_state_json = "{\"arn\":\"arn:aws:iam::111122223333:role/app\"}",
        .status = .CLEAN,
    });

    const ignore = [_][]const u8{"arn:aws:iam::111122223333:role/substate-ci-deployer"};

    // 1. Regional scope excludes iam.amazonaws.com (global us-east-1) and includes ec2 + s3,
    //    errorCode exists:false, $or missing-arn support, and boundary-safe trailing-slash assumed-role prefix.
    const regional = try generateObservePatternJson(alloc, store, .{
        .scope = .regional,
        .ignore_principals = &ignore,
    });
    defer alloc.free(regional);
    try std.testing.expect(std.mem.indexOf(u8, regional, "\"ec2.amazonaws.com\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, regional, "\"s3.amazonaws.com\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, regional, "\"iam.amazonaws.com\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, regional, "\"readOnly\":[false]") != null);
    try std.testing.expect(std.mem.indexOf(u8, regional, "\"errorCode\":[{\"exists\":false}]") != null);
    try std.testing.expect(std.mem.indexOf(u8, regional, "\"$or\":[{\"userIdentity\":{\"arn\":[{\"exists\":false}]}}") != null);
    try std.testing.expect(std.mem.indexOf(u8, regional, "arn:aws:sts::111122223333:assumed-role/substate-ci-deployer/") != null);

    // 2. Global scope includes ONLY iam.amazonaws.com.
    const global_pat = try generateObservePatternJson(alloc, store, .{ .scope = .global });
    defer alloc.free(global_pat);
    try std.testing.expect(std.mem.indexOf(u8, global_pat, "\"iam.amazonaws.com\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, global_pat, "\"s3.amazonaws.com\"") == null);

    // 3. Lambda SQS Event Source Mapping FilterCriteria includes missing-arn OR filter + canary pass-through.
    const esm = try generateObservePatternJson(alloc, store, .{
        .scope = .all,
        .ignore_principals = &ignore,
        .esm_filter = true,
        .include_canary = true,
    });
    defer alloc.free(esm);
    try std.testing.expect(std.mem.indexOf(u8, esm, "\"Filters\":[") != null);
    try std.testing.expect(std.mem.indexOf(u8, esm, "exists\\\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, esm, "substate.observe.canary") != null);
}

test "CloudTrail chaos corpus parity (spec/cloudtrail_chaos_corpus.json)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const sqlite_store = @import("../store/sqlite.zig");

    const raw = try std.Io.Dir.cwd().readFileAlloc(io, "spec/cloudtrail_chaos_corpus.json", alloc, .limited(2 * 1024 * 1024));
    defer alloc.free(raw);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, raw, .{});
    defer parsed.deinit();
    const root = parsed.value.object;

    const commit_ts: i64 = root.get("commit_timestamp").?.integer;
    const ig_arr = root.get("ignore_principals").?.array.items;
    var ignore_list = try alloc.alloc([]const u8, ig_arr.len);
    defer alloc.free(ignore_list);
    for (ig_arr, 0..) |v, i| ignore_list[i] = v.string;

    const nodes_arr = root.get("nodes").?.array.items;
    const cases_arr = root.get("cases").?.array.items;
    try std.testing.expect(cases_arr.len >= 25);

    for (cases_arr) |tc_val| {
        const tc = tc_val.object;
        const expect_error = tc.get("expect_error").?.bool;
        const expect_drifted = tc.get("expect_drifted").?.array.items;

        const sqlite = try sqlite_store.SqliteStore.open(alloc, io, ":memory:");
        const store = sqlite.graphStore();
        defer store.deinit();

        for (nodes_arr) |nv| {
            const no = nv.object;
            const nid = no.get("node_id").?.string;
            const acct = no.get("account_id").?.string;
            const tname = no.get("type").?.string;
            const status_s = no.get("status").?.string;
            const status = try gs.NodeStatus.fromString(status_s);
            const eids = no.get("external_ids").?.array.items;
            // Construct minimal live_state_json containing primary `id` and `arn` from external_ids.
            var st_buf: std.Io.Writer.Allocating = .init(alloc);
            defer st_buf.deinit();
            const sw = &st_buf.writer;
            try sw.writeAll("{\"id\":");
            try std.json.Stringify.value(eids[0].string, .{}, sw);
            if (eids.len > 1) {
                try sw.writeAll(",\"arn\":");
                try std.json.Stringify.value(eids[1].string, .{}, sw);
            }
            try sw.writeByte('}');

            try store.upsertNode(.{
                .node_id = nid,
                .account_id = acct,
                .region = "eu-north-1",
                .provider_key = "aws:111122223333",
                .type_name = tname,
                .live_state_json = st_buf.written(),
                .status = status,
                .last_observed_at = commit_ts,
            });
        }

        var ev_owned: ?[]u8 = null;
        defer if (ev_owned) |b| alloc.free(b);
        const body: []const u8 = if (tc.get("raw_body")) |rb|
            rb.string
        else blk: {
            var eb: std.Io.Writer.Allocating = .init(alloc);
            errdefer eb.deinit();
            try std.json.Stringify.value(tc.get("event").?, .{}, &eb.writer);
            ev_owned = try eb.toOwnedSlice();
            break :blk ev_owned.?;
        };

        const res = ingestCloudTrailEventWithOptions(alloc, io, store, body, .{
            .ignore_principals = ignore_list,
        });
        if (expect_error) {
            try std.testing.expectError(error.InvalidEventJson, res);
            continue;
        }
        _ = try res;

        var actual_drifted: usize = 0;
        for (nodes_arr) |nv| {
            const no = nv.object;
            const nid = no.get("node_id").?.string;
            const init_status = no.get("status").?.string;
            var got = (try store.getNode(alloc, nid)).?;
            defer got.deinit(alloc);

            if (std.mem.eql(u8, init_status, "IN_FLIGHT")) {
                try std.testing.expectEqual(gs.NodeStatus.IN_FLIGHT, got.status);
            }
            var should_drift = false;
            for (expect_drifted) |ed| {
                if (std.mem.eql(u8, ed.string, nid)) should_drift = true;
            }
            if (should_drift) {
                try std.testing.expectEqual(gs.NodeStatus.DRIFTED, got.status);
                actual_drifted += 1;
            } else if (!std.mem.eql(u8, init_status, "IN_FLIGHT")) {
                try std.testing.expectEqual(gs.NodeStatus.CLEAN, got.status);
            }
        }
        try std.testing.expectEqual(expect_drifted.len, actual_drifted);
    }
}
