const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const dag = @import("dag.zig");

pub const BucketConfig = struct {
    capacity: f64 = 10.0,
    refill_per_sec: f64 = 20.0,
};

const TokenBucket = struct {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill_ns: i96,

    fn refill(self: *TokenBucket, now_ns: i96) void {
        if (now_ns <= self.last_refill_ns) return;
        const elapsed_sec = @as(f64, @floatFromInt(now_ns - self.last_refill_ns)) / 1_000_000_000.0;
        self.tokens = @min(self.capacity, self.tokens + elapsed_sec * self.refill_per_sec);
        self.last_refill_ns = now_ns;
    }

    /// Consumes 1 token if available (returns 0), otherwise returns wait time in nanoseconds.
    fn tryTake(self: *TokenBucket, now_ns: i96) u64 {
        self.refill(now_ns);
        if (self.tokens >= 1.0) {
            self.tokens -= 1.0;
            return 0;
        }
        const needed = 1.0 - self.tokens;
        const wait_sec = needed / @max(self.refill_per_sec, 0.001);
        const wait_ns_f = wait_sec * 1_000_000_000.0;
        return @max(@as(u64, 1_000_000), @as(u64, @intFromFloat(@ceil(wait_ns_f))));
    }
};

/// Adaptive multi-account scheduler with per-(account_id, aws_service) token buckets.
/// Ensures throttling on one saturated (account, service) never stalls unrelated accounts.
pub const AdaptiveScheduler = struct {
    alloc: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    default_cfg: BucketConfig,
    overrides: std.StringHashMapUnmanaged(BucketConfig) = .{},
    buckets: std.StringHashMapUnmanaged(TokenBucket) = .{},
    max_concurrency: usize,

    pub fn init(alloc: Allocator, io: Io, default_cfg: BucketConfig, max_concurrency: usize) AdaptiveScheduler {
        return .{
            .alloc = alloc,
            .io = io,
            .default_cfg = default_cfg,
            .max_concurrency = @max(max_concurrency, 1),
        };
    }

    pub fn deinit(self: *AdaptiveScheduler) void {
        var oit = self.overrides.keyIterator();
        while (oit.next()) |k| self.alloc.free(k.*);
        self.overrides.deinit(self.alloc);

        var bit = self.buckets.keyIterator();
        while (bit.next()) |k| self.alloc.free(k.*);
        self.buckets.deinit(self.alloc);
    }

    /// Sets a custom rate limit for a specific `(account_id, aws_service)` bucket.
    pub fn setBucketOverride(self: *AdaptiveScheduler, account_id: []const u8, aws_service: []const u8, cfg: BucketConfig) !void {
        const key = try std.fmt.allocPrint(self.alloc, "{s}:{s}", .{ account_id, aws_service });
        errdefer self.alloc.free(key);

        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        if (self.overrides.fetchRemove(key)) |old| {
            self.alloc.free(old.key);
        }
        try self.overrides.put(self.alloc, key, cfg);

        // Reset existing bucket if already created.
        if (self.buckets.fetchRemove(key)) |old_b| {
            self.alloc.free(old_b.key);
        }
    }

    /// Acquires one token for `(account_id, aws_service)`, sleeping ONLY for this bucket's
    /// refill delay without holding the scheduler mutex.
    pub fn acquire(self: *AdaptiveScheduler, account_id: []const u8, aws_service: []const u8) !void {
        const key = try std.fmt.allocPrint(self.alloc, "{s}:{s}", .{ account_id, aws_service });
        defer self.alloc.free(key);

        while (true) {
            const now_ns = Io.Clock.awake.now(self.io).nanoseconds;
            var wait_ns: u64 = 0;

            {
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);

                const gop = try self.buckets.getOrPut(self.alloc, key);
                if (!gop.found_existing) {
                    const owned_key = try self.alloc.dupe(u8, key);
                    gop.key_ptr.* = owned_key;
                    const cfg = self.overrides.get(key) orelse self.default_cfg;
                    gop.value_ptr.* = .{
                        .capacity = cfg.capacity,
                        .refill_per_sec = cfg.refill_per_sec,
                        .tokens = cfg.capacity,
                        .last_refill_ns = now_ns,
                    };
                }
                wait_ns = gop.value_ptr.tryTake(now_ns);
            }

            if (wait_ns == 0) return;
            Io.sleep(self.io, Io.Duration.fromNanoseconds(@intCast(wait_ns)), .awake) catch {};
        }
    }

    pub const Task = struct {
        id: []const u8,
        account_id: []const u8,
        type_name: []const u8,
        ctx: *anyopaque,
    };

    pub const TaskFn = *const fn (task: Task) anyerror!void;

    /// Executes a batch of independent tasks concurrently across up to `max_concurrency`
    /// worker threads, respecting per-(account_id, aws_service) token buckets.
    pub fn runBatch(self: *AdaptiveScheduler, tasks: []const Task, func: TaskFn) !void {
        if (tasks.len == 0) return;
        const worker_count = @min(self.max_concurrency, tasks.len);
        if (worker_count == 1) {
            for (tasks) |t| {
                const svc = dag.extractAwsService(t.type_name);
                try self.acquire(t.account_id, svc);
                try func(t);
            }
            return;
        }

        const Shared = struct {
            sched: *AdaptiveScheduler,
            tasks: []const Task,
            func: TaskFn,
            next_idx: std.atomic.Value(usize) = .init(0),
            err_mu: Io.Mutex = .init,
            first_err: ?anyerror = null,

            fn worker(s: *@This()) void {
                while (true) {
                    if (s.hasError()) return;
                    const idx = s.next_idx.fetchAdd(1, .monotonic);
                    if (idx >= s.tasks.len) return;
                    const t = s.tasks[idx];
                    const svc = dag.extractAwsService(t.type_name);
                    s.sched.acquire(t.account_id, svc) catch |e| {
                        s.recordError(e);
                        return;
                    };
                    s.func(t) catch |e| {
                        s.recordError(e);
                        return;
                    };
                }
            }

            fn hasError(s: *@This()) bool {
                s.err_mu.lockUncancelable(s.sched.io);
                defer s.err_mu.unlock(s.sched.io);
                return s.first_err != null;
            }

            fn recordError(s: *@This(), e: anyerror) void {
                s.err_mu.lockUncancelable(s.sched.io);
                defer s.err_mu.unlock(s.sched.io);
                if (s.first_err == null) s.first_err = e;
            }
        };

        var shared = Shared{
            .sched = self,
            .tasks = tasks,
            .func = func,
        };

        const threads = try self.alloc.alloc(std.Thread, worker_count);
        defer self.alloc.free(threads);

        var spawned: usize = 0;
        {
            errdefer for (threads[0..spawned]) |t| t.join();
            for (0..worker_count) |i| {
                threads[i] = try std.Thread.spawn(.{}, Shared.worker, .{&shared});
                spawned += 1;
            }
        }
        for (threads[0..spawned]) |t| t.join();

        if (shared.first_err) |e| return e;
    }
};

test "AdaptiveScheduler isolates throttled (account, service) from unrelated accounts" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var sched = AdaptiveScheduler.init(alloc, io, .{ .capacity = 50, .refill_per_sec = 500 }, 8);
    defer sched.deinit();

    // Intentionally throttle account 0000:s3 heavily (1 burst, 10/sec => ~100ms per op).
    try sched.setBucketOverride("0000", "s3", .{ .capacity = 1, .refill_per_sec = 10 });

    const Ctx = struct {
        io: Io,
        fast_completed: std.atomic.Value(usize) = .init(0),
        slow_completed: std.atomic.Value(usize) = .init(0),
        fast_max_ms: std.atomic.Value(i64) = .init(0),
        start_ns: i96,
    };
    var ctx = Ctx{ .io = io, .start_ns = Io.Clock.awake.now(io).nanoseconds };

    var tasks: [14]AdaptiveScheduler.Task = undefined;
    // 4 tasks in throttled account "0000"
    for (0..4) |i| {
        tasks[i] = .{ .id = "slow", .account_id = "0000", .type_name = "aws_s3_bucket", .ctx = &ctx };
    }
    // 10 tasks in unrelated account "1111"
    for (4..14) |i| {
        tasks[i] = .{ .id = "fast", .account_id = "1111", .type_name = "aws_s3_bucket", .ctx = &ctx };
    }

    try sched.runBatch(&tasks, struct {
        fn run(t: AdaptiveScheduler.Task) !void {
            const c: *Ctx = @ptrCast(@alignCast(t.ctx));
            if (std.mem.eql(u8, t.account_id, "1111")) {
                const elapsed_ms: i64 = @intCast(@divTrunc(Io.Clock.awake.now(c.io).nanoseconds - c.start_ns, 1_000_000));
                _ = c.fast_max_ms.fetchMax(elapsed_ms, .monotonic);
                _ = c.fast_completed.fetchAdd(1, .monotonic);
            } else {
                _ = c.slow_completed.fetchAdd(1, .monotonic);
            }
        }
    }.run);

    try std.testing.expectEqual(@as(usize, 10), ctx.fast_completed.load(.acquire));
    try std.testing.expectEqual(@as(usize, 4), ctx.slow_completed.load(.acquire));
    // Fast account must finish far earlier than slow account's ~300ms throttle queue!
    try std.testing.expect(ctx.fast_max_ms.load(.acquire) < 150);
}
