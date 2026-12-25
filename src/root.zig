const std = @import("std");

pub const sqlite3 = @import("sqlite3");
pub const graph_ir = @import("ir/graph_ir.zig");
pub const shim = @import("shim/client.zig");
pub const graph_store = @import("store/graph_store.zig");
pub const sqlite_store = @import("store/sqlite.zig");
pub const postgres_store = @import("store/postgres.zig");
pub const migrate_store = @import("store/migrate.zig");
pub const dag = @import("engine/dag.zig");
pub const scheduler = @import("engine/scheduler.zig");
pub const resilience = @import("engine/resilience.zig");
pub const metrics = @import("engine/metrics.zig");
pub const hcl_runtime = @import("engine/hcl_runtime.zig");
pub const planner = @import("engine/planner.zig");
pub const executor = @import("engine/executor.zig");
pub const observer = @import("engine/observer.zig");
pub const reconciler = @import("engine/reconciler.zig");
pub const health = @import("engine/health.zig");
pub const tfstate = @import("importer/tfstate.zig");
pub const opentofu = @import("registry/opentofu.zig");
pub const verification_gates = @import("tests/verification_gates.zig");
pub const store_contract = @import("tests/store_contract.zig");
pub const prop_wal_lease = @import("tests/prop_wal_lease.zig");

pub fn sqliteVersion() []const u8 {
    return std.mem.span(sqlite3.sqlite3_libversion());
}

test {
    _ = graph_ir;
    _ = shim;
    _ = graph_store;
    _ = sqlite_store;
    _ = postgres_store;
    _ = migrate_store;
    _ = dag;
    _ = scheduler;
    _ = resilience;
    _ = metrics;
    _ = planner;
    _ = executor;
    _ = observer;
    _ = reconciler;
    _ = health;
    _ = tfstate;
    _ = opentofu;
    _ = verification_gates;
    _ = store_contract;
    _ = prop_wal_lease;
}
