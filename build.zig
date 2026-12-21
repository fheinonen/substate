const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // 1. Translate SQLite3 C header into a regular Zig module (no @cImport in Zig 0.17).
    const sqlite_tc = b.addTranslateC(.{
        .root_source_file = b.path("vendor/sqlite/sqlite3.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const sqlite_mod = sqlite_tc.createModule();
    sqlite_mod.addIncludePath(b.path("vendor/sqlite"));
    sqlite_mod.addCSourceFile(.{
        .file = b.path("vendor/sqlite/sqlite3.c"),
        .flags = &.{
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_ENABLE_FTS5",
            "-DSQLITE_ENABLE_JSON1",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-DSQLITE_DQS=0",
            "-fno-sanitize=undefined",
        },
    });
    sqlite_mod.link_libc = true;

    // 1b. Translate PostgreSQL libpq C header into a regular Zig module (no @cImport in Zig 0.17).
    const pg_wf = b.addWriteFiles();
    const pg_header = pg_wf.add("pg_wrapper.h", "#include <libpq-fe.h>\n");
    const libpq_tc = b.addTranslateC(.{
        .root_source_file = pg_header,
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const libpq_mod = libpq_tc.createModule();
    var pg_inc_code: u8 = 0;
    if (b.runAllowFail(&.{ "pg_config", "--includedir" }, &pg_inc_code, .ignore)) |raw_inc| {
        const inc_dir = std.mem.trim(u8, raw_inc, " \r\n\t");
        if (inc_dir.len > 0) {
            libpq_tc.addSystemIncludePath(.{ .cwd_relative = inc_dir });
        }
    } else |_| {}
    var pg_lib_code: u8 = 0;
    if (b.runAllowFail(&.{ "pg_config", "--libdir" }, &pg_lib_code, .ignore)) |raw_lib| {
        const lib_dir = std.mem.trim(u8, raw_lib, " \r\n\t");
        if (lib_dir.len > 0) {
            libpq_mod.addLibraryPath(.{ .cwd_relative = lib_dir });
        }
    } else |_| {}
    for ([_][]const u8{
        "/usr/include/postgresql",
        "/opt/homebrew/opt/libpq/include",
        "/opt/homebrew/include",
        "/usr/local/opt/libpq/include",
        "/usr/local/include",
        "/usr/include",
    }) |fallback_inc| {
        if (std.Io.Dir.cwd().openDir(b.graph.io, fallback_inc, .{})) |d| {
            d.close(b.graph.io);
            libpq_tc.addSystemIncludePath(.{ .cwd_relative = fallback_inc });
        } else |_| {}
    }
    for ([_][]const u8{
        "/opt/homebrew/opt/libpq/lib",
        "/opt/homebrew/lib",
        "/usr/local/opt/libpq/lib",
    }) |fallback_lib| {
        if (std.Io.Dir.cwd().openDir(b.graph.io, fallback_lib, .{})) |d| {
            d.close(b.graph.io);
            libpq_mod.addLibraryPath(.{ .cwd_relative = fallback_lib });
        } else |_| {}
    }
    libpq_mod.linkSystemLibrary("pq", .{});
    libpq_mod.link_libc = true;

    // 2. Core substate library module.
    const lib_mod = b.addModule("substate", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "sqlite3", .module = sqlite_mod },
            .{ .name = "libpq", .module = libpq_mod },
        },
    });

    // 3. Main CLI executable (`zig-out/bin/substate`).
    const exe = b.addExecutable(.{
        .name = "substate",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "substate", .module = lib_mod },
                .{ .name = "sqlite3", .module = sqlite_mod },
                .{ .name = "libpq", .module = libpq_mod },
            },
        }),
    });
    const install_exe = b.addInstallArtifact(exe, .{});
    b.getInstallStep().dependOn(&install_exe.step);

    // 4. Build Go tfshim binary (`zig-out/bin/tfshim`) and testprovider (`zig-out/bin/testprovider`).
    const build_tfshim = b.addSystemCommand(&.{ "go", "build", "-o" });
    const tfshim_bin = build_tfshim.addOutputFileArg("tfshim");
    build_tfshim.addArg(".");
    build_tfshim.setCwd(b.path("tfshim"));
    build_tfshim.has_side_effects = true;
    const install_tfshim = b.addInstallBinFile(tfshim_bin, "tfshim");
    b.getInstallStep().dependOn(&install_tfshim.step);

    const build_testprovider = b.addSystemCommand(&.{ "go", "build", "-o" });
    const testprovider_bin = build_testprovider.addOutputFileArg("testprovider");
    build_testprovider.addArg("./cmd/testprovider");
    build_testprovider.setCwd(b.path("tfshim"));
    build_testprovider.has_side_effects = true;
    const install_testprovider = b.addInstallBinFile(testprovider_bin, "testprovider");
    b.getInstallStep().dependOn(&install_testprovider.step);

    const tfshim_step = b.step("tfshim", "Build Go tfshim and testprovider binaries");
    tfshim_step.dependOn(&install_tfshim.step);
    tfshim_step.dependOn(&install_testprovider.step);

    // 5. Run CLI step (`zig build run -- ...`).
    const run_step = b.step("run", "Run substate CLI");
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    run_step.dependOn(&run_cmd.step);

    // 6. Test step (`zig build test`): builds both binaries, runs Zig tests & Go tests.
    const lib_tests = b.addTest(.{
        .root_module = lib_mod,
    });
    const run_lib_tests = b.addRunArtifact(lib_tests);
    run_lib_tests.step.dependOn(b.getInstallStep());
    run_lib_tests.setEnvironmentVariable("SUBSTATE_TFSHIM_BIN", "zig-out/bin/tfshim");
    run_lib_tests.setEnvironmentVariable("SUBSTATE_TESTPROVIDER_BIN", "zig-out/bin/testprovider");
    run_lib_tests.setEnvironmentVariable("SUBSTATE_BIN", "zig-out/bin/substate");
    if (b.option([]const u8, "pg-url", "PostgreSQL URL for live PostgresStore integration test")) |pg_url| {
        run_lib_tests.setEnvironmentVariable("SUBSTATE_TEST_PG_URL", pg_url);
        run_lib_tests.has_side_effects = true;
    }

    const go_tests = b.addSystemCommand(&.{ "go", "test", "-race", "-v", "./..." });
    go_tests.setCwd(b.path("tfshim"));
    go_tests.step.dependOn(&install_testprovider.step);

    const test_step = b.step("test", "Build binaries and run all Zig and Go tests");
    test_step.dependOn(&run_lib_tests.step);
    test_step.dependOn(&go_tests.step);

    // 7. Massive-scale zero-cost PoC benchmark (`zig build scale-poc`).
    const scale_exe = b.addExecutable(.{
        .name = "substate-scale-poc",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/bench/scale_poc.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "substate", .module = lib_mod },
                .{ .name = "sqlite3", .module = sqlite_mod },
            },
        }),
    });
    const run_scale_poc = b.addRunArtifact(scale_exe);
    run_scale_poc.step.dependOn(b.getInstallStep());
    run_scale_poc.setEnvironmentVariable("SUBSTATE_TFSHIM_BIN", "zig-out/bin/tfshim");
    run_scale_poc.setEnvironmentVariable("SUBSTATE_TESTPROVIDER_BIN", "zig-out/bin/testprovider");
    run_scale_poc.setEnvironmentVariable("SUBSTATE_MAX_OPEN_PROVIDERS", "8");

    const scale_step = b.step("scale-poc", "Run 200-account / 10,000-node zero-cost massive-scale PoC");
    scale_step.dependOn(&run_scale_poc.step);
}
