const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const is_linux = b.graph.host.result.os.tag == .linux;

    // Crypto library prefix — forwarded to the zesu dependency so its accel_impl
    // module resolves C headers at build time.
    const crypto_prefix: []const u8 = b.option(
        []const u8,
        "crypto-prefix",
        "Native crypto dependency prefix (default: /opt/homebrew on macOS, /usr/local on Linux)",
    ) orelse (if (is_linux) "/usr/local" else "/opt/homebrew");

    // ── zesu dependency ───────────────────────────────────────────────────────
    // Compiled ReleaseSafe so Zig's bounds/overflow safety checks fire as
    // SIGABRT — the crash signal AFL++ captures.
    const zesu_dep = b.dependency("zesu", .{
        .target = target,
        .optimize = std.builtin.OptimizeMode.ReleaseSafe,
        .@"crypto-prefix" = crypto_prefix,
    });

    const primitives_mod  = zesu_dep.module("primitives");
    const bytecode_mod    = zesu_dep.module("bytecode");
    const state_mod       = zesu_dep.module("state");
    const database_mod    = zesu_dep.module("database");
    const context_mod     = zesu_dep.module("context");
    const precompile_mod  = zesu_dep.module("precompile");
    const handler_mod     = zesu_dep.module("handler");
    const zesu_alloc_mod  = zesu_dep.module("zesu_allocator");
    const executor_mod    = zesu_dep.module("executor");
    const input_mod       = zesu_dep.module("input");
    const ssz_decode_mod  = zesu_dep.module("ssz_decode");

    // ── Shared input decoder module ───────────────────────────────────────────
    const input_decoder_mod = b.addModule("input_decoder", .{
        .root_source_file = b.path("src/afl/harness/input_decoder.zig"),
        .target = target,
        .optimize = optimize,
    });
    input_decoder_mod.addImport("primitives", primitives_mod);

    // ── AFL++ static harness library ──────────────────────────────────────────
    // zig build afl-lib  →  zig-out/lib/libzesu-afl-fuzz.a
    //
    // The Makefile's `harness` target links this .a with afl-clang-fast and the
    // native crypto libraries.
    const afl_lib = b.addLibrary(.{
        .name = "zesu-afl-fuzz",
        .linkage = .static,
        .root_module = b.addModule("zesu-afl-fuzz-root", .{
            .root_source_file = b.path("src/afl/harness/entry.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        }),
    });
    afl_lib.root_module.addImport("primitives",     primitives_mod);
    afl_lib.root_module.addImport("bytecode",       bytecode_mod);
    afl_lib.root_module.addImport("state",          state_mod);
    afl_lib.root_module.addImport("database",       database_mod);
    afl_lib.root_module.addImport("context",        context_mod);
    afl_lib.root_module.addImport("precompile",     precompile_mod);
    afl_lib.root_module.addImport("handler",        handler_mod);
    afl_lib.root_module.addImport("zesu_allocator", zesu_alloc_mod);
    afl_lib.root_module.addImport("executor",       executor_mod);
    afl_lib.root_module.addImport("input",          input_mod);
    afl_lib.root_module.addImport("ssz_decode",     ssz_decode_mod);

    b.installArtifact(afl_lib);
    const afl_lib_step = b.step("afl-lib", "Build AFL++ fuzzing harness static library (zig-out/lib/libzesu-afl-fuzz.a)");
    afl_lib_step.dependOn(&b.addInstallArtifact(afl_lib, .{}).step);

    // ── fuzz2spec ─────────────────────────────────────────────────────────────
    // zig build fuzz2spec  →  zig-out/bin/fuzz2spec
    const fuzz2spec_exe = b.addExecutable(.{
        .name = "fuzz2spec",
        .root_module = b.addModule("fuzz2spec-root", .{
            .root_source_file = b.path("src/afl/tools/fuzz2spec.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    fuzz2spec_exe.root_module.addImport("primitives",    primitives_mod);
    fuzz2spec_exe.root_module.addImport("input_decoder", input_decoder_mod);
    b.installArtifact(fuzz2spec_exe);
    const fuzz2spec_step = b.step("fuzz2spec", "Build fuzz-input-to-spec-test converter");
    fuzz2spec_step.dependOn(&b.addInstallArtifact(fuzz2spec_exe, .{}).step);

    // ── gen-seeds ─────────────────────────────────────────────────────────────
    // zig build gen-seeds  →  zig-out/bin/gen-seeds
    const gen_seeds_exe = b.addExecutable(.{
        .name = "gen-seeds",
        .root_module = b.addModule("gen-seeds-root", .{
            .root_source_file = b.path("src/afl/tools/gen_seeds.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    gen_seeds_exe.root_module.addImport("primitives",    primitives_mod);
    gen_seeds_exe.root_module.addImport("input_decoder", input_decoder_mod);
    b.installArtifact(gen_seeds_exe);
    const gen_seeds_step = b.step("gen-seeds", "Build seed corpus generator from spec-test fixtures");
    gen_seeds_step.dependOn(&b.addInstallArtifact(gen_seeds_exe, .{}).step);
}
