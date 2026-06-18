// create_seeds.zig — One-shot tool to write hand-crafted binary seed files.
//
// Run once from the zesu-fuzz repo root: zig run src/afl/seeds/create_seeds.zig
//
// Creates seed corpora for all five harnesses:
//   src/afl/seeds/bytecode/      — bytecode interpreter seeds
//   src/afl/seeds/transaction/   — transaction pipeline seeds
//   src/afl/seeds/precompile/    — precompile seeds
//   src/afl/seeds/deep/          — deep multi-type transaction seeds
//   src/afl/seeds/stateless/     — stateless block execution seeds

const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const cwd = std.Io.Dir.cwd();

    // Ensure seed directories exist.
    for ([_][]const u8{
        "src/afl/seeds/bytecode",
        "src/afl/seeds/transaction",
        "src/afl/seeds/precompile",
        "src/afl/seeds/deep",
        "src/afl/seeds/stateless",
    }) |dir| {
        cwd.createDirPath(io, dir) catch {};
    }

    // ── Bytecode seeds (spec_id[1] + gas_limit[8] + bytecode[N]) ─────────────
    const spec: u8 = 17; // Prague
    const gas: u64 = 1_000_000;

    try writeBytecodeFile(io, "src/afl/seeds/bytecode/push_stop.bin", spec, gas, &.{
        0x60, 0x42, 0x00,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/add_return.bin", spec, gas, &.{
        0x60, 0x01, 0x60, 0x02, 0x01,
        0x5f, 0x52,
        0x60, 0x20, 0x5f, 0xf3,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/jump_dest.bin", spec, gas, &.{
        0x60, 0x04, 0x56,
        0xfe,
        0x5b, 0x00,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/sstore_sload.bin", spec, gas, &.{
        0x60, 0x42, 0x5f, 0x55,
        0x5f, 0x54, 0x50, 0x00,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/revert.bin", spec, gas, &.{
        0x60, 0x00, 0x60, 0x00, 0xfd,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/callvalue.bin", spec, gas, &.{
        0x34, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/keccak256.bin", spec, gas, &.{
        0x5f, 0x5f, 0x20, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/create.bin", spec, gas, &.{
        0x5f, 0x5f, 0x5f, 0xf0, 0x50, 0x00,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/log1.bin", spec, gas, &.{
        0x60, 0x00, 0x60, 0x00, 0x60, 0xde, 0xa1, 0x00,
    });
    try writeBytecodeFile(io, "src/afl/seeds/bytecode/tstore_tload.bin", spec, gas, &.{
        0x60, 0x42, 0x5f, 0x5d, 0x5f, 0x5c, 0x50, 0x00,
    });

    // ── Transaction seeds ─────────────────────────────────────────────────────
    try writeTxFile(io, "src/afl/seeds/transaction/simple_transfer.bin", spec, gas, false);
    try writeTxFile(io, "src/afl/seeds/transaction/create_empty.bin", spec, gas, true);

    // ── Precompile seeds ──────────────────────────────────────────────────────
    try writePrecompileFile(io, "src/afl/seeds/precompile/ecrecover.bin", 0, 5, gas, &(.{0} ** 128));
    try writePrecompileFile(io, "src/afl/seeds/precompile/sha256_empty.bin", 1, 5, gas, &.{});
    try writePrecompileFile(io, "src/afl/seeds/precompile/sha256_32.bin", 1, 5, gas, &(.{0} ** 32));
    try writePrecompileFile(io, "src/afl/seeds/precompile/identity.bin", 3, 5, gas, &(.{0} ** 32));
    try writePrecompileFile(io, "src/afl/seeds/precompile/modexp.bin", 4, 3, gas, &(.{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0, 0, 1,
    }));
    try writePrecompileFile(io, "src/afl/seeds/precompile/blake2f.bin", 8, 3, gas, &(.{0} ** 213));

    // ── Deep seeds ────────────────────────────────────────────────────────────
    try writeDeepFile(io, "src/afl/seeds/deep/type0_legacy.bin", 0, spec, gas);
    try writeDeepFile(io, "src/afl/seeds/deep/type1_access_list.bin", 1, spec, gas);
    try writeDeepFile(io, "src/afl/seeds/deep/type2_eip1559.bin", 2, spec, gas);
    try writeDeepFile(io, "src/afl/seeds/deep/type3_blob.bin", 3, spec, gas);
    try writeDeepFile(io, "src/afl/seeds/deep/type4_eip7702.bin", 4, spec, gas);

    // ── Stateless seeds ───────────────────────────────────────────────────────
    // Minimal SSZ container stubs: two 4-byte LE offsets pointing to offset 8,
    // followed by 56 zero bytes. The SSZ decoder will fail but AFL++ can mutate
    // toward valid inputs. Better seeds: copy actual zesu binary inputs.
    try writeStatelessSeed(io, "src/afl/seeds/stateless/empty_ssz.bin");
    try writeStatelessSeed(io, "src/afl/seeds/stateless/zeros_64.bin");

    try std.Io.File.stderr().writeStreamingAll(io, "Seed files created.\n");
}

fn writeBytecodeFile(io: std.Io, path: []const u8, spec: u8, gas: u64, bytecode: []const u8) !void {
    const f = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer f.close(io);
    var gas_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &gas_le, gas, .little);
    try writeBytes(io, f, &.{spec});
    try writeBytes(io, f, &gas_le);
    try writeBytes(io, f, bytecode);
}

fn writeTxFile(io: std.Io, path: []const u8, spec: u8, gas: u64, is_create: bool) !void {
    const f = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer f.close(io);
    const flags: u8 = if (is_create) 0x01 else 0x00;
    var gas_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &gas_le, gas, .little);
    try writeBytes(io, f, &.{spec});
    try writeBytes(io, f, &.{flags});
    try writeBytes(io, f, &gas_le);
    try writeBytes(io, f, &(.{0x10} ** 20));
    try writeBytes(io, f, &(.{0x20} ** 20));
    try writeBytes(io, f, &(.{0x00} ** 32));
    try writeBytes(io, f, &[_]u8{ 0, 0 });
    try writeBytes(io, f, &[_]u8{ 0, 0 });
}

fn writePrecompileFile(io: std.Io, path: []const u8, pc_idx: u8, spec_variant: u8, gas: u64, data: []const u8) !void {
    const f = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer f.close(io);
    var gas_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &gas_le, gas, .little);
    try writeBytes(io, f, &.{pc_idx});
    try writeBytes(io, f, &.{spec_variant});
    try writeBytes(io, f, &gas_le);
    try writeBytes(io, f, data);
}

fn writeDeepFile(io: std.Io, path: []const u8, tx_type: u8, spec: u8, gas: u64) !void {
    const f = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer f.close(io);
    var gas_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &gas_le, gas, .little);

    try writeBytes(io, f, &.{spec});
    try writeBytes(io, f, &.{tx_type});
    try writeBytes(io, f, &.{0x00}); // validation_flags = 0

    try writeBytes(io, f, &gas_le); // gas_limit

    var price_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &price_le, 1_000_000_000, .little);
    try writeBytes(io, f, &price_le); // gas_price
    try writeBytes(io, f, &price_le); // priority_fee
    try writeBytes(io, f, &price_le); // basefee
    try writeBytes(io, f, &(.{0} ** 8)); // blob_excess_gas
    try writeBytes(io, f, &(.{0xc0} ** 20)); // coinbase

    var bn_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &bn_le, 1, .little);
    try writeBytes(io, f, &bn_le); // block_number
    try writeBytes(io, f, &bn_le); // timestamp

    try writeBytes(io, f, &(.{0x10} ** 20)); // caller

    var max_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &max_le, std.math.maxInt(u64), .little);
    try writeBytes(io, f, &max_le); // caller_balance_extra

    try writeBytes(io, f, &.{0x00}); // caller_nonce
    try writeBytes(io, f, &(.{0x20} ** 20)); // to
    try writeBytes(io, f, &(.{0} ** 8)); // value
    try writeBytes(io, f, &.{0x00}); // flags2
    try writeBytes(io, f, &(.{0} ** 4)); // counts
    try writeBytes(io, f, &(.{0} ** 2)); // calldata_len = 0
    try writeBytes(io, f, &(.{0} ** 2)); // bytecode_len = 0
}

fn writeStatelessSeed(io: std.Io, path: []const u8) !void {
    const f = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer f.close(io);
    var buf: [64]u8 = .{0} ** 64;
    std.mem.writeInt(u32, buf[0..4], 8, .little);
    std.mem.writeInt(u32, buf[4..8], 8, .little);
    try writeBytes(io, f, &buf);
}

fn writeBytes(io: std.Io, f: std.Io.File, data: []const u8) !void {
    try f.writeStreamingAll(io, data);
}
