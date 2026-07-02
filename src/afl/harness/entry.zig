// entry.zig — AFL++ harness library entry point.
//
// Exports C-callable functions for AFL++ via the C shim in src/afl/shim.c.
//
// Harnesses:
//   zesu_fuzz_transaction  — full validate → preExecution → executeFrame → postExecution
//   zesu_fuzz_bytecode     — raw bytecode interpreter (minimal envelope)
//   zesu_fuzz_precompile   — precompile dispatch (C library bindings: blst, mcl, secp256k1)
//   zesu_fuzz_deep         — all 5 tx types with real validation and multi-account state
//   zesu_fuzz_stateless    — SSZ decode + MPT + stateless block execution (zesu-specific)
//   zesu_fuzz_arithmetic   — arithmetic opcodes (ADD/MUL/SUB/DIV/SDIV/MOD/SMOD/ADDMOD/MULMOD/EXP/SIGNEXTEND)

const std = @import("std");
const primitives = @import("primitives");
const bytecode_mod = @import("bytecode");
const context = @import("context");
const database = @import("database");
const state_mod = @import("state");
const handler_mod = @import("handler");
const alloc_mod = @import("zesu_allocator");

const input_decoder = @import("input_decoder.zig");
const fuzz_bytecode_mod = @import("fuzz_bytecode.zig");
const fuzz_precompile_mod = @import("fuzz_precompile.zig");
const fuzz_deep_mod = @import("fuzz_deep.zig");
const fuzz_stateless_mod = @import("fuzz_stateless.zig");
const fuzz_arithmetic_mod = @import("fuzz_arithmetic.zig");

pub export fn zesu_fuzz_bytecode(data: [*]const u8, len: usize) c_int {
    return fuzz_bytecode_mod.zesu_fuzz_bytecode(data, len);
}
pub export fn zesu_fuzz_precompile(data: [*]const u8, len: usize) c_int {
    return fuzz_precompile_mod.zesu_fuzz_precompile(data, len);
}
pub export fn zesu_fuzz_deep(data: [*]const u8, len: usize) c_int {
    return fuzz_deep_mod.zesu_fuzz_deep(data, len);
}
pub export fn zesu_fuzz_stateless(data: [*]const u8, len: usize) c_int {
    return fuzz_stateless_mod.zesu_fuzz_stateless(data, len);
}
pub export fn zesu_fuzz_arithmetic(data: [*]const u8, len: usize) c_int {
    return fuzz_arithmetic_mod.zesu_fuzz_arithmetic(data, len);
}

/// Full transaction fuzzing harness.
///
/// Parses the binary fuzz input and runs the EVM through the complete
/// mainnet handler pipeline with validation checks relaxed for fuzzing.
pub export fn zesu_fuzz_transaction(data: [*]const u8, len: usize) c_int {
    const input = input_decoder.decodeTxInput(data[0..len]) orelse return 0;
    fuzzTransaction(input) catch {};
    return 0;
}

fn fuzzTransaction(input: input_decoder.TxFuzzInput) !void {
    const alloc = alloc_mod.get();

    var db = database.InMemoryDB.init(alloc);

    const caller_info = state_mod.AccountInfo.fromBalance(
        std.math.maxInt(u64),
    );
    try db.insertAccount(input.caller, caller_info);

    if (!input.is_create and input.bytecode.len > 0) {
        const code = bytecode_mod.Bytecode.newLegacy(input.bytecode);
        var target_info = state_mod.AccountInfo.default();
        target_info.code_hash = code.hashSlow();
        target_info.code = code;
        try db.insertAccount(input.target, target_info);
    } else if (!input.is_create) {
        try db.insertAccount(input.target, state_mod.AccountInfo.default());
    }

    var ctx = context.DefaultContext.new(db, input.spec_id);
    defer ctx.journaled_state.database.deinit();

    ctx.cfg.disable_balance_check = true;
    ctx.cfg.disable_nonce_check = true;
    ctx.cfg.disable_base_fee = true;
    ctx.cfg.disable_block_gas_limit = true;
    ctx.cfg.disable_eip3607 = true;
    ctx.cfg.disable_fee_charge = true;
    ctx.cfg.tx_chain_id_check = false;
    ctx.cfg.memory_limit = input_decoder.FUZZ_MEMORY_LIMIT;

    _ = ctx.journaled_state.loadAccount(input.caller) catch {};
    if (!input.is_create) {
        _ = ctx.journaled_state.loadAccount(input.target) catch {};
    }
    ctx.journaled_state.inner.transaction_id += 1;

    ctx.setBlock(context.BlockEnv{
        .number = 1,
        .beneficiary = [_]u8{0} ** 20,
        .timestamp = 1,
        .gas_limit = std.math.maxInt(u64),
        .basefee = 0,
        .difficulty = 0,
        .prevrandao = null,
        .blob_excess_gas_and_price = null,
        .slot_number = null,
    });

    var calldata_list: ?std.ArrayList(u8) = null;
    if (input.calldata.len > 0) {
        var cd = std.ArrayList(u8).empty;
        cd.appendSlice(std.heap.page_allocator, input.calldata) catch {};
        calldata_list = cd;
    }

    ctx.tx = context.TxEnv.default();
    ctx.tx.caller = input.caller;
    ctx.tx.gas_limit = input.gas_limit;
    ctx.tx.gas_price = 0;
    ctx.tx.value = input.value;
    ctx.tx.nonce = 0;
    ctx.tx.chain_id = null;
    ctx.tx.data = calldata_list;

    if (input.is_create) {
        ctx.tx.tx_type = 0;
        ctx.tx.kind = context.TxKind{ .Create = {} };
    } else {
        ctx.tx.tx_type = 0;
        ctx.tx.kind = context.TxKind{ .Call = input.target };
    }

    const evm = handler_mod.MainBuilder.buildMainnet(&ctx);
    defer evm.destroy();

    var result = evm.execute() catch return;
    defer result.deinit();
}
