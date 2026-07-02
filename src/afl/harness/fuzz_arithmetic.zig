// fuzz_arithmetic.zig — Arithmetic EVM opcode fuzzing harness.
//
// Targets the 11 arithmetic opcodes: ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND
//
// The harness synthesizes EVM bytecode that pushes the fuzz-derived operands onto
// the stack and executes the selected arithmetic opcode, then captures the result
// via MSTORE+RETURN. This ensures AFL++ exercises real opcode dispatch, U256
// arithmetic edge cases (overflow, division by zero, signed wrapping), and the
// EXP gas accounting path.
//
// Input format (minimum 74 bytes):
//   [0]       spec_id (u8, clamped to 0..MAX_SPEC_ID)
//   [1]       opcode_idx (u8, % 11 → selects arithmetic opcode)
//   [2..9]    gas_limit (u64 LE, capped at MAX_GAS)
//   [10..41]  operand_a (32 bytes, big-endian U256) — top of stack
//   [42..73]  operand_b (32 bytes, big-endian U256) — second on stack
//   [74..105] operand_c (32 bytes, big-endian U256, used only by ADDMOD/MULMOD)
//             If omitted (input < 106 bytes) operand_c defaults to zero.

const std = @import("std");
const primitives = @import("primitives");
const bytecode_mod = @import("bytecode");
const context = @import("context");
const database = @import("database");
const state_mod = @import("state");
const handler_mod = @import("handler");
const alloc_mod = @import("zesu_allocator");

const input_decoder = @import("input_decoder.zig");

const CALLER: primitives.Address = [_]u8{0x10} ** 20;
const TARGET: primitives.Address = [_]u8{0x20} ** 20;

// Opcode bytes for the 11 arithmetic ops, indexed by opcode_idx (0–10).
const ARITH_OPCODES = [11]u8{
    0x01, // 0: ADD
    0x02, // 1: MUL
    0x03, // 2: SUB
    0x04, // 3: DIV
    0x05, // 4: SDIV
    0x06, // 5: MOD
    0x07, // 6: SMOD
    0x08, // 7: ADDMOD  (ternary: pops a, b, N)
    0x09, // 8: MULMOD  (ternary: pops a, b, N)
    0x0a, // 9: EXP
    0x0b, // 10: SIGNEXTEND
};

fn isTernary(opcode_idx: u8) bool {
    return opcode_idx == 7 or opcode_idx == 8; // ADDMOD, MULMOD
}

pub fn zesu_fuzz_arithmetic(data: [*]const u8, len: usize) c_int {
    const input = input_decoder.decodeArithmeticFuzzInput(data[0..len]) orelse return 0;
    fuzzArithmetic(input) catch {};
    return 0;
}

fn fuzzArithmetic(input: input_decoder.ArithmeticFuzzInput) !void {
    const alloc = alloc_mod.get();

    // Synthesize the EVM bytecode that exercises the selected arithmetic opcode.
    //
    // Binary op (9 opcodes):
    //   PUSH32 b | PUSH32 a | OPCODE | PUSH1 0x00 | MSTORE | PUSH1 0x20 | PUSH1 0x00 | RETURN
    //   Stack on entry to opcode: µs[0]=a (top), µs[1]=b
    //
    // Ternary op (ADDMOD/MULMOD):
    //   PUSH32 c | PUSH32 b | PUSH32 a | OPCODE | PUSH1 0x00 | MSTORE | PUSH1 0x20 | PUSH1 0x00 | RETURN
    //   Stack on entry to opcode: µs[0]=a (top), µs[1]=b, µs[2]=c (= N for modulus)
    //
    // Max size: 3*(1+32) + 1 + 2 + 1 + 2 + 2 + 1 = 108 bytes
    var bytecode_buf: [108]u8 = undefined;
    var pos: usize = 0;

    const opcode = ARITH_OPCODES[input.opcode_idx];

    if (isTernary(input.opcode_idx)) {
        bytecode_buf[pos] = 0x7f; pos += 1; // PUSH32
        @memcpy(bytecode_buf[pos..][0..32], &input.operand_c);
        pos += 32;
    }
    bytecode_buf[pos] = 0x7f; pos += 1; // PUSH32
    @memcpy(bytecode_buf[pos..][0..32], &input.operand_b);
    pos += 32;
    bytecode_buf[pos] = 0x7f; pos += 1; // PUSH32
    @memcpy(bytecode_buf[pos..][0..32], &input.operand_a);
    pos += 32;

    bytecode_buf[pos] = opcode; pos += 1;

    // Store result at mem[0..32] and return it.
    // MSTORE: µs[0]=offset, µs[1]=value → after opcode, result is on top;
    // PUSH1 0x00 makes stack [0x00 (top), result], so MSTORE(offset=0, value=result).
    bytecode_buf[pos] = 0x60; bytecode_buf[pos + 1] = 0x00; pos += 2; // PUSH1 0x00
    bytecode_buf[pos] = 0x52; pos += 1;                               // MSTORE
    bytecode_buf[pos] = 0x60; bytecode_buf[pos + 1] = 0x20; pos += 2; // PUSH1 0x20 (size=32)
    bytecode_buf[pos] = 0x60; bytecode_buf[pos + 1] = 0x00; pos += 2; // PUSH1 0x00 (offset=0)
    bytecode_buf[pos] = 0xf3; pos += 1;                               // RETURN

    const bytecode_slice = bytecode_buf[0..pos];

    var db = database.InMemoryDB.init(alloc);

    try db.insertAccount(CALLER, state_mod.AccountInfo.fromBalance(std.math.maxInt(u64)));

    const code = bytecode_mod.Bytecode.newLegacy(bytecode_slice);
    var target_info = state_mod.AccountInfo.default();
    target_info.code_hash = code.hashSlow();
    target_info.code = code;
    try db.insertAccount(TARGET, target_info);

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

    _ = ctx.journaled_state.loadAccount(CALLER) catch {};
    _ = ctx.journaled_state.loadAccount(TARGET) catch {};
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

    ctx.tx = context.TxEnv.default();
    ctx.tx.caller = CALLER;
    ctx.tx.kind = context.TxKind{ .Call = TARGET };
    ctx.tx.gas_limit = input.gas_limit;
    ctx.tx.gas_price = 0;
    ctx.tx.chain_id = null;

    const evm = handler_mod.MainBuilder.buildMainnet(&ctx);
    defer evm.destroy();

    var result = evm.execute() catch return;
    defer result.deinit();
}
