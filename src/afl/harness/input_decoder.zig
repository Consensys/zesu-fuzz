// input_decoder.zig — Decode binary fuzz inputs into zesu/EVM types.
//
// Binary format for transaction harness (minimum 84 bytes):
//   [0]       spec_id (u8, clamped to 0..MAX_SPEC)
//   [1]       flags: bit0=is_create
//   [2..9]    gas_limit (u64 LE, capped at MAX_GAS)
//   [10..29]  caller address (20 bytes)
//   [30..49]  target address (20 bytes, ignored if is_create)
//   [50..81]  value (U256 as 32 bytes LE)
//   [82..83]  calldata_len (u16 LE)
//   [84..N]   calldata bytes
//   [N..N+1]  bytecode_len (u16 LE)
//   [N+2..]   bytecode bytes
//
// Binary format for bytecode harness (minimum 9 bytes):
//   [0]       spec_id (u8)
//   [1..8]    gas_limit (u64 LE)
//   [9..]     raw bytecode
//
// Binary format for precompile harness (minimum 10 bytes):
//   [0]       precompile_index (u8, 0-17 mapped to PrecompileId variants)
//   [1]       spec_variant (u8)
//   [2..9]    gas_limit (u64 LE)
//   [10..]    raw input data

const std = @import("std");
const primitives = @import("primitives");

/// Maximum EVM spec ID value (amsterdam = 22)
pub const MAX_SPEC_ID: u8 = 22;

/// Gas limit cap — prevents AFL++ timeout from infinite loops
pub const MAX_GAS: u64 = 10_000_000;

/// Maximum calldata length per fuzz input
pub const MAX_CALLDATA: u16 = 4096;

/// Maximum bytecode length (EIP-170 max code size)
pub const MAX_BYTECODE: u16 = 24576;

/// Memory limit cap for fuzzing (1 MB) — prevents OOM from MSTORE expansion
pub const FUZZ_MEMORY_LIMIT: u64 = 1 << 20;

/// Decoded transaction fuzz input
pub const TxFuzzInput = struct {
    spec_id: primitives.SpecId,
    is_create: bool,
    gas_limit: u64,
    caller: primitives.Address,
    target: primitives.Address,
    value: primitives.U256,
    calldata: []const u8,
    bytecode: []const u8,
};

/// Decoded bytecode fuzz input
pub const BytecodeFuzzInput = struct {
    spec_id: primitives.SpecId,
    gas_limit: u64,
    bytecode: []const u8,
};

/// Decoded precompile fuzz input
pub const PrecompileFuzzInput = struct {
    precompile_index: u8,
    spec_variant: u8,
    gas_limit: u64,
    input_data: []const u8,
};

/// Decode a binary fuzz buffer into a TxFuzzInput.
/// Returns null if the buffer is too short.
pub fn decodeTxInput(data: []const u8) ?TxFuzzInput {
    // Minimum: 1 + 1 + 8 + 20 + 20 + 32 + 2 = 84 bytes
    if (data.len < 84) return null;

    const raw_spec = data[0];
    const spec_id: primitives.SpecId = @enumFromInt(@min(raw_spec, MAX_SPEC_ID));

    const flags = data[1];
    const is_create = (flags & 0x01) != 0;

    const gas_limit_raw = std.mem.readInt(u64, data[2..10], .little);
    const gas_limit = @min(gas_limit_raw, MAX_GAS);

    var caller: primitives.Address = undefined;
    @memcpy(&caller, data[10..30]);

    var target: primitives.Address = undefined;
    @memcpy(&target, data[30..50]);

    // Value: 32 bytes LE → U256
    const value = std.mem.readInt(primitives.U256, data[50..82], .little);

    const calldata_len_raw = std.mem.readInt(u16, data[82..84], .little);
    const calldata_len: usize = @min(calldata_len_raw, MAX_CALLDATA);

    var offset: usize = 84;
    if (offset + calldata_len > data.len) return null;
    const calldata = data[offset .. offset + calldata_len];
    offset += calldata_len;

    if (offset + 2 > data.len) return null;
    const bytecode_len_raw = std.mem.readInt(u16, data[offset..][0..2], .little);
    const bytecode_len: usize = @min(bytecode_len_raw, MAX_BYTECODE);
    offset += 2;

    if (offset + bytecode_len > data.len) return null;
    const bytecode = data[offset .. offset + bytecode_len];

    return TxFuzzInput{
        .spec_id = spec_id,
        .is_create = is_create,
        .gas_limit = gas_limit,
        .caller = caller,
        .target = target,
        .value = value,
        .calldata = calldata,
        .bytecode = bytecode,
    };
}

/// Decode a binary fuzz buffer into a BytecodeFuzzInput.
/// Returns null if the buffer is too short.
pub fn decodeBytecodeFuzzInput(data: []const u8) ?BytecodeFuzzInput {
    // Minimum: 1 + 8 = 9 bytes
    if (data.len < 9) return null;

    const raw_spec = data[0];
    const spec_id: primitives.SpecId = @enumFromInt(@min(raw_spec, MAX_SPEC_ID));

    const gas_limit_raw = std.mem.readInt(u64, data[1..9], .little);
    const gas_limit = @min(gas_limit_raw, MAX_GAS);

    const bytecode = data[9..];

    return BytecodeFuzzInput{
        .spec_id = spec_id,
        .gas_limit = gas_limit,
        .bytecode = bytecode,
    };
}

// ── Deep transaction fuzzing types ────────────────────────────────────────────

/// Max bytecode length for extra accounts (shorter than target to keep inputs small)
pub const MAX_EXTRA_ACCOUNT_CODE: u16 = 1024;

/// A storage slot key/value pair (big-endian 32-byte arrays)
pub const StorageSlot = struct {
    key: [32]u8,
    value: [32]u8,
};

/// An extra pre-state account (up to 4 per deep input)
pub const ExtraAccount = struct {
    address: primitives.Address,
    balance: u64,
    nonce: u8,
    code: []const u8, // slice into the fuzz buffer — no allocation
    num_storage: u8,
    storage: [4]StorageSlot,
};

/// One entry in a transaction access list
pub const AccessEntry = struct {
    address: primitives.Address,
    num_keys: u8,
    keys: [4][32]u8,
};

/// One EIP-7702 authorization (pre-recovered — no ECDSA needed)
pub const AuthEntry = struct {
    /// Becomes RecoveredAuthority.Valid — exercises the EIP-7702 setCode path
    authority: primitives.Address,
    /// The contract address to delegate to
    delegate: primitives.Address,
    nonce: u64,
    chain_id: u64,
};

/// Rich decoded input for the deep transaction fuzzer.
///
/// Binary format — fixed header (141 bytes):
///   [0]       spec_id (u8, clamped to MAX_SPEC_ID)
///   [1]       tx_type (u8, % 5 → 0=Legacy 1=EIP2930 2=EIP1559 3=EIP4844 4=EIP7702)
///   [2]       validation_flags: bit0=enforce_basefee bit1=enforce_nonce
///                               bit2=enforce_balance bit3=enforce_eip3607
///   [3..10]   gas_limit (u64 LE, capped at MAX_GAS)
///   [11..18]  gas_price / max_fee_per_gas (u64 LE)
///   [19..26]  priority_fee (u64 LE, types 2/3/4)
///   [27..34]  basefee (u64 LE)
///   [35..42]  blob_excess_gas (u64 LE, drives blob base fee for type 3)
///   [43..62]  coinbase (20 bytes)
///   [63..70]  block_number (u64 LE)
///   [71..78]  timestamp (u64 LE)
///   [79..98]  caller (20 bytes)
///   [99..106] caller_balance_extra (u64 LE, added on top of fee+value minimum)
///   [107]     caller_nonce (u8)
///   [108..127] to (20 bytes)
///   [128..135] value (u64 LE)
///   [136]     flags2: bit0=is_create (ignored for types 3/4)
///   [137]     num_extra_accounts (capped at 4)
///   [138]     num_access_entries (capped at 4)
///   [139]     num_blob_hashes (capped at 6)
///   [140]     num_authorizations (capped at 4)
///
/// Variable sections (in order):
///   extra accounts: address(20)+balance(8)+nonce(1)+code_len(2)+code+num_storage(1)+slots(64 each)
///   access list:    address(20)+num_keys(1)+keys(32 each)
///   blob hashes:    32 bytes each (first byte forced to 0x01 KZG version)
///   authorizations: authority(20)+delegate(20)+nonce(8)+chain_id(8)
///   calldata:       len(u16 LE) + bytes
///   target bytecode: len(u16 LE) + bytes
///
/// Minimum size: 141 + 2 + 2 = 145 bytes
pub const DeepTxInput = struct {
    spec_id: primitives.SpecId,
    tx_type: u8,
    enforce_basefee: bool,
    enforce_nonce: bool,
    enforce_balance: bool,
    enforce_eip3607: bool,
    gas_limit: u64,
    gas_price: u64,
    priority_fee: u64,
    basefee: u64,
    blob_excess_gas: u64,
    coinbase: primitives.Address,
    block_number: u64,
    timestamp: u64,
    caller: primitives.Address,
    caller_balance_extra: u64,
    caller_nonce: u8,
    to: primitives.Address,
    value: u64,
    is_create: bool,
    num_extra_accounts: u8,
    extra_accounts: [4]ExtraAccount,
    num_access_entries: u8,
    access_entries: [4]AccessEntry,
    num_blob_hashes: u8,
    blob_hashes: [6][32]u8,
    num_authorizations: u8,
    authorizations: [4]AuthEntry,
    calldata: []const u8,
    target_bytecode: []const u8,
};

pub fn decodeDeepTxInput(data: []const u8) ?DeepTxInput {
    // 141-byte fixed header + 2-byte calldata_len + 2-byte bytecode_len
    if (data.len < 145) return null;

    var inp: DeepTxInput = undefined;

    inp.spec_id = @enumFromInt(@min(data[0], MAX_SPEC_ID));
    inp.tx_type = data[1] % 5;

    const vflags = data[2];
    inp.enforce_basefee = (vflags & 0x01) != 0;
    inp.enforce_nonce   = (vflags & 0x02) != 0;
    inp.enforce_balance = (vflags & 0x04) != 0;
    inp.enforce_eip3607 = (vflags & 0x08) != 0;

    inp.gas_limit       = @min(std.mem.readInt(u64, data[3..11],   .little), MAX_GAS);
    inp.gas_price       = std.mem.readInt(u64, data[11..19],  .little);
    inp.priority_fee    = std.mem.readInt(u64, data[19..27],  .little);
    inp.basefee         = std.mem.readInt(u64, data[27..35],  .little);
    inp.blob_excess_gas = std.mem.readInt(u64, data[35..43],  .little);
    @memcpy(&inp.coinbase,      data[43..63]);
    inp.block_number    = std.mem.readInt(u64, data[63..71],  .little);
    inp.timestamp       = std.mem.readInt(u64, data[71..79],  .little);
    @memcpy(&inp.caller,        data[79..99]);
    inp.caller_balance_extra = std.mem.readInt(u64, data[99..107], .little);
    inp.caller_nonce    = data[107];
    @memcpy(&inp.to,            data[108..128]);
    inp.value           = std.mem.readInt(u64, data[128..136], .little);
    inp.is_create       = (data[136] & 0x01) != 0;
    inp.num_extra_accounts = @min(data[137], 4);
    inp.num_access_entries = @min(data[138], 4);
    inp.num_blob_hashes    = @min(data[139], 6);
    inp.num_authorizations = @min(data[140], 4);

    var pos: usize = 141;

    // ── Extra accounts ────────────────────────────────────────────────────────
    var parsed_accounts: u8 = 0;
    for (0..inp.num_extra_accounts) |i| {
        // minimum per account: address(20)+balance(8)+nonce(1)+code_len(2) = 31
        if (pos + 31 > data.len) break;
        @memcpy(&inp.extra_accounts[i].address, data[pos..][0..20]);
        pos += 20;
        inp.extra_accounts[i].balance = std.mem.readInt(u64, data[pos..][0..8], .little);
        pos += 8;
        inp.extra_accounts[i].nonce = data[pos];
        pos += 1;
        const code_len: usize = @min(std.mem.readInt(u16, data[pos..][0..2], .little), MAX_EXTRA_ACCOUNT_CODE);
        pos += 2;
        const code_end = @min(pos + code_len, data.len);
        inp.extra_accounts[i].code = data[pos..code_end];
        pos = code_end;

        if (pos >= data.len) {
            inp.extra_accounts[i].num_storage = 0;
            parsed_accounts = @intCast(i + 1);
            continue;
        }
        const num_storage = @min(data[pos], 4);
        pos += 1;
        var parsed_slots: u8 = 0;
        for (0..num_storage) |j| {
            if (pos + 64 > data.len) break;
            @memcpy(&inp.extra_accounts[i].storage[j].key,   data[pos..][0..32]);
            @memcpy(&inp.extra_accounts[i].storage[j].value, data[pos+32..][0..32]);
            pos += 64;
            parsed_slots = @intCast(j + 1);
        }
        inp.extra_accounts[i].num_storage = parsed_slots;
        parsed_accounts = @intCast(i + 1);
    }
    inp.num_extra_accounts = parsed_accounts;

    // ── Access list ───────────────────────────────────────────────────────────
    var parsed_access: u8 = 0;
    for (0..inp.num_access_entries) |i| {
        // minimum: address(20) + num_keys(1) = 21
        if (pos + 21 > data.len) break;
        @memcpy(&inp.access_entries[i].address, data[pos..][0..20]);
        pos += 20;
        const num_keys = @min(data[pos], 4);
        pos += 1;
        var parsed_keys: u8 = 0;
        for (0..num_keys) |j| {
            if (pos + 32 > data.len) break;
            @memcpy(&inp.access_entries[i].keys[j], data[pos..][0..32]);
            pos += 32;
            parsed_keys = @intCast(j + 1);
        }
        inp.access_entries[i].num_keys = parsed_keys;
        parsed_access = @intCast(i + 1);
    }
    inp.num_access_entries = parsed_access;

    // ── Blob hashes ───────────────────────────────────────────────────────────
    var parsed_blobs: u8 = 0;
    for (0..inp.num_blob_hashes) |i| {
        if (pos + 32 > data.len) break;
        @memcpy(&inp.blob_hashes[i], data[pos..][0..32]);
        inp.blob_hashes[i][0] = 0x01; // KZG versioned hash marker
        pos += 32;
        parsed_blobs = @intCast(i + 1);
    }
    inp.num_blob_hashes = parsed_blobs;

    // ── Authorizations ────────────────────────────────────────────────────────
    var parsed_auths: u8 = 0;
    for (0..inp.num_authorizations) |i| {
        // authority(20)+delegate(20)+nonce(8) = 48 minimum; chain_id(8) optional
        if (pos + 48 > data.len) break;
        @memcpy(&inp.authorizations[i].authority, data[pos..][0..20]);
        pos += 20;
        @memcpy(&inp.authorizations[i].delegate, data[pos..][0..20]);
        pos += 20;
        inp.authorizations[i].nonce = std.mem.readInt(u64, data[pos..][0..8], .little);
        pos += 8;
        if (pos + 8 <= data.len) {
            inp.authorizations[i].chain_id = std.mem.readInt(u64, data[pos..][0..8], .little);
            pos += 8;
        } else {
            inp.authorizations[i].chain_id = 1;
        }
        parsed_auths = @intCast(i + 1);
    }
    inp.num_authorizations = parsed_auths;

    // ── Calldata ──────────────────────────────────────────────────────────────
    if (pos + 2 > data.len) {
        inp.calldata = data[data.len..data.len];
        inp.target_bytecode = data[data.len..data.len];
        return inp;
    }
    const calldata_len: usize = @min(std.mem.readInt(u16, data[pos..][0..2], .little), MAX_CALLDATA);
    pos += 2;
    const calldata_end = @min(pos + calldata_len, data.len);
    inp.calldata = data[pos..calldata_end];
    pos = calldata_end;

    // ── Target bytecode ───────────────────────────────────────────────────────
    if (pos + 2 > data.len) {
        inp.target_bytecode = data[data.len..data.len];
        return inp;
    }
    const bytecode_len: usize = @min(std.mem.readInt(u16, data[pos..][0..2], .little), MAX_BYTECODE);
    pos += 2;
    const bytecode_end = @min(pos + bytecode_len, data.len);
    inp.target_bytecode = data[pos..bytecode_end];

    return inp;
}

/// Decoded arithmetic opcode fuzz input.
///
/// Binary format (minimum 74 bytes):
///   [0]       spec_id (u8, clamped to MAX_SPEC_ID)
///   [1]       opcode_idx (u8, % 11 → ADD/MUL/SUB/DIV/SDIV/MOD/SMOD/ADDMOD/MULMOD/EXP/SIGNEXTEND)
///   [2..9]    gas_limit (u64 LE, capped at MAX_GAS)
///   [10..41]  operand_a (32 bytes, big-endian U256) — top of stack
///   [42..73]  operand_b (32 bytes, big-endian U256) — second on stack
///   [74..105] operand_c (32 bytes, big-endian U256) — third operand for ADDMOD/MULMOD;
///             zeroed when input is shorter than 106 bytes
pub const ArithmeticFuzzInput = struct {
    spec_id: primitives.SpecId,
    opcode_idx: u8,
    gas_limit: u64,
    operand_a: [32]u8,
    operand_b: [32]u8,
    operand_c: [32]u8,
};

/// Decode a binary fuzz buffer into an ArithmeticFuzzInput.
/// Returns null if the buffer is too short (minimum 74 bytes).
pub fn decodeArithmeticFuzzInput(data: []const u8) ?ArithmeticFuzzInput {
    // Minimum: spec_id(1) + opcode_idx(1) + gas_limit(8) + a(32) + b(32) = 74
    if (data.len < 74) return null;

    const spec_id: primitives.SpecId = @enumFromInt(@min(data[0], MAX_SPEC_ID));
    const opcode_idx = data[1] % 11;
    const gas_limit = @min(std.mem.readInt(u64, data[2..10], .little), MAX_GAS);

    var operand_a: [32]u8 = undefined;
    @memcpy(&operand_a, data[10..42]);

    var operand_b: [32]u8 = undefined;
    @memcpy(&operand_b, data[42..74]);

    var operand_c: [32]u8 = .{0} ** 32;
    if (data.len >= 106) {
        @memcpy(&operand_c, data[74..106]);
    }

    return ArithmeticFuzzInput{
        .spec_id = spec_id,
        .opcode_idx = opcode_idx,
        .gas_limit = gas_limit,
        .operand_a = operand_a,
        .operand_b = operand_b,
        .operand_c = operand_c,
    };
}

/// Decode a binary fuzz buffer into a PrecompileFuzzInput.
/// Returns null if the buffer is too short.
pub fn decodePrecompileFuzzInput(data: []const u8) ?PrecompileFuzzInput {
    // Minimum: 1 + 1 + 8 = 10 bytes
    if (data.len < 10) return null;

    const precompile_index = data[0];
    const spec_variant = data[1];
    const gas_limit_raw = std.mem.readInt(u64, data[2..10], .little);
    const gas_limit = @min(gas_limit_raw, MAX_GAS);
    const input_data = data[10..];

    return PrecompileFuzzInput{
        .precompile_index = precompile_index,
        .spec_variant = spec_variant,
        .gas_limit = gas_limit,
        .input_data = input_data,
    };
}
