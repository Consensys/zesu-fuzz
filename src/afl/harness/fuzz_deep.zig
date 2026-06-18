// fuzz_deep.zig — Deep multi-type transaction fuzzing harness.
//
// Covers surface area intentionally omitted from fuzz_transaction.zig:
//   - All 5 transaction types: Legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702
//   - Real basefee enforcement and fee payment (coinbase tip path)
//   - Nonce and balance validation (optionally enabled per-input)
//   - EIP-2930/1559/4844/7702 access lists
//   - EIP-4844 blob versioned hashes and max_fee_per_blob_gas
//   - EIP-7702 pre-recovered authorization list (setCode path)
//   - Multi-account pre-state (up to 4 extra accounts with code + storage)
//
// Input format: see DeepTxInput in input_decoder.zig (141-byte fixed header
// followed by variable-length account, access-list, blob, auth, and data sections).

const std = @import("std");
const primitives = @import("primitives");
const bytecode_mod = @import("bytecode");
const context = @import("context");
const database = @import("database");
const state_mod = @import("state");
const handler_mod = @import("handler");
const alloc_mod = @import("zesu_allocator");

const input_decoder = @import("input_decoder.zig");

pub fn zesu_fuzz_deep(data: [*]const u8, len: usize) c_int {
    const input = input_decoder.decodeDeepTxInput(data[0..len]) orelse return 0;
    fuzzDeep(input) catch {};
    return 0;
}

fn fuzzDeep(input: input_decoder.DeepTxInput) !void {
    const alloc = alloc_mod.get();
    // page_allocator for temporary dynamic structures (access list, blob hashes, auth list).
    // These follow the runner.zig pattern and are intentionally not freed per-iteration —
    // AFL++ persistent mode runs up to 10 000 iterations then exits, so the leak is bounded.
    const tmp = std.heap.page_allocator;

    // ── Pre-state database ────────────────────────────────────────────────────

    var db = database.InMemoryDB.init(alloc);

    // Caller: balance always covers gas_cost + value + extra so enforce_balance
    // reaches execution code rather than immediately rejecting.
    const fee_cost: u128  = @as(u128, input.gas_limit) *| @as(u128, input.gas_price);
    const total_cost: u128 = fee_cost +| @as(u128, input.value);
    const caller_balance: primitives.U256 =
        @as(primitives.U256, total_cost) +| @as(primitives.U256, input.caller_balance_extra);

    var caller_info = state_mod.AccountInfo.fromBalance(caller_balance);
    caller_info.nonce = input.caller_nonce;
    try db.insertAccount(input.caller, caller_info);

    // Coinbase: seed with zero balance so the fee/tip credit path is exercised.
    try db.insertAccount(input.coinbase, state_mod.AccountInfo.default());

    // Target account: types 3 and 4 require a CALL target; respect is_create otherwise.
    const is_call = !input.is_create or input.tx_type == 3 or input.tx_type == 4;
    if (is_call) {
        if (input.target_bytecode.len > 0) {
            const code = bytecode_mod.Bytecode.newLegacy(input.target_bytecode);
            var ti = state_mod.AccountInfo.default();
            ti.code_hash = code.hashSlow();
            ti.code = code;
            try db.insertAccount(input.to, ti);
        } else {
            try db.insertAccount(input.to, state_mod.AccountInfo.default());
        }
    }

    // Extra accounts with code and pre-seeded storage.
    for (0..input.num_extra_accounts) |i| {
        const ea = &input.extra_accounts[i];
        var info = state_mod.AccountInfo.default();
        info.balance = @as(primitives.U256, ea.balance);
        info.nonce   = ea.nonce;
        if (ea.code.len > 0) {
            const code = bytecode_mod.Bytecode.newLegacy(ea.code);
            info.code_hash = code.hashSlow();
            info.code = code;
        }
        try db.insertAccount(ea.address, info);
        for (0..ea.num_storage) |j| {
            const key = std.mem.readInt(primitives.U256, &ea.storage[j].key,   .big);
            const val = std.mem.readInt(primitives.U256, &ea.storage[j].value, .big);
            try db.insertStorage(ea.address, key, val);
        }
    }

    // ── Context + config ──────────────────────────────────────────────────────

    var ctx = context.DefaultContext.new(db, input.spec_id);
    defer ctx.journaled_state.database.deinit();

    if (!input.enforce_basefee) ctx.cfg.disable_base_fee      = true;
    if (!input.enforce_nonce)   ctx.cfg.disable_nonce_check   = true;
    if (!input.enforce_balance) ctx.cfg.disable_balance_check = true;
    if (!input.enforce_eip3607) ctx.cfg.disable_eip3607       = true;
    ctx.cfg.disable_fee_charge      = false;
    ctx.cfg.disable_block_gas_limit = true;
    ctx.cfg.tx_chain_id_check       = false;
    ctx.cfg.memory_limit            = input_decoder.FUZZ_MEMORY_LIMIT;

    // ── Block environment ─────────────────────────────────────────────────────

    ctx.setBlock(context.BlockEnv{
        .number      = @as(primitives.U256, input.block_number),
        .beneficiary = input.coinbase,
        .timestamp   = @as(primitives.U256, @max(1, input.timestamp)),
        .gas_limit   = std.math.maxInt(u64),
        .basefee     = input.basefee,
        .difficulty  = 0,
        .prevrandao  = [_]u8{0x42} ** 32,
        .blob_excess_gas_and_price = context.BlobExcessGasAndPrice.new(
            input.blob_excess_gas,
            primitives.BLOB_BASE_FEE_UPDATE_FRACTION_PRAGUE,
        ),
        .slot_number = null,
    });

    // ── Journal pre-load (EIP-2929 warm/cold setup) ───────────────────────────

    _ = ctx.journaled_state.loadAccount(input.caller) catch {};
    if (is_call) _ = ctx.journaled_state.loadAccount(input.to) catch {};
    for (0..input.num_authorizations) |i| {
        _ = ctx.journaled_state.loadAccount(input.authorizations[i].authority) catch {};
    }
    for (0..input.num_extra_accounts) |i| {
        _ = ctx.journaled_state.loadAccount(input.extra_accounts[i].address) catch {};
    }
    ctx.journaled_state.inner.transaction_id += 1;

    // ── Access list (types 1, 2, 3, 4) ───────────────────────────────────────

    var access_list_items = std.ArrayList(context.AccessListItem).empty;
    if (input.tx_type >= 1) {
        for (0..input.num_access_entries) |i| {
            const entry = &input.access_entries[i];
            var al_item = context.AccessListItem{
                .address      = entry.address,
                .storage_keys = std.ArrayList(primitives.StorageKey).empty,
            };
            for (0..entry.num_keys) |j| {
                const key = std.mem.readInt(primitives.U256, &entry.keys[j], .big);
                al_item.storage_keys.append(tmp, key) catch {};
            }
            access_list_items.append(tmp, al_item) catch {};
        }
    }

    // ── Blob hashes (type 3) ──────────────────────────────────────────────────

    var blob_hashes_list: ?std.ArrayList(primitives.Hash) = null;
    if (input.tx_type == 3) {
        var bh_list = std.ArrayList(primitives.Hash).empty;
        for (0..input.num_blob_hashes) |i| {
            bh_list.append(tmp, input.blob_hashes[i]) catch {};
        }
        blob_hashes_list = bh_list;
    }

    // ── Authorization list (type 4) ───────────────────────────────────────────

    var auth_list_items = std.ArrayList(context.Either).empty;
    if (input.tx_type == 4) {
        for (0..input.num_authorizations) |i| {
            const a = &input.authorizations[i];
            const recovered = context.RecoveredAuthorization.newUnchecked(
                context.Authorization{
                    .chain_id = @as(primitives.U256, a.chain_id),
                    .address  = a.delegate,
                    .nonce    = a.nonce,
                },
                context.RecoveredAuthority{ .Valid = a.authority },
            );
            auth_list_items.append(tmp, context.Either{ .Right = recovered }) catch {};
        }
    }

    // ── Calldata ──────────────────────────────────────────────────────────────

    var calldata_list: ?std.ArrayList(u8) = null;
    if (input.calldata.len > 0) {
        var cd = std.ArrayList(u8).empty;
        cd.appendSlice(tmp, input.calldata) catch {};
        calldata_list = cd;
    }

    // ── Transaction environment ───────────────────────────────────────────────

    ctx.tx = context.TxEnv{
        .tx_type  = input.tx_type,
        .caller   = input.caller,
        .gas_limit = input.gas_limit,
        .gas_price = @as(u128, input.gas_price),
        .kind     = if (is_call) context.TxKind{ .Call = input.to } else context.TxKind.Create,
        .value    = @as(primitives.U256, input.value),
        .data     = calldata_list,
        .nonce    = input.caller_nonce,
        .chain_id = null,
        .access_list = context.AccessList{
            .items = if (access_list_items.items.len > 0) access_list_items else null,
        },
        .gas_priority_fee  = if (input.tx_type >= 2) @as(u128, input.priority_fee) else null,
        .blob_hashes       = blob_hashes_list,
        .max_fee_per_blob_gas = if (input.tx_type == 3) @as(u128, input.blob_excess_gas) else 0,
        .authorization_list =
            if (input.tx_type == 4 and auth_list_items.items.len > 0) auth_list_items else null,
    };

    // ── Execute ───────────────────────────────────────────────────────────────

    const evm = handler_mod.MainBuilder.buildMainnet(&ctx);
    defer evm.destroy();

    var result = evm.execute() catch return;
    defer result.deinit();
}
