// fuzz_stateless.zig — Stateless block execution fuzzing harness (zesu-specific).
//
// Exercises the full zesu stateless execution pipeline on a raw fuzz buffer:
//   ssz_decode.decode()         — SSZ deserialisation of NewPayloadRequest + ExecutionWitness
//   mpt.buildNodeIndex()        — MPT trie node indexing
//   executor.executeStatelessInput() — block validation + per-tx EVM execution + post-state root
//
// This covers surface area not present in zevm:
//   - SSZ binary format parsing (integer overflow, slice bounds, offset arithmetic)
//   - RLP decoding of transactions and block headers
//   - MPT proof verification (trie node parsing, hash traversal)
//   - Block-level validation (gas limit, EIP-7917 BAL hash, withdrawal root, etc.)
//   - WitnessDatabase reads (missing node errors, account/storage proof paths)
//
// Input format: raw bytes fed directly to ssz_decode.decode().
// No structured header is needed — the SSZ decoder determines validity.
// AFL++ mutates from the minimal seeds in src/afl/seeds/stateless/.
//
// Memory strategy: fixed 8 MB buffer, reset every iteration.  The buffer is
// large enough for realistic stateless inputs while bounding memory growth
// across AFL++ persistent-mode iterations (10 000 per fork).

const std = @import("std");
const ssz_decode = @import("ssz_decode");
const executor = @import("executor");

const BUF_SIZE = 8 * 1024 * 1024;
var fuzz_buf: [BUF_SIZE]u8 = undefined;

pub fn zesu_fuzz_stateless(data: [*]const u8, len: usize) c_int {
    // Re-init each call — effectively a reset since end_index starts at 0.
    var fba = std.heap.FixedBufferAllocator.init(&fuzz_buf);
    const alloc = fba.allocator();

    const si = ssz_decode.decode(alloc, data[0..len]) catch return 0;
    _ = executor.executeStatelessInput(alloc, si, null) catch {};
    return 0;
}
