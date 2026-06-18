# zesu-fuzz

AFL++ fuzzing harnesses for [zesu](../zesu) — the stateless Ethereum block executor.

## Harnesses

| Name | Command | What it covers |
|------|---------|----------------|
| `transaction` | `make fuzz-tx` | Full validate → preExecution → executeFrame → postExecution pipeline |
| `bytecode` | `make fuzz-bytecode` | Raw opcode interpreter with minimal envelope (fastest iteration) |
| `precompile` | `make fuzz-precompile` | All 18 precompiles directly — targets C library bindings (blst, mcl, secp256k1, openssl) |
| `deep` | `make fuzz-deep` | All 5 tx types (Legacy/2930/1559/4844/7702) with real fee enforcement and multi-account state |
| `stateless` | `make fuzz-stateless` | zesu-specific: SSZ decode → MPT trie → WitnessDatabase → block validation |

## Prerequisites

- Zig 0.16+
- AFL++ (`brew install afl++` on macOS, `apt install afl++` on Linux)
- zesu native crypto dependencies: libblst, libmcl, libsecp256k1, openssl  
  Run `make install-deps` in `../zesu`, or install via your system package manager.

## Build

```sh
make afl-lib    # compile Zig harness library (zig-out/lib/libzesu-afl-fuzz.a)
make harness    # link C shim with AFL++ instrumentation → ./zesu-fuzz binary
make seeds      # write hand-crafted seed corpus to src/afl/seeds/
```

Or all at once:

```sh
make            # builds harness (implies afl-lib)
make seeds
```

On macOS with a non-default Homebrew LLVM, you may need to set `AFL_CC`:

```sh
AFL_CC=afl-clang-fast make harness
```

To override the crypto library prefix (default: `/opt/homebrew` on macOS, `/usr/local` on Linux):

```sh
make harness CRYPTO_PREFIX=/usr/local
```

## Running a campaign

```sh
make fuzz-tx           # transaction pipeline
make fuzz-bytecode     # bytecode interpreter
make fuzz-precompile   # precompile inputs
make fuzz-deep         # all tx types, real validation
make fuzz-stateless    # stateless block execution (zesu-specific)
```

Findings land in `findings/<harness>/`. For parallel fuzzing:

```sh
make fuzz-tx-parallel CORES=4
```

## Stateless harness seeds

The minimal seeds in `src/afl/seeds/stateless/` are intentionally invalid SSZ stubs — they give AFL++ a starting point. Better coverage comes from real production inputs:

```sh
# copy a zesu binary input into the stateless seed corpus
cp /path/to/real_block.ssz src/afl/seeds/stateless/
make fuzz-stateless
```

## Converting crashes to spec tests

```sh
make convert    # writes JSON spec tests to ../zesu/spec-tests/fuzz/
```

## Stats

```sh
make stats      # print AFL++ fuzzer_stats for all active campaigns
```
