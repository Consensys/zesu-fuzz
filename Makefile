# Makefile — AFL++ build and campaign orchestration for zesu-fuzz
#
# Prerequisites:
#   - AFL++ installed:
#       macOS:          make deps   (brew install afl++)
#       Ubuntu/Debian:  sudo apt install afl++
#       Fedora/RHEL:    sudo dnf install afl++
#       From source:    https://github.com/AFLplusplus/AFLplusplus
#   - Zig 0.15+ in PATH
#   - zesu crypto dependencies (libblst, libmcl, libsecp256k1, openssl)
#     Run: make install-deps in ../zesu, or install via system package manager.
#
# Quick start:
#   make afl-lib          # build the Zig harness static library
#   make harness          # compile C shim + link with Zig library
#   make seeds            # generate seed corpus (optional)
#   make fuzz-tx          # fuzz full transaction pipeline
#   make fuzz-stateless   # fuzz stateless block execution (zesu-specific)

REPO_ROOT := $(abspath $(CURDIR))
ZESU_ROOT := $(abspath $(CURDIR)/../zesu)

UNAME_S := $(shell uname -s)

# afl-clang-lto requires a patched LLVM — not available in the macOS Homebrew bottle.
ifeq ($(UNAME_S),Darwin)
  AFL_CC  ?= afl-clang-fast
  AFL_CXX ?= afl-clang-fast++
else
  AFL_CC  ?= afl-clang-lto
  AFL_CXX ?= afl-clang-lto++
endif

ifeq ($(UNAME_S),Darwin)
  LIBCXX       := -lc++
  BREW_LIB     := $(shell brew --prefix 2>/dev/null)/lib
  EXTRA_LIBS   := -L$(BREW_LIB)
  STATIC_MCL   := $(BREW_LIB)/libmcl.a
  STATIC_BLST  := $(BREW_LIB)/libblst.a
  CRYPTO_PREFIX ?= /opt/homebrew
  # Homebrew clang defaults to a missing SDK path; use the last-known good one.
  SYSROOT      := $(shell xcrun --show-sdk-path --sdk macosx15 2>/dev/null || xcrun --show-sdk-path 2>/dev/null)
  SYSROOT_FLAG := $(if $(SYSROOT),-isysroot $(SYSROOT),)
else
  LIBCXX       := -lstdc++
  EXTRA_LIBS   := -L/usr/local/lib
  STATIC_MCL   := /usr/local/lib/libmcl.a
  STATIC_BLST  := /usr/local/lib/libblst.a
  CRYPTO_PREFIX ?= /usr/local
  SYSROOT_FLAG :=
endif

# AFL++ env flags
AFL_ENV := AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1

ZIG_OUT      := $(REPO_ROOT)/zig-out
FINDINGS_DIR := $(REPO_ROOT)/findings
HARNESS      := $(REPO_ROOT)/zesu-fuzz
SEEDS        := $(REPO_ROOT)/src/afl/seeds
DICTS        := $(REPO_ROOT)/src/afl/dictionaries

.PHONY: all deps afl-lib harness seeds fuzz-tx fuzz-bytecode fuzz-precompile fuzz-deep fuzz-stateless fuzz-arithmetic convert stats clean help

all: harness

# ── Install AFL++ ─────────────────────────────────────────────────────────────
deps:
ifeq ($(UNAME_S),Darwin)
	@echo "==> Installing AFL++ via Homebrew (macOS)"
	brew install afl++
else
	@echo "==> On Linux, install AFL++ via your package manager:"
	@echo "    Ubuntu/Debian: sudo apt install afl++"
	@echo "    Fedora/RHEL:   sudo dnf install afl++"
	@echo "    Or build from source: https://github.com/AFLplusplus/AFLplusplus"
	@exit 1
endif

# ── Build Zig static library ──────────────────────────────────────────────────
afl-lib:
	@echo "==> Building Zig AFL++ harness library (ReleaseSafe)"
	cd $(REPO_ROOT) && zig build afl-lib -Doptimize=ReleaseSafe -D"crypto-prefix=$(CRYPTO_PREFIX)"
	@echo "    Library: $(ZIG_OUT)/lib/libzesu-afl-fuzz.a"

# ── Build tools ───────────────────────────────────────────────────────────────
tools:
	cd $(REPO_ROOT) && zig build fuzz2spec gen-seeds

# ── Compile AFL++ instrumented harness binary ─────────────────────────────────
harness: afl-lib $(REPO_ROOT)/src/afl/shim.c
	@echo "==> Linking AFL++ harness binary"
	$(AFL_CC) -O2 $(SYSROOT_FLAG) \
		-o $(HARNESS) \
		$(REPO_ROOT)/src/afl/shim.c \
		-L$(ZIG_OUT)/lib -lzesu-afl-fuzz \
		-lsecp256k1 -lssl -lcrypto \
		$(STATIC_BLST) $(STATIC_MCL) \
		$(EXTRA_LIBS) \
		$(LIBCXX) -lm -lc
	@echo "    Harness: $(HARNESS)"

# ── Generate seed corpus ──────────────────────────────────────────────────────
seeds:
	@echo "==> Creating hand-crafted seeds"
	cd $(REPO_ROOT) && zig run src/afl/seeds/create_seeds.zig
	@echo "==> Generating transaction seeds from spec test fixtures"
	@if [ -d "$(ZESU_ROOT)/spec-tests/fixtures/state_tests" ]; then \
		$(MAKE) tools && \
		$(ZIG_OUT)/bin/gen-seeds \
			$(ZESU_ROOT)/spec-tests/fixtures/state_tests \
			$(SEEDS)/transaction && \
		echo "    Seeds written to src/afl/seeds/transaction/"; \
	else \
		echo "    WARNING: $(ZESU_ROOT)/spec-tests/fixtures/state_tests not found, skipping"; \
		echo "    Run: zig build fetch-fixtures in $(ZESU_ROOT)"; \
	fi

# ── Run AFL++ fuzzing campaigns ───────────────────────────────────────────────

# Full transaction pipeline fuzzer
fuzz-tx: harness
	@mkdir -p $(FINDINGS_DIR)/transaction
	@echo "==> Starting transaction fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/transaction \
		-o $(FINDINGS_DIR)/transaction \
		-x $(DICTS)/evm_opcodes.dict \
		-x $(DICTS)/evm_values.dict \
		-t 5000 \
		-- $(HARNESS) transaction

# Bytecode-focused fuzzer
fuzz-bytecode: harness
	@mkdir -p $(FINDINGS_DIR)/bytecode
	@[ -f $(SEEDS)/bytecode/push_stop.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_seeds.zig)
	@echo "==> Starting bytecode fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/bytecode \
		-o $(FINDINGS_DIR)/bytecode \
		-x $(DICTS)/evm_opcodes.dict \
		-t 5000 \
		-- $(HARNESS) bytecode

# Precompile fuzzer (C library bindings)
fuzz-precompile: harness
	@mkdir -p $(FINDINGS_DIR)/precompile
	@[ -f $(SEEDS)/precompile/sha256_empty.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_seeds.zig)
	@echo "==> Starting precompile fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/precompile \
		-o $(FINDINGS_DIR)/precompile \
		-t 10000 \
		-- $(HARNESS) precompile

# Deep multi-type transaction fuzzer
fuzz-deep: harness
	@mkdir -p $(FINDINGS_DIR)/deep
	@[ -f $(SEEDS)/deep/type0_legacy.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_seeds.zig)
	@echo "==> Starting deep transaction fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/deep \
		-o $(FINDINGS_DIR)/deep \
		-x $(DICTS)/evm_opcodes.dict \
		-x $(DICTS)/evm_values.dict \
		-t 5000 \
		-- $(HARNESS) deep

# Stateless block execution fuzzer — zesu-specific
# Exercises SSZ decode, RLP decode, MPT trie, WitnessDatabase, and block validation.
# Better seeds: copy actual zesu binary inputs from production traces into seeds/stateless/.
fuzz-stateless: harness
	@mkdir -p $(FINDINGS_DIR)/stateless
	@[ -f $(SEEDS)/stateless/empty_ssz.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_seeds.zig)
	@echo "==> Starting stateless block execution fuzzer (Ctrl-C to stop)"
	@echo "    Tip: add real stateless inputs to $(SEEDS)/stateless/ for better coverage"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/stateless \
		-o $(FINDINGS_DIR)/stateless \
		-t 30000 \
		-- $(HARNESS) stateless

# Arithmetic opcode fuzzer — ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND
fuzz-arithmetic: harness
	@mkdir -p $(FINDINGS_DIR)/arithmetic
	@[ -f $(SEEDS)/arithmetic/add_zero.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_seeds.zig)
	@echo "==> Starting arithmetic opcode fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/arithmetic \
		-o $(FINDINGS_DIR)/arithmetic \
		-x $(DICTS)/evm_values.dict \
		-t 5000 \
		-- $(HARNESS) arithmetic

# Multi-core transaction fuzzer
CORES ?= $(shell nproc 2>/dev/null || sysctl -n hw.logicalcpu 2>/dev/null || echo 2)
fuzz-tx-parallel: harness
	@mkdir -p $(FINDINGS_DIR)/transaction
	@echo "==> Starting parallel transaction fuzzer on $(CORES) cores"
	AFL_SKIP_CPUFREQ=1 \
	afl-fuzz -M main \
		-i $(SEEDS)/transaction \
		-o $(FINDINGS_DIR)/transaction \
		-x $(DICTS)/evm_opcodes.dict \
		-t 5000 \
		-- $(HARNESS) transaction &
	@for i in $(shell seq 2 $(CORES)); do \
		AFL_SKIP_CPUFREQ=1 \
		afl-fuzz -S worker$$i \
			-i $(SEEDS)/transaction \
			-o $(FINDINGS_DIR)/transaction \
			-t 5000 \
			-- $(HARNESS) transaction & \
	done
	@wait

# ── Convert findings to spec test format ─────────────────────────────────────
convert: tools
	@echo "==> Converting crash findings to spec test JSON"
	@mkdir -p $(ZESU_ROOT)/spec-tests/fuzz
	@CRASHES=0; \
	for crash_dir in $(FINDINGS_DIR)/*/crashes; do \
		harness=$$(basename $$(dirname $$crash_dir)); \
		for f in $$crash_dir/id:*; do \
			[ -f "$$f" ] || continue; \
			name="fuzz_$${harness}_$$(basename $$f)"; \
			out="$(ZESU_ROOT)/spec-tests/fuzz/$${name}.json"; \
			echo "  Converting $$f -> $$out"; \
			$(ZIG_OUT)/bin/fuzz2spec "$$f" "$$harness" > "$$out" && CRASHES=$$((CRASHES+1)); \
		done; \
	done; \
	echo "==> Converted $$CRASHES crash files"

# ── Show AFL++ stats ───────────────────────────────────────────────────────────
stats:
	@for d in $(FINDINGS_DIR)/*/; do \
		[ -f "$$d/fuzzer_stats" ] && echo "=== $$(basename $$d) ===" && cat "$$d/fuzzer_stats"; \
	done

# ── Cleanup ───────────────────────────────────────────────────────────────────
clean:
	rm -f $(HARNESS)
	rm -rf $(REPO_ROOT)/zig-out
	rm -rf $(FINDINGS_DIR)

help:
	@echo "zesu-fuzz AFL++ fuzzing targets:"
	@echo "  make deps                Install AFL++ (macOS via Homebrew)"
	@echo "  make afl-lib             Build Zig AFL++ harness library"
	@echo "  make harness             Compile AFL++ instrumented binary"
	@echo "  make seeds               Generate seed corpus"
	@echo "  make fuzz-tx             Fuzz full transaction pipeline"
	@echo "  make fuzz-bytecode       Fuzz bytecode interpreter"
	@echo "  make fuzz-precompile     Fuzz precompile inputs"
	@echo "  make fuzz-deep           Fuzz all tx types with real validation"
	@echo "  make fuzz-stateless      Fuzz stateless block execution (zesu-specific)"
	@echo "  make fuzz-arithmetic     Fuzz arithmetic opcodes (ADD/MUL/SUB/DIV/EXP/...)"
	@echo "  make fuzz-tx-parallel    Multi-core transaction fuzzer"
	@echo "  make convert             Convert crash findings to spec test JSON"
	@echo "  make stats               Show AFL++ campaign statistics"
	@echo "  make clean               Remove harness, zig-out, and findings"
