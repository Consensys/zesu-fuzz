/*
 * shim.c — AFL++ persistent-mode wrapper for zesu fuzz harnesses.
 *
 * Compiled with afl-clang-fast to provide AFL++ coverage instrumentation
 * over both this shim and the Zig static library.
 *
 * Usage (via Makefile):
 *   make harness              # builds zesu-fuzz binary
 *   ./zesu-fuzz               # transaction harness (default)
 *   ./zesu-fuzz bytecode      # bytecode-only harness
 *   ./zesu-fuzz precompile    # precompile harness
 *   ./zesu-fuzz deep          # deep multi-type transaction harness
 *   ./zesu-fuzz stateless     # stateless block execution harness (zesu-specific)
 *   ./zesu-fuzz arithmetic    # arithmetic opcode harness (ADD/MUL/SUB/DIV/EXP/...)
 */

#include <string.h>
#include <stdio.h>
#include <unistd.h>

/* Zig harness functions exported from libzesu-afl-fuzz.a */
extern int zesu_fuzz_transaction(const unsigned char *data, unsigned long len);
extern int zesu_fuzz_bytecode(const unsigned char *data, unsigned long len);
extern int zesu_fuzz_precompile(const unsigned char *data, unsigned long len);
extern int zesu_fuzz_deep(const unsigned char *data, unsigned long len);
extern int zesu_fuzz_stateless(const unsigned char *data, unsigned long len);
extern int zesu_fuzz_arithmetic(const unsigned char *data, unsigned long len);

/* AFL++ deferred initialization + persistent mode macros. */
__AFL_FUZZ_INIT();

int main(int argc, char **argv) {
    /* Select harness from first argument; default is transaction */
    int (*fuzz_fn)(const unsigned char *, unsigned long) = zesu_fuzz_transaction;

    if (argc > 1) {
        if (strcmp(argv[1], "bytecode") == 0) {
            fuzz_fn = zesu_fuzz_bytecode;
        } else if (strcmp(argv[1], "precompile") == 0) {
            fuzz_fn = zesu_fuzz_precompile;
        } else if (strcmp(argv[1], "deep") == 0) {
            fuzz_fn = zesu_fuzz_deep;
        } else if (strcmp(argv[1], "stateless") == 0) {
            fuzz_fn = zesu_fuzz_stateless;
        } else if (strcmp(argv[1], "arithmetic") == 0) {
            fuzz_fn = zesu_fuzz_arithmetic;
        }
    }

    /* Deferred forkserver init — AFL++ takes over here */
    __AFL_INIT();

    /* Shared memory test case buffer — populated by AFL++ before each loop */
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;

    /* Persistent mode: run up to 10000 iterations per fork */
    while (__AFL_LOOP(10000)) {
        int len = __AFL_FUZZ_TESTCASE_LEN;
        if (len < 2) continue;
        fuzz_fn(buf, (unsigned long)len);
    }

    return 0;
}
