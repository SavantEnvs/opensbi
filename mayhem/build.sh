#!/usr/bin/env bash
#
# mayhem/build.sh — host (x86-64) build of OpenSBI's device-tree code for fuzzing.
#
# OpenSBI is RISC-V M-mode firmware normally cross-built with `make PLATFORM=...`; nothing in it
# links on a host. The FDT code (vendored libfdt in lib/utils/libfdt, lib/utils/fdt/fdt_helper.c,
# lib/sbi/sbi_string.c) is plain C, so it is compiled here directly with the upstream compile
# defines (-D__riscv_xlen=64, -include sbi_visibility.h, the libfdt include dir) plus a small host
# shim (mayhem/harnesses/host_shim.c) standing in for the scratch/hart/console code that needs CSRs.
# The hart-extension table sbi_hart_ext[] is extracted verbatim from lib/sbi/sbi_hart.c.
#
# Outputs: /mayhem/fuzz_<t> (libFuzzer) + /mayhem/fuzz_<t>-standalone for the libFuzzer harnesses,
# /mayhem/fuzz_fdt_domain, fuzz_fdt_pmu, fuzz_sbi_pmu, fuzz_sbi_dbtr,
# fuzz_sbi_sse, fuzz_sbi_trap_emul (AFL file-input), and the
# known-answer test runner mayhem/build/test/fdt_selftest (normal flags) that mayhem/test.sh runs.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"          # gitignored (upstream .gitignore: build/)
H="$SRC/mayhem/harnesses"

# Same defines upstream's Makefile passes for a 64-bit build.
DEFS=(-D__riscv_xlen=64 -include "$SRC/include/sbi/sbi_visibility.h"
      -I"$H" -I"$SRC/include" -I"$SRC/lib/utils/libfdt" -fno-builtin -fno-strict-aliasing
      -Wno-unused-command-line-argument)

LIB_SRCS=(
  lib/utils/libfdt/fdt.c lib/utils/libfdt/fdt_addresses.c lib/utils/libfdt/fdt_check.c
  lib/utils/libfdt/fdt_empty_tree.c lib/utils/libfdt/fdt_ro.c lib/utils/libfdt/fdt_rw.c
  lib/utils/libfdt/fdt_strerror.c lib/utils/libfdt/fdt_sw.c lib/utils/libfdt/fdt_wip.c
  lib/sbi/sbi_string.c lib/utils/fdt/fdt_helper.c
)

mkdir -p "$B/gen" "$B/fuzz" "$B/test"

# sbi_hart_ext[] from upstream's sbi_hart.c (the rest of that file needs RISC-V asm).
{
  echo '#include <sbi/sbi_types.h>'
  echo '#include <sbi/sbi_hart.h>'
  sed -n '/^#define __SBI_HART_EXT_DATA/,/wrong number of entries/p' lib/sbi/sbi_hart.c
} > "$B/gen/sbi_hart_ext.c.new"
grep -q 'wrong number of entries' "$B/gen/sbi_hart_ext.c.new" || { echo "sbi_hart_ext[] not found in lib/sbi/sbi_hart.c" >&2; exit 1; }
if ! cmp -s "$B/gen/sbi_hart_ext.c.new" "$B/gen/sbi_hart_ext.c"; then
  mv "$B/gen/sbi_hart_ext.c.new" "$B/gen/sbi_hart_ext.c"
else
  rm -f "$B/gen/sbi_hart_ext.c.new"
fi

# compile <outdir> <flags...> -- <sources...>  → prints object paths
# sbi_memmove() (lib/sbi/sbi_string.c) computes `dest + count - 1` before its
# `while (count > 0)` loop, so every zero-length backward move (fdt_open_into /
# fdt_packblocks_ do these on ordinary blobs) is a UBSan pointer-overflow. It is
# benign (the pointer is never dereferenced) and fires within seconds, hiding every
# other finding, so pointer-overflow alone is relaxed on that one file.
compile() {
  local out="$1"; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
  local s o extra
  for s in "$@"; do
    o="$out/$(echo "${s#$SRC/}" | tr '/' '_').o"
    extra=()
    case "$s" in lib/sbi/sbi_string.c) [ -n "$SANITIZER_FLAGS" ] && extra=(-fno-sanitize=pointer-overflow) ;; esac
    $CC "${flags[@]}" "${extra[@]}" "${DEFS[@]}" -c "$s" -o "$o" >&2
    echo "$o"
  done
}

# 1) Project + shim objects, sanitized and coverage-instrumented (the fuzzed code).
# libfdt reads big-endian cells through plain (possibly misaligned) pointer casts, e.g.
# fdt32_to_cpu(*tagp) in fdt_next_tag(); every unaligned blob trips UBSan "alignment" at once,
# drowning all other findings. Only that one UBSan check is relaxed; ASan and the rest stay halting.
FUZZ_FLAGS=($SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link)
mapfile -t FUZZ_OBJS < <(compile "$B/fuzz" "${FUZZ_FLAGS[@]}" -- \
  "${LIB_SRCS[@]}" "$B/gen/sbi_hart_ext.c" "$H/host_shim.c")
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# 2) Each harness twice: libFuzzer binary + standalone reproducer.
for t in fuzz_libfdt fuzz_fdt_helper; do
  $CC "${FUZZ_FLAGS[@]}" "${DEFS[@]}" -c "$H/$t.c" -o "$B/fuzz/$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/$t.o" "${FUZZ_OBJS[@]}" \
    "$B/fuzz/lsan_off.o" -o "$SRC/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/$t.o" "${FUZZ_OBJS[@]}" \
    "$B/fuzz/lsan_off.o" -o "$SRC/$t-standalone"
done

# 2b) AFL file-input targets on the host machine model in host_fw.c (fresh process per input,
#     because OpenSBI keeps heap/domain/PMU state in process globals it never tears down); built
#     with afl-clang-fast, each is its own reproducer (no -standalone).
#     fuzz_fdt_domain: lib/utils/fdt/fdt_domain.c + the domain code (sbi_domain*.c).
#     fuzz_fdt_pmu:    lib/utils/fdt/fdt_pmu.c (as the platform pmu_init hook) + fdt_fixup.c.
#     fuzz_sbi_dbtr:   sbi_ecall_handler() -> sbi_ecall_dbtr.c -> sbi_dbtr.c (same table generation).
#     fuzz_sbi_sse:    sbi_ecall_handler() -> sbi_ecall_sse.c -> sbi_sse.c (same table generation).
#     fuzz_sbi_trap_emul: sbi_trap_ldst.c, sbi_illegal_insn.c, sbi_emulate_csr.c (guest memory and
#                      sbi_unpriv.c's accessors modelled in the harness; vector path is the non-V stub).
#     fuzz_sbi_pmu:    sbi_ecall_handler() -> sbi_ecall_pmu.c -> sbi_pmu.c, with the extension table
#                      generated by upstream's scripts/carray.sh as the Makefile does.
#     These files read CSRs and fences through riscv_asm.h/riscv_barrier.h, which
#     mayhem/harnesses/shim/ shadows (it includes the real headers, then re-points csr_* at host_csr[]).
: "${AFL_CC:=afl-clang-fast}"
mkdir -p "$B/afl"
for ext in pmu dbtr sse; do
  bash scripts/carray.sh -i lib/sbi/sbi_ecall_exts.carray -l "ecall_$ext" > "$B/gen/sbi_ecall_exts_$ext.c.new"
  if ! cmp -s "$B/gen/sbi_ecall_exts_$ext.c.new" "$B/gen/sbi_ecall_exts_$ext.c"; then
    mv "$B/gen/sbi_ecall_exts_$ext.c.new" "$B/gen/sbi_ecall_exts_$ext.c"
  else
    rm -f "$B/gen/sbi_ecall_exts_$ext.c.new"
  fi
done
# -fno-sanitize=function: fdt_iterate_each_domain() (fdt_domain.c) calls its callbacks, declared
# `int fn(const void *fdt, ...)`, through `int (*)(void *, int, void *)`; UBSan's function check
# aborts on every input that has a domain node. Benign (qualifier-only mismatch); only that check is off.
AFL_FLAGS=($SANITIZER_FLAGS -fno-sanitize=alignment -fno-sanitize=function $DEBUG_FLAGS -O1
           -DCONFIG_FDT_DOMAIN=1 -DCONFIG_SBI_ECALL_PMU=1 -DCONFIG_FDT_PMU=1 -DCONFIG_SBI_ECALL_DBTR=1 -DCONFIG_SBI_ECALL_SSE=1 -I"$H/shim")
afl_objs() {   # afl_objs <sources...> → object paths
  local s o extra
  for s in "$@"; do
    o="$B/afl/$(echo "${s#$SRC/}" | tr '/' '_').o"
    extra=()
    case "$s" in
      lib/sbi/sbi_string.c) [ -n "$SANITIZER_FLAGS" ] && extra=(-fno-sanitize=pointer-overflow) ;;
      # SBI_PMU_EVENT_IDX_MBZ_MASK is (0xFFF << 20) on a signed int (sbi_ecall_interface.h), which
      # UBSan's shift-base check flags on every EVENT_GET_INFO with events; relaxed on this file only.
      lib/sbi/sbi_pmu.c) [ -n "$SANITIZER_FLAGS" ] && extra=(-fno-sanitize=shift-base) ;;
    esac
    AFL_QUIET=1 $AFL_CC "${AFL_FLAGS[@]}" "${extra[@]}" "${DEFS[@]}" -c "$s" -o "$o" >&2
    echo "$o"
  done
}
CORE_SRCS=(
  "${LIB_SRCS[@]}" "$B/gen/sbi_hart_ext.c" "$H/host_fw.c"
  lib/sbi/sbi_domain.c lib/sbi/sbi_domain_context.c lib/sbi/sbi_domain_state.c lib/sbi/sbi_heap.c
  lib/sbi/sbi_scratch.c lib/sbi/sbi_bitops.c lib/sbi/sbi_bitmap.c lib/sbi/sbi_math.c
)
mapfile -t CORE_OBJS < <(afl_objs "${CORE_SRCS[@]}")
mapfile -t DOMAIN_OBJS < <(afl_objs lib/utils/fdt/fdt_domain.c "$H/fuzz_fdt_domain.c")
mapfile -t PMU_OBJS < <(afl_objs lib/sbi/sbi_ecall.c lib/sbi/sbi_ecall_pmu.c lib/sbi/sbi_pmu.c \
  "$B/gen/sbi_ecall_exts_pmu.c" "$H/fuzz_sbi_pmu.c")
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS "${CORE_OBJS[@]}" "${DOMAIN_OBJS[@]}" \
  "$B/fuzz/lsan_off.o" -lstdc++ -o "$SRC/fuzz_fdt_domain"
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS "${CORE_OBJS[@]}" "${PMU_OBJS[@]}" \
  "$B/fuzz/lsan_off.o" -lstdc++ -o "$SRC/fuzz_sbi_pmu"
mapfile -t DBTR_OBJS < <(afl_objs lib/sbi/sbi_ecall_dbtr.c lib/sbi/sbi_dbtr.c \
  "$B/gen/sbi_ecall_exts_dbtr.c" "$H/fuzz_sbi_dbtr.c")
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS "${CORE_OBJS[@]}" "${PMU_OBJS[0]}" "${DBTR_OBJS[@]}" \
  "$B/fuzz/lsan_off.o" -lstdc++ -o "$SRC/fuzz_sbi_dbtr"
mapfile -t SSE_OBJS < <(afl_objs lib/sbi/sbi_ecall_sse.c lib/sbi/sbi_sse.c lib/sbi/sbi_fifo.c \
  "$B/gen/sbi_ecall_exts_sse.c" "$H/fuzz_sbi_sse.c")
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS "${CORE_OBJS[@]}" "${PMU_OBJS[0]}" "${SSE_OBJS[@]}" \
  "$B/fuzz/lsan_off.o" -lstdc++ -o "$SRC/fuzz_sbi_sse"
mapfile -t TRAP_OBJS < <(afl_objs lib/sbi/sbi_trap_ldst.c lib/sbi/sbi_trap_v_ldst.c \
  lib/sbi/sbi_illegal_insn.c lib/sbi/sbi_emulate_csr.c "$H/fuzz_sbi_trap_emul.c")
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS "${CORE_OBJS[@]}" "${TRAP_OBJS[@]}" \
  "$B/fuzz/lsan_off.o" -lstdc++ -o "$SRC/fuzz_sbi_trap_emul"
mapfile -t FDTPMU_OBJS < <(afl_objs lib/utils/fdt/fdt_pmu.c lib/utils/fdt/fdt_fixup.c "$H/fuzz_fdt_pmu.c")
AFL_QUIET=1 $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS "${CORE_OBJS[@]}" "${PMU_OBJS[2]}" \
  "${FDTPMU_OBJS[@]}" "$B/fuzz/lsan_off.o" -lstdc++ -o "$SRC/fuzz_fdt_pmu"

# 3) Known-answer test runner with normal flags (independent of the sanitized build).
mapfile -t TEST_OBJS < <(compile "$B/test" -O2 $COVERAGE_FLAGS -- \
  "${LIB_SRCS[@]}" "$B/gen/sbi_hart_ext.c" "$H/host_shim.c" "$H/fdt_selftest.c")
$CC -O2 $COVERAGE_FLAGS "${TEST_OBJS[@]}" -o "$B/test/fdt_selftest"

echo "build.sh: done"
