/* Host shadow of include/sbi/riscv_barrier.h: RISC-V fences become compiler/host fences. */
#ifndef HOST_SHADOW_RISCV_BARRIER_H
#define HOST_SHADOW_RISCV_BARRIER_H
#include_next <sbi/riscv_barrier.h>
#undef RISCV_FENCE
#define RISCV_FENCE(p, s) __sync_synchronize()
#undef RISCV_FENCE_I
#define RISCV_FENCE_I __sync_synchronize()
#undef RISCV_ACQUIRE_BARRIER
#define RISCV_ACQUIRE_BARRIER ""
#undef RISCV_RELEASE_BARRIER
#define RISCV_RELEASE_BARRIER ""
#endif
