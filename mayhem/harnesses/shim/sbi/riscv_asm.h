/*
 * Host shadow of include/sbi/riscv_asm.h: includes the real header, then
 * re-points the CSR accessors (RISC-V csrr/csrw inline asm) at an array of
 * host "CSRs" (host_csr[], mayhem/harnesses/host_shim.c).
 */
#ifndef HOST_SHADOW_RISCV_ASM_H
#define HOST_SHADOW_RISCV_ASM_H
#include_next <sbi/riscv_asm.h>

extern unsigned long host_csr[4096];
#define HOST_CSR(c) host_csr[(c) & 0xfff]

#undef csr_swap
#define csr_swap(csr, v) ({ unsigned long __o = HOST_CSR(csr); HOST_CSR(csr) = (unsigned long)(v); __o; })
#undef csr_read
#define csr_read(csr) (HOST_CSR(csr))
#undef csr_read_relaxed
#define csr_read_relaxed(csr) (HOST_CSR(csr))
#undef csr_write
#define csr_write(csr, v) do { HOST_CSR(csr) = (unsigned long)(v); } while (0)
#undef csr_read_set
#define csr_read_set(csr, v) ({ unsigned long __o = HOST_CSR(csr); HOST_CSR(csr) |= (unsigned long)(v); __o; })
#undef csr_set
#define csr_set(csr, v) do { HOST_CSR(csr) |= (unsigned long)(v); } while (0)
#undef csr_read_clear
#define csr_read_clear(csr, v) ({ unsigned long __o = HOST_CSR(csr); HOST_CSR(csr) &= ~(unsigned long)(v); __o; })
#undef csr_clear
#define csr_clear(csr, v) do { HOST_CSR(csr) &= ~(unsigned long)(v); } while (0)
#undef wfi
#define wfi() do { } while (0)
#undef ebreak
#define ebreak() do { } while (0)
#endif
