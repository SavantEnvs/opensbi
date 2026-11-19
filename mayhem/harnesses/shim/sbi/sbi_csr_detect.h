/*
 * Host shadow of include/sbi/sbi_csr_detect.h: the real macros probe a CSR by
 * swapping mtvec and catching the trap (RISC-V asm with fixed registers).
 * On the host every CSR in host_csr[] exists, so the access never traps.
 */
#ifndef HOST_SHADOW_SBI_CSR_DETECT_H
#define HOST_SHADOW_SBI_CSR_DETECT_H
#include_next <sbi/sbi_csr_detect.h>

#undef csr_read_allowed
#define csr_read_allowed(csr_num, trap)				\
	({ ((struct sbi_trap_info *)(trap))->cause = 0; csr_read(csr_num); })
#undef csr_write_allowed
#define csr_write_allowed(csr_num, trap, value)			\
	({ ((struct sbi_trap_info *)(trap))->cause = 0; csr_write(csr_num, value); })
#endif
