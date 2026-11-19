/*
 * Fuzz OpenSBI's trap emulation of guest instructions: the misaligned
 * load/store handlers, load/store access-fault handlers (sbi_trap_ldst.c,
 * incl. compressed-instruction decode) and the illegal-instruction handler
 * with CSR emulation (sbi_illegal_insn.c, sbi_emulate_csr.c), on the host
 * machine model (host_fw.c).
 *
 * The guest's memory is modelled here instead of sbi_unpriv.c (RISC-V
 * mprv/hlv assembly): GMEM_SZ bytes at guest address GMEM_BASE; any access
 * outside it reports a load/store/fetch access fault to the caller, exactly
 * like the real unprivileged accessors do through the expected-trap hook.
 * sbi_trap_redirect() (the hand-off of a fault back to S-mode, which writes
 * CSRs and returns into the guest) is recorded and returns 0.
 *
 * Input: struct sbi_trap_context bytes (registers, mcause/mtval/mtval2/
 * mtinst), then up to GMEM_SZ bytes of guest memory (instructions and data).
 * mcause (modulo the five handlers) picks the handler.
 *
 * Trap state is per call, but the handlers update firmware counters and
 * CSRs in globals, so this is a file-input target (AFL, one input per process).
 *
 * Usage: fuzz_sbi_trap_emul <input file>
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <sbi/riscv_asm.h>
#include <sbi/riscv_encoding.h>
#include <sbi/sbi_error.h>
#include <sbi/sbi_illegal_insn.h>
#include <sbi/sbi_illegal_atomic.h>
#include <sbi/sbi_pmu.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_timer.h>
#include <sbi/sbi_trap.h>
#include <sbi/sbi_trap_ldst.h>
#include <sbi/sbi_unpriv.h>
#include "host_fw.h"

#define GMEM_BASE	0x80200000UL
#define GMEM_SZ		4096

static unsigned char gmem[GMEM_SZ];
static int redirects;

static void *gaddr(ulong addr, ulong len, struct sbi_trap_info *trap, ulong cause)
{
	trap->cause = 0;
	if (addr < GMEM_BASE || len > GMEM_SZ || addr - GMEM_BASE > GMEM_SZ - len) {
		trap->cause = cause;
		trap->tval = addr;
		trap->tval2 = 0;
		trap->tinst = 0;
		trap->gva = 0;
		return NULL;
	}
	return gmem + (addr - GMEM_BASE);
}

#define HOST_LOAD(type)							\
type sbi_load_##type(const type *addr, struct sbi_trap_info *trap)	\
{									\
	type v = 0;							\
	void *p = gaddr((ulong)addr, sizeof(type), trap, CAUSE_LOAD_ACCESS); \
	if (p)								\
		sbi_memcpy(&v, p, sizeof(type));			\
	return v;							\
}
#define HOST_STORE(type)						\
void sbi_store_##type(type *addr, type val, struct sbi_trap_info *trap) \
{									\
	void *p = gaddr((ulong)addr, sizeof(type), trap, CAUSE_STORE_ACCESS); \
	if (p)								\
		sbi_memcpy(p, &val, sizeof(type));			\
}

HOST_LOAD(u8)
HOST_LOAD(u16)
HOST_LOAD(s8)
HOST_LOAD(s16)
HOST_LOAD(s32)
HOST_LOAD(u32)
HOST_LOAD(u64)
HOST_LOAD(ulong)
HOST_STORE(u8)
HOST_STORE(u16)
HOST_STORE(u32)
HOST_STORE(u64)

void sbi_load_loop(u8 *buffer, ulong addr, ulong len, struct sbi_trap_info *trap)
{
	ulong i;

	for (i = 0; i < len; i++) {
		buffer[i] = sbi_load_u8((const u8 *)(addr + i), trap);
		if (trap->cause)
			return;
	}
}

void sbi_store_loop(u8 *buffer, ulong addr, ulong len, struct sbi_trap_info *trap)
{
	ulong i;

	for (i = 0; i < len; i++) {
		sbi_store_u8((u8 *)(addr + i), buffer[i], trap);
		if (trap->cause)
			return;
	}
}

/* Like sbi_unpriv.c: 16-bit parcels, a second one unless compressed. */
ulong sbi_get_insn(ulong mepc, struct sbi_trap_info *trap)
{
	ulong insn;
	u16 lo, hi;
	void *p;

	p = gaddr(mepc, 2, trap, CAUSE_FETCH_ACCESS);
	if (!p)
		return 0;
	sbi_memcpy(&lo, p, 2);
	insn = lo;
	if ((insn & 3) == 3) {
		p = gaddr(mepc + 2, 2, trap, CAUSE_FETCH_ACCESS);
		if (!p)
			return 0;
		sbi_memcpy(&hi, p, 2);
		insn |= (ulong)hi << 16;
	}
	return insn;
}

int sbi_trap_redirect(struct sbi_trap_regs *regs, const struct sbi_trap_info *trap)
{
	redirects++;
	return 0;
}

/* AMO emulation (sbi_illegal_atomic.c) is lr/sc assembly: hand back to S-mode. */
int sbi_illegal_atomic(ulong insn, struct sbi_trap_regs *regs)
{
	return sbi_trap_redirect(regs, NULL);
}

/* Firmware PMU counters are not modelled. */
int sbi_pmu_ctr_incr_fw(enum sbi_pmu_fw_event_code_id fw_id)
{
	return 0;
}

/* A fixed time base (no timer device): time CSR reads return a constant. */
u64 sbi_timer_value(void) { return 0x123456789ULL; }
u64 sbi_timer_virt_value(void) { return 0x123456789ULL; }
u64 sbi_timer_get_delta(void) { return 0; }
void sbi_timer_set_delta(ulong delta) { }
void sbi_timer_set_delta_upper(ulong delta_upper) { }

int main(int argc, char **argv)
{
	static unsigned char in[sizeof(struct sbi_trap_context) + GMEM_SZ];
	struct sbi_trap_context tcntx;
	size_t size;
	FILE *f;

	if (argc != 2)
		return 2;
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	size = fread(in, 1, sizeof(in), f);
	fclose(f);
	if (size < sizeof(tcntx))
		return 0;

	if (!host_fw_boot(NULL, NULL))
		return 3;

	sbi_memcpy(&tcntx, in, sizeof(tcntx));
	tcntx.prev_context = NULL;
	tcntx.regs.zero = 0;
	/* mstatus.MPP is WARL and never holds the reserved mode 2 (RISC-V
	 * privileged spec), so hardware cannot trap with it. */
	if (((tcntx.regs.mstatus & MSTATUS_MPP) >> MSTATUS_MPP_SHIFT) == 2)
		return 0;
	sbi_memcpy(gmem, in + sizeof(tcntx), size - sizeof(tcntx));

	switch (tcntx.trap.cause % 5) {
	case 0:
		sbi_illegal_insn_handler(&tcntx);
		break;
	case 1:
		sbi_misaligned_load_handler(&tcntx);
		break;
	case 2:
		sbi_misaligned_store_handler(&tcntx);
		break;
	case 3:
		sbi_load_access_handler(&tcntx);
		break;
	default:
		sbi_store_access_handler(&tcntx);
		break;
	}
	return 0;
}
