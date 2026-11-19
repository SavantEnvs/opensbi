/*
 * Fuzz the SBI Debug Triggers extension (DBTR, a7 = 0x44425452) the way an
 * S-mode guest drives it: a sequence of ecalls through sbi_ecall_handler(),
 * on the host machine model (host_fw.c) booted like the generic platform
 * (scratch, heap, root domain, sbi_dbtr_init probing the trigger CSRs,
 * sbi_ecall_init). The hart reports Sdtrig with tinfo advertising mcontrol
 * and mcontrol6 triggers.
 *
 * Input:  [u8 n][n records][guest memory...]
 * Records come first so a mutation changes ecalls, not padding; the bytes
 * after the n-th record (up to GUEST_SZ) are the initial guest memory, the
 * rest of it is zero. A short input simply has fewer records.
 * Record: 7 little-endian u64: fid (a6), a0, a1, a2, a3, a4, a5.
 *
 * Guest physical memory is modelled by a GUEST_SZ buffer: the shared memory
 * address of SETUP_SHMEM (a0, a1 = high bits) is taken as an offset into it,
 * leaving room for RV_MAX_TRIGGERS message entries (all-ones a0/a1 still
 * disables shared memory), so the firmware reads and writes trigger messages
 * only in modelled guest memory.
 *
 * OpenSBI keeps trigger/heap/domain state in process globals it never tears
 * down, so this is a file-input target (AFL, one input per process).
 *
 * Usage: fuzz_sbi_dbtr <input file>
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <sbi/riscv_asm.h>
#include <sbi/sbi_dbtr.h>
#include <sbi/sbi_ecall.h>
#include <sbi/sbi_ecall_interface.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_trap.h>
#include "host_fw.h"

#define GUEST_SZ	2048
/* Room for a full RV_MAX_TRIGGERS-entry trigger message after the shmem base. */
#define SHMEM_SPAN	(GUEST_SZ - RV_MAX_TRIGGERS * sizeof(union sbi_dbtr_shmem_entry))
#define MAX_INPUT	(1 + 56 * 255 + GUEST_SZ)
#define REC_WORDS	7

static unsigned char guest[GUEST_SZ] __attribute__((aligned(64)));

static unsigned long rd64(const unsigned char *p)
{
	unsigned long v = 0;
	int i;

	for (i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
}

int main(int argc, char **argv)
{
	static unsigned char in[MAX_INPUT];
	struct sbi_trap_context tcntx;
	struct sbi_scratch *scratch;
	unsigned long w[REC_WORDS];
	size_t size, off, nrec;
	FILE *f;

	if (argc != 2)
		return 2;
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	size = fread(in, 1, sizeof(in), f);
	fclose(f);

	scratch = host_fw_boot(NULL, NULL);
	if (!scratch)
		return 3;
	/* Trigger types this hart implements: mcontrol (2) and mcontrol6 (6). */
	host_csr[CSR_TINFO] = (1UL << 2) | (1UL << 6);
	if (sbi_dbtr_init(scratch, true) || sbi_ecall_init())
		return 3;

	nrec = size ? in[0] : 0;
	if (nrec > (size - (size ? 1 : 0)) / (REC_WORDS * 8))
		nrec = (size - (size ? 1 : 0)) / (REC_WORDS * 8);
	off = 1 + nrec * REC_WORDS * 8;
	if (size > off)
		sbi_memcpy(guest, in + off,
			   size - off < GUEST_SZ ? size - off : GUEST_SZ);

	for (off = 1; nrec; nrec--, off += REC_WORDS * 8) {
		int i;

		for (i = 0; i < REC_WORDS; i++)
			w[i] = rd64(in + off + 8 * i);

		if (w[0] == SBI_EXT_DBTR_SETUP_SHMEM &&
		    !(w[1] == -1UL && w[2] == -1UL)) {
			w[1] = (unsigned long)guest + (w[1] % (SHMEM_SPAN + 1));
			w[2] = 0;
		}

		sbi_memset(&tcntx, 0, sizeof(tcntx));
		tcntx.regs.a7 = SBI_EXT_DBTR;
		tcntx.regs.a6 = w[0];
		tcntx.regs.a0 = w[1];
		tcntx.regs.a1 = w[2];
		tcntx.regs.a2 = w[3];
		tcntx.regs.a3 = w[4];
		tcntx.regs.a4 = w[5];
		tcntx.regs.a5 = w[6];
		tcntx.regs.mstatus = (PRV_S << MSTATUS_MPP_SHIFT);
		sbi_ecall_handler(&tcntx);
	}
	return 0;
}
