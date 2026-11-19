/*
 * Fuzz the SBI Supervisor Software Events extension (SSE, a7 = 0x535345)
 * the way an S-mode guest drives it: a sequence of ecalls through
 * sbi_ecall_handler(), on the host machine model (host_fw.c) booted like the
 * generic platform (scratch, heap, root domain, sbi_sse_init, sbi_ecall_init):
 * register/unregister, enable/disable, inject, complete, hart mask/unmask and
 * attribute reads/writes.
 *
 * Input:  [u8 n][n records][guest memory...]
 * Records come first so a mutation changes ecalls, not padding; the bytes
 * after the n-th record (up to GUEST_SZ) are the initial guest memory, the
 * rest of it is zero. A short input simply has fewer records.
 * Record: 7 little-endian u64: fid (a6), a0, a1, a2, a3, a4, a5.
 *
 * Guest physical memory is modelled by a GUEST_SZ buffer: the attribute
 * buffer address of READ_ATTR/WRITE_ATTR (a3, a4 = high bits) is taken as an
 * offset into it and the attribute count (a2) is bounded by what fits there,
 * so the firmware reads and writes attributes only in modelled guest memory.
 *
 * OpenSBI keeps event/heap/domain state in process globals it never tears
 * down, so this is a file-input target (AFL, one input per process).
 *
 * Usage: fuzz_sbi_sse <input file>
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <sbi/riscv_asm.h>
#include <sbi/sbi_ecall.h>
#include <sbi/sbi_ecall_interface.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_sse.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_trap.h>
#include "host_fw.h"

#define GUEST_SZ	1024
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
	if (sbi_sse_init(scratch, true) || sbi_ecall_init())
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

		if (w[0] == SBI_EXT_SSE_READ_ATTR ||
		    w[0] == SBI_EXT_SSE_WRITE_ATTR) {
			unsigned long o = w[4] % GUEST_SZ;

			w[4] = (unsigned long)guest + o;
			w[5] = 0;
			w[3] %= (GUEST_SZ - o) / sizeof(unsigned long) + 1;
		}

		sbi_memset(&tcntx, 0, sizeof(tcntx));
		tcntx.regs.a7 = SBI_EXT_SSE;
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
