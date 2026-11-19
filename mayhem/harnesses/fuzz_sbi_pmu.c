/*
 * Fuzz the SBI PMU extension (a7 = 0x504D55) the way an S-mode guest drives
 * it: a sequence of ecalls through sbi_ecall_handler(), on a host machine
 * model (host_fw.c) booted like the generic platform: scratch, heap, root
 * domain, platform pmu_init (QEMU-virt style hardware event and raw event
 * maps), sbi_pmu_init, sbi_ecall_init.
 *
 * Input:  [GUEST_SZ bytes of guest memory][records...]
 * Record: 7 little-endian u64: fid (a6), a0, a1, a2, a3, a4, a5.
 *
 * Guest physical memory is modelled by the GUEST_SZ buffer: the shared
 * memory address of EVENT_GET_INFO (a0, with a1 = high bits) is taken as an
 * offset into it, and the event count (a2) is bounded by what fits, so the
 * firmware reads/writes only modelled guest memory, as it would on hardware.
 *
 * OpenSBI keeps PMU/heap/domain state in process globals it never tears
 * down, so this is a file-input target (AFL, one input per process).
 *
 * Usage: fuzz_sbi_pmu <input file>
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <sbi/sbi_ecall.h>
#include <sbi/sbi_ecall_interface.h>
#include <sbi/sbi_platform.h>
#include <sbi/sbi_pmu.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_trap.h>
#include "host_fw.h"

#define GUEST_SZ	1024
#define MAX_INPUT	(GUEST_SZ + 56 * 256)
#define REC_WORDS	7

static unsigned char guest[GUEST_SZ] __attribute__((aligned(16)));

/* What fdt_pmu_setup() builds from QEMU virt's riscv,event-to-mhpmcounters. */
static int host_pmu_init(void)
{
	sbi_pmu_add_hw_event_counter_map(SBI_PMU_HW_CACHE_REFERENCES,
					 SBI_PMU_HW_CACHE_MISSES, 0x7ff8);
	sbi_pmu_add_hw_event_counter_map(SBI_PMU_HW_BRANCH_INSTRUCTIONS,
					 SBI_PMU_HW_BRANCH_MISSES, 0x7ff8);
	sbi_pmu_add_hw_event_counter_map(0x10019, 0x10019, 0x78);
	sbi_pmu_add_hw_event_counter_map(0x1001b, 0x1001b, 0x780);
	sbi_pmu_add_hw_event_counter_map(0x10021, 0x10021, 0x7800);
	sbi_pmu_add_raw_event_counter_map(0x20000, ~0ULL, 0x7ff8);
	sbi_pmu_add_raw_event_counter_map(0x30000, 0xffffffffffff0000ULL, 0x78000);
	return 0;
}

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
	size_t size, off;
	unsigned long w[REC_WORDS], o;
	FILE *f;

	if (argc != 2)
		return 2;
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	size = fread(in, 1, sizeof(in), f);
	fclose(f);

	host_ops.pmu_init = host_pmu_init;
	scratch = host_fw_boot(NULL, NULL);
	if (!scratch || sbi_pmu_init(scratch, true) || sbi_ecall_init())
		return 3;

	sbi_memcpy(guest, in, size < GUEST_SZ ? size : GUEST_SZ);

	for (off = GUEST_SZ; off + REC_WORDS * 8 <= size; off += REC_WORDS * 8) {
		int i;

		for (i = 0; i < REC_WORDS; i++)
			w[i] = rd64(in + off + 8 * i);

		if (w[0] == SBI_EXT_PMU_EVENT_GET_INFO) {
			o = w[1] % GUEST_SZ;
			w[1] = (unsigned long)guest + o;
			w[2] = 0;
			w[3] %= (GUEST_SZ - o) / sizeof(struct sbi_pmu_event_info) + 1;
		}

		sbi_memset(&tcntx, 0, sizeof(tcntx));
		tcntx.regs.a7 = SBI_EXT_PMU;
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
