/*
 * Fuzz OpenSBI's device-tree PMU description and the fixups applied to the
 * device tree before it is passed to the next stage, with an untrusted DTB.
 *
 * Boots the host machine model (host_fw.c) with the generic platform's
 * pmu_init hook, fdt_pmu_setup(fdt) (riscv,event-to-mhpmevent /
 * riscv,event-to-mhpmcounters / riscv,raw-event-to-mhpmcounters tables ->
 * sbi_pmu event maps), runs sbi_pmu_init, then on a writable copy runs
 * fdt_pmu_fixup() and fdt_fixups() (cpu, PLIC, reserved-memory and general
 * fixups) as platform/generic does in its final_init.
 *
 * OpenSBI keeps heap/domain/PMU state in process globals it never tears
 * down, so this is a file-input target (AFL, one input per process).
 *
 * Usage: fuzz_fdt_pmu <dtb file>
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <libfdt.h>
#include <sbi/sbi_platform.h>
#include <sbi/sbi_pmu.h>
#include <sbi/sbi_scratch.h>
#include <sbi_utils/fdt/fdt_fixup.h>
#include <sbi_utils/fdt/fdt_pmu.h>
#include "host_fw.h"

#define MAX_DTB (1u << 20)
#define FDT_ROOM 65536

static void *fdt;

static int host_pmu_init(void)
{
	return fdt_pmu_setup(fdt);
}

int main(int argc, char **argv)
{
	struct sbi_scratch *scratch;
	FILE *f;
	size_t size;

	if (argc != 2)
		return 2;
	fdt = calloc(1, MAX_DTB + FDT_ROOM);
	f = fopen(argv[1], "rb");
	if (!fdt || !f)
		return 2;
	size = fread(fdt, 1, MAX_DTB, f);
	fclose(f);

	/* OpenSBI only uses the blob once fdt_check_header() succeeded; the
	 * header must fit and totalsize must not exceed what was read. */
	if (size < sizeof(struct fdt_header) || fdt_check_header(fdt) ||
	    fdt_totalsize(fdt) > size)
		return 0;

	host_ops.pmu_init = host_pmu_init;
	scratch = host_fw_boot(NULL, fdt);
	if (!scratch || sbi_pmu_init(scratch, true))
		return 3;

	if (fdt_open_into(fdt, fdt, fdt_totalsize(fdt) + FDT_ROOM / 2))
		return 0;
	fdt_pmu_fixup(fdt);
	fdt_fixups(fdt);
	return 0;
}
