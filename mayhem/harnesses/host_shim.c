/*
 * Host environment for running OpenSBI's FDT code on x86-64.
 *
 * In firmware these come from sbi_scratch.c / sbi_hart.c / sbi_console.c, which
 * need RISC-V CSRs and inline assembly. Here they model a fixed machine with
 * HOST_NHARTS harts whose hart ids are 0..HOST_NHARTS-1, each with its own
 * scratch area holding a struct sbi_hart_features. The real hart-extension
 * table (sbi_hart_ext[]) is extracted from lib/sbi/sbi_hart.c by build.sh.
 */
#include <sbi/sbi_types.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_hart.h>
#include <sbi/sbi_hartmask.h>
#include <sbi/sbi_string.h>
#include "host_shim.h"

struct sbi_scratch *hartindex_to_scratch_table[SBI_HARTMASK_MAX_BITS];
u32 sbi_scratch_hart_count;
unsigned long hart_features_offset;

static unsigned long host_scratch[HOST_NHARTS][SBI_SCRATCH_SIZE / sizeof(unsigned long)];

u32 sbi_hartid_to_hartindex(u32 hartid)
{
	return hartid < HOST_NHARTS ? hartid : -1U;
}

void host_shim_reset(void)
{
	int i;

	sbi_scratch_hart_count = HOST_NHARTS;
	hart_features_offset = SBI_SCRATCH_EXTRA_SPACE_OFFSET;
	for (i = 0; i < HOST_NHARTS; i++) {
		sbi_memset(host_scratch[i], 0, sizeof(host_scratch[i]));
		hartindex_to_scratch_table[i] = (struct sbi_scratch *)host_scratch[i];
	}
}

struct sbi_hart_features *host_hart_features(u32 hartid)
{
	if (hartid >= HOST_NHARTS)
		return NULL;
	return (struct sbi_hart_features *)((char *)host_scratch[hartid] +
					    hart_features_offset);
}

/* Console output is discarded: no console device in the host model. */
int sbi_printf(const char *format, ...)
{
	(void)format;
	return 0;
}

void sbi_puts(const char *str)
{
	(void)str;
}
