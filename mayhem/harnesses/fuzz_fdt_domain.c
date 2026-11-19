/*
 * Fuzz OpenSBI's domain support with an untrusted device tree: the
 * /chosen/opensbi-domains description handed over by the previous boot stage.
 *
 * Mirrors the generic platform's cold boot on a host model of the machine
 * (host_fw.c): sbi_scratch_init -> sbi_heap_init -> sbi_domain_init (root
 * domain over a host "firmware" buffer) -> sbi_domain_finalize, whose platform
 * domains_init hook is fdt_domains_populate(fdt) as in platform/generic. Then
 * every registered domain is asked sbi_domain_check_addr_range() about the
 * edges of its own regions (what DBCN/SSE/PMU shared-memory ecalls do), and
 * fdt_domain_fixup() rewrites the blob as before handing it to the next stage.
 *
 * OpenSBI keeps all of this in process-global state that it never tears
 * down, so this is a file-input target (AFL, one input per process): every
 * input starts from a fresh boot.
 *
 * Usage: fuzz_fdt_domain <dtb file>
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <libfdt.h>
#include <sbi/sbi_domain.h>
#include <sbi/sbi_heap.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_platform.h>
#include <sbi_utils/fdt/fdt_domain.h>
#include "host_fw.h"

#define MAX_DTB (1u << 20)
#define FDT_ROOM 65536

static void *fdt;

static int host_domains_init(void)
{
	return fdt_domains_populate(fdt);
}

static void probe_domain(const struct sbi_domain *dom)
{
	static const unsigned long modes[] = { PRV_M, PRV_S, PRV_U };
	const struct sbi_domain_memregion *reg;
	unsigned long base, size;
	int m, n = 0;

	sbi_domain_for_each_memregion(dom, reg) {
		if (n++ > 64)
			break;
		base = reg->base;
		size = (reg->order < __riscv_xlen) ? (1UL << reg->order) : 0;
		for (m = 0; m < 3; m++) {
			sbi_domain_check_addr(dom, base, modes[m], SBI_DOMAIN_READ);
			sbi_domain_check_addr_range(dom, base, size, modes[m],
						    SBI_DOMAIN_READ | SBI_DOMAIN_WRITE);
			sbi_domain_check_addr_range(dom, base + size - 8, 16, modes[m],
						    SBI_DOMAIN_READ);
			sbi_domain_check_addr_range(dom, base, ~0UL - base + 1, modes[m],
						    SBI_DOMAIN_WRITE);
			sbi_domain_check_addr_range(dom, base + 1, ~0UL, modes[m],
						    SBI_DOMAIN_EXECUTE);
		}
	}
}

int main(int argc, char **argv)
{
	struct sbi_scratch *scratch;
	struct sbi_domain *dom;
	FILE *f;
	size_t size;
	int rc;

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

	scratch = host_fw_boot(host_domains_init, fdt);
	if (!scratch)
		return 3;

	rc = sbi_domain_finalize(scratch);
	if (rc)
		return 0;

	sbi_domain_for_each(dom)
		probe_domain(dom);

	if (!fdt_open_into(fdt, fdt, fdt_totalsize(fdt) + FDT_ROOM / 2))
		fdt_domain_fixup(fdt);
	return 0;
}
