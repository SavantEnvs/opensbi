/*
 * Fuzz OpenSBI's device-tree helpers (lib/utils/fdt/fdt_helper.c) with an
 * untrusted device tree blob, as handed over by the previous boot stage.
 *
 * Every node is offered to each fdt_parse_* node parser (UART variants, PLIC,
 * APLIC, IMSIC, ACLINT, PLMT, PLICSW), reg/addr translation and
 * phandle-with-args parsing; then the whole-tree parsers run: max hart id,
 * timebase, cbom block size, IMSIC M-level check, compat address lookup and
 * ISA string/extension parsing into the per-hart features (host_shim.c).
 */
/* build.sh force-includes sbi_visibility.h (hidden visibility); libc stays default. */
#pragma GCC visibility push(default)
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <libfdt.h>
#include <sbi/sbi_hart.h>
#include <sbi/sbi_platform.h>
#include <sbi_utils/fdt/fdt_helper.h>
#include <sbi_utils/irqchip/aplic.h>
#include <sbi_utils/irqchip/imsic.h>
#include <sbi_utils/irqchip/plic.h>
#include "host_shim.h"

#define MAX_NODES 512
/* plic_data ends in a flexible context_map[][2]; give it room for every hart. */
#define PLIC_ALLOC (sizeof(struct plic_data) + 2 * HOST_NHARTS * 2 * sizeof(s16))

static void parse_node(const void *fdt, int node)
{
	struct platform_uart_data uart;
	struct fdt_phandle_args pargs;
	static struct aplic_data aplic;
	static struct imsic_data imsic;
	static union { struct plic_data p; char b[PLIC_ALLOC]; } plic;
	unsigned long a1, s1, a2, s2, cbom;
	uint64_t addr, size;
	u32 hartid, first, count;
	int i;

	fdt_node_is_enabled(fdt, node);
	fdt_parse_hart_id(fdt, node, &hartid);
	fdt_parse_cbom_block_size(fdt, node, &cbom);
	for (i = 0; i < 4; i++)
		fdt_get_node_addr_size(fdt, node, i, &addr, &size);
	fdt_get_node_addr_size_by_name(fdt, node, "mtimecmp", &addr, &size);
	for (i = 0; i < 4; i++) {
		fdt_parse_phandle_with_args(fdt, node, "interrupts-extended",
					    "#interrupt-cells", i, &pargs);
		fdt_parse_phandle_with_args(fdt, node, "msi-parent",
					    "#msi-cells", i, &pargs);
	}

	fdt_parse_gaisler_uart_node(fdt, node, &uart);
	fdt_parse_renesas_scif_node(fdt, node, &uart);
	fdt_parse_shakti_uart_node(fdt, node, &uart);
	fdt_parse_sifive_uart_node(fdt, node, &uart);
	fdt_parse_uart_node(fdt, node, &uart);
	fdt_parse_xlnx_uartlite_node(fdt, node, &uart);

	memset(&aplic, 0, sizeof(aplic));
	fdt_parse_aplic_node(fdt, node, &aplic);
	memset(&imsic, 0, sizeof(imsic));
	fdt_parse_imsic_node(fdt, node, &imsic);
	memset(&plic, 0, sizeof(plic));
	fdt_parse_plic_node(fdt, node, &plic.p);

	fdt_parse_aclint_node(fdt, node, false, false, &a1, &s1, &a2, &s2,
			      &first, &count);
	fdt_parse_aclint_node(fdt, node, true, true, &a1, &s1, &a2, &s2,
			      &first, &count);
	fdt_parse_plmt_node(fdt, node, &a1, &s1, &count);
	fdt_parse_plicsw_node(fdt, node, &a1, &s1, &count);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct platform_uart_data uart;
	static union { struct plic_data p; char b[PLIC_ALLOC]; } plic;
	unsigned long freq;
	uint64_t addr;
	u32 max_hartid;
	int node, depth = 0, n = 0;
	void *fdt;

	/*
	 * fdt_check_header() reads the header fields (fdt.c) before it can
	 * know the blob's size, and does not know the buffer size, so the
	 * header must fit and totalsize must not exceed the buffer. OpenSBI
	 * itself only uses the blob after fdt_check_header() succeeds.
	 */
	if (size < sizeof(struct fdt_header) || size > (1u << 20))
		return -1;
	fdt = malloc(size);
	if (!fdt)
		return 0;
	memcpy(fdt, data, size);
	if (fdt_check_header(fdt) || fdt_totalsize(fdt) > size) {
		free(fdt);
		return -1;
	}

	host_shim_reset();

	for (node = 0; node >= 0 && depth >= 0 && n < MAX_NODES;
	     node = fdt_next_node(fdt, node, &depth), n++)
		parse_node(fdt, node);

	fdt_parse_max_enabled_hart_id(fdt, &max_hartid);
	fdt_parse_timebase_frequency(fdt, &freq);
	fdt_check_imsic_mlevel(fdt);
	fdt_parse_compat_addr(fdt, &addr, "riscv,clint0");
	fdt_parse_uart8250(fdt, &uart, "ns16550a");
	memset(&plic, 0, sizeof(plic));
	fdt_parse_plic(fdt, &plic.p, "riscv,plic0");
	fdt_parse_isa_extensions_all_harts(fdt);

	free(fdt);
	return 0;
}
