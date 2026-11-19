/*
 * Known-answer tests for OpenSBI's libfdt + fdt_helper (the code the fuzz
 * targets exercise). Builds a small RISC-V device tree with libfdt's
 * sequential-write API, then checks parsed values against constants.
 * Prints "PASS <name>" / "FAIL <name>" per test; mayhem/test.sh counts them.
 *
 *   fdt_selftest              run the tests
 *   fdt_selftest --write F    write the test DTB to F (seed generation)
 *   fdt_selftest --write-domains F   write a DTB with /chosen/opensbi-domains
 *   fdt_selftest --write-pmu F       the test DTB plus a riscv,pmu node
 */
/* build.sh force-includes sbi_visibility.h (hidden visibility); libc stays default. */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <libfdt.h>
#include <sbi/sbi_hart.h>
#include <sbi/sbi_platform.h>
#include <sbi/sbi_bitops.h>
#include <sbi_utils/fdt/fdt_helper.h>
#include <sbi_utils/irqchip/plic.h>
#include "host_shim.h"

static int fails, passes;
#define CHECK(name, cond) do { if (cond) { printf("PASS %s\n", name); passes++; } \
	else { printf("FAIL %s\n", name); fails++; } } while (0)

#define BUFSZ 8192
static char buf[BUFSZ];

static int build_dtb(int with_pmu)
{
	void *f = buf;
	u32 ie[4];
	int i;

	fdt_create(f, BUFSZ);
	fdt_add_reservemap_entry(f, 0x80000000ULL, 0x40000);
	fdt_finish_reservemap(f);
	fdt_begin_node(f, "");
	fdt_property_u32(f, "#address-cells", 2);
	fdt_property_u32(f, "#size-cells", 2);
	fdt_property_string(f, "compatible", "riscv-virtio");
	fdt_begin_node(f, "cpus");
	fdt_property_u32(f, "#address-cells", 1);
	fdt_property_u32(f, "#size-cells", 0);
	fdt_property_u32(f, "timebase-frequency", 10000000);
	for (i = 0; i < 2; i++) {
		char nm[16];
		snprintf(nm, sizeof(nm), "cpu@%d", i);
		fdt_begin_node(f, nm);
		fdt_property_string(f, "device_type", "cpu");
		fdt_property_u32(f, "reg", i);
		fdt_property_string(f, "status", i ? "disabled" : "okay");
		fdt_property_string(f, "riscv,isa", "rv64imafdc_zicntr_sstc_zkr");
		fdt_property_u32(f, "riscv,cbom-block-size", 64);
		fdt_begin_node(f, "interrupt-controller");
		fdt_property_u32(f, "#interrupt-cells", 1);
		fdt_property_u32(f, "phandle", 1 + i);
		fdt_property(f, "interrupt-controller", NULL, 0);
		fdt_end_node(f);
		fdt_end_node(f);
	}
	fdt_end_node(f);
	fdt_begin_node(f, "soc");
	fdt_property_u32(f, "#address-cells", 2);
	fdt_property_u32(f, "#size-cells", 2);
	fdt_property(f, "ranges", NULL, 0);
	fdt_begin_node(f, "serial@10000000");
	fdt_property_string(f, "compatible", "ns16550a");
	{ fdt64_t reg[2] = { cpu_to_fdt64(0x10000000), cpu_to_fdt64(0x100) };
	  fdt_property(f, "reg", reg, sizeof(reg)); }
	fdt_property_u32(f, "clock-frequency", 3686400);
	fdt_property_u32(f, "current-speed", 115200);
	fdt_end_node(f);
	fdt_begin_node(f, "plic@c000000");
	fdt_property_string(f, "compatible", "riscv,plic0");
	{ fdt64_t reg[2] = { cpu_to_fdt64(0xc000000), cpu_to_fdt64(0x600000) };
	  fdt_property(f, "reg", reg, sizeof(reg)); }
	fdt_property_u32(f, "riscv,ndev", 53);
	ie[0] = cpu_to_fdt32(1); ie[1] = cpu_to_fdt32(11);
	ie[2] = cpu_to_fdt32(1); ie[3] = cpu_to_fdt32(9);
	fdt_property(f, "interrupts-extended", ie, sizeof(ie));
	fdt_end_node(f);
	fdt_begin_node(f, "clint@2000000");
	fdt_property_string(f, "compatible", "riscv,clint0");
	{ fdt64_t reg[2] = { cpu_to_fdt64(0x2000000), cpu_to_fdt64(0x10000) };
	  fdt_property(f, "reg", reg, sizeof(reg)); }
	fdt_end_node(f);
	fdt_end_node(f);
	if (with_pmu) {
		/* QEMU virt's PMU description (riscv,pmu binding). */
		static const u32 ev[] = { 0x00000001, 0x00000000, 0x00000001,
					  0x00010019, 0x00000000, 0x00010019 };
		static const u32 ctr[] = { 0x00000001, 0x00000002, 0x0007fff8,
					   0x00010019, 0x00010019, 0x00007ff8,
					   0x00000003, 0x00000006, 0x00000078 };
		static const u32 raw[] = { 0x00000000, 0x00020000, 0xffffffff,
					   0xffffffff, 0x00007ff8 };
		u32 be[9];
		int k;

		fdt_begin_node(f, "pmu");
		fdt_property_string(f, "compatible", "riscv,pmu");
		for (k = 0; k < 6; k++) be[k] = cpu_to_fdt32(ev[k]);
		fdt_property(f, "riscv,event-to-mhpmevent", be, sizeof(ev));
		for (k = 0; k < 9; k++) be[k] = cpu_to_fdt32(ctr[k]);
		fdt_property(f, "riscv,event-to-mhpmcounters", be, sizeof(ctr));
		for (k = 0; k < 5; k++) be[k] = cpu_to_fdt32(raw[k]);
		fdt_property(f, "riscv,raw-event-to-mhpmcounters", be, sizeof(raw));
		fdt_end_node(f);
	}
	fdt_end_node(f);
	return fdt_finish(f);
}

/* Two harts, one memregion, two domains, as in docs/domain_support.md. */
static int build_domains_dtb(void)
{
	void *f = buf;
	u32 v[4];
	int i;

	fdt_create(f, BUFSZ);
	fdt_finish_reservemap(f);
	fdt_begin_node(f, "");
	fdt_property_u32(f, "#address-cells", 2);
	fdt_property_u32(f, "#size-cells", 2);
	fdt_begin_node(f, "chosen");
	fdt_begin_node(f, "opensbi-domains");
	fdt_property_string(f, "compatible", "opensbi,domain,config");
	fdt_begin_node(f, "tmem");
	fdt_property_string(f, "compatible", "opensbi,domain,memregion");
	fdt_property_u32(f, "phandle", 10);
	{ fdt64_t b = cpu_to_fdt64(0x80100000ULL); fdt_property(f, "base", &b, sizeof(b)); }
	fdt_property_u32(f, "order", 20);
	fdt_end_node(f);
	fdt_begin_node(f, "tuart");
	fdt_property_string(f, "compatible", "opensbi,domain,memregion");
	fdt_property_u32(f, "phandle", 11);
	{ fdt64_t b = cpu_to_fdt64(0x10011000ULL); fdt_property(f, "base", &b, sizeof(b)); }
	fdt_property_u32(f, "order", 12);
	fdt_property(f, "mmio", NULL, 0);
	fdt_property_u32(f, "devices", 0);
	fdt_end_node(f);
	fdt_begin_node(f, "tdomain");
	fdt_property_string(f, "compatible", "opensbi,domain,instance");
	fdt_property_u32(f, "phandle", 12);
	v[0] = cpu_to_fdt32(1);
	fdt_property(f, "possible-harts", v, 4);
	v[0] = cpu_to_fdt32(10); v[1] = cpu_to_fdt32(0x3f);
	v[2] = cpu_to_fdt32(11); v[3] = cpu_to_fdt32(0x3f);
	fdt_property(f, "regions", v, 16);
	fdt_property_u32(f, "boot-hart", 1);
	fdt_property_u32(f, "next-arg1", 0);
	{ fdt64_t a = cpu_to_fdt64(0x80100000ULL); fdt_property(f, "next-addr", &a, sizeof(a)); }
	fdt_property_u32(f, "next-mode", 1);
	fdt_property(f, "system-reset-allowed", NULL, 0);
	fdt_property(f, "system-suspend-allowed", NULL, 0);
	fdt_end_node(f);
	fdt_begin_node(f, "udomain");
	fdt_property_string(f, "compatible", "opensbi,domain,instance");
	fdt_property_u32(f, "phandle", 13);
	v[0] = cpu_to_fdt32(2);
	fdt_property(f, "possible-harts", v, 4);
	v[0] = cpu_to_fdt32(10); v[1] = cpu_to_fdt32(0x3d);
	fdt_property(f, "regions", v, 8);
	{ fdt64_t a = cpu_to_fdt64(0x80180000ULL); fdt_property(f, "next-addr", &a, sizeof(a)); }
	fdt_property_u32(f, "next-mode", 1);
	fdt_property_string(f, "root-regions-inheritance", "m-only");
	fdt_end_node(f);
	fdt_end_node(f);
	fdt_end_node(f);
	fdt_begin_node(f, "cpus");
	fdt_property_u32(f, "#address-cells", 1);
	fdt_property_u32(f, "#size-cells", 0);
	for (i = 0; i < 2; i++) {
		char nm[16];
		snprintf(nm, sizeof(nm), "cpu@%d", i);
		fdt_begin_node(f, nm);
		fdt_property_string(f, "device_type", "cpu");
		fdt_property_u32(f, "reg", i);
		fdt_property_u32(f, "phandle", 1 + i);
		fdt_property_u32(f, "opensbi-domain", 12 + i);
		fdt_end_node(f);
	}
	fdt_end_node(f);
	fdt_end_node(f);
	return fdt_finish(f);
}

int main(int argc, char **argv)
{
	struct platform_uart_data uart;
	struct fdt_phandle_args args;
	static union { struct plic_data p; char b[sizeof(struct plic_data) + 64]; } plic;
	struct sbi_hart_features *hf;
	unsigned long freq = 0, cbom = 0;
	uint64_t addr = 0, size = 0, rsa = 0, rss = 0;
	u32 hartid = 0, max = 0;
	int node, cpu0, rc;
	static char rw[BUFSZ * 2];

	if (argc == 3 && !strcmp(argv[1], "--write-domains")) {
		FILE *o = fopen(argv[2], "wb");
		if (build_domains_dtb() || !o ||
		    fwrite(buf, fdt_totalsize(buf), 1, o) != 1)
			return 1;
		fclose(o);
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "--write-pmu")) {
		FILE *o = fopen(argv[2], "wb");
		if (build_dtb(1) || !o ||
		    fwrite(buf, fdt_totalsize(buf), 1, o) != 1)
			return 1;
		fclose(o);
		return 0;
	}
	CHECK("build_dtb", build_dtb(0) == 0);
	if (argc == 3 && !strcmp(argv[1], "--write")) {
		FILE *o = fopen(argv[2], "wb");
		if (!o || fwrite(buf, fdt_totalsize(buf), 1, o) != 1)
			return 1;
		fclose(o);
		return 0;
	}

	host_shim_reset();
	CHECK("check_full", fdt_check_full(buf, fdt_totalsize(buf)) == 0);
	CHECK("mem_rsv", fdt_num_mem_rsv(buf) == 1 &&
	      fdt_get_mem_rsv(buf, 0, &rsa, &rss) == 0 &&
	      rsa == 0x80000000ULL && rss == 0x40000);

	cpu0 = fdt_path_offset(buf, "/cpus/cpu@0");
	CHECK("path_offset", cpu0 > 0);
	CHECK("hart_id", fdt_parse_hart_id(buf, fdt_path_offset(buf, "/cpus/cpu@1"), &hartid) == 0 && hartid == 1);
	CHECK("max_enabled_hart_id", fdt_parse_max_enabled_hart_id(buf, &max) == 0 && max == 0);
	CHECK("node_enabled", fdt_node_is_enabled(buf, cpu0) &&
	      !fdt_node_is_enabled(buf, fdt_path_offset(buf, "/cpus/cpu@1")));
	CHECK("timebase", fdt_parse_timebase_frequency(buf, &freq) == 0 && freq == 10000000);
	CHECK("cbom", fdt_parse_cbom_block_size(buf, cpu0, &cbom) == 0 && cbom == 64);

	node = fdt_path_offset(buf, "/soc/serial@10000000");
	memset(&uart, 0, sizeof(uart));
	CHECK("uart8250", fdt_parse_uart8250(buf, &uart, "ns16550a") == 0 &&
	      uart.addr == 0x10000000 && uart.freq == 3686400 && uart.baud == 115200);
	CHECK("node_addr_size", fdt_get_node_addr_size(buf, node, 0, &addr, &size) == 0 &&
	      addr == 0x10000000 && size == 0x100);

	node = fdt_path_offset(buf, "/soc/plic@c000000");
	CHECK("phandle_args", fdt_parse_phandle_with_args(buf, node, "interrupts-extended",
		"#interrupt-cells", 1, &args) == 0 && args.args_count == 1 && args.args[0] == 9);
	memset(&plic, 0, sizeof(plic));
	CHECK("plic", fdt_parse_plic_node(buf, node, &plic.p) == 0 &&
	      plic.p.addr == 0xc000000 && plic.p.size == 0x600000 && plic.p.num_src == 53);
	CHECK("compat_addr", fdt_parse_compat_addr(buf, &addr, "riscv,clint0") == 0 && addr == 0x2000000);

	rc = fdt_parse_isa_extensions_all_harts(buf);
	hf = host_hart_features(0);
	CHECK("isa_extensions", rc == 0 &&
	      __test_bit(SBI_HART_EXT_SSTC, hf->extensions) &&
	      __test_bit(SBI_HART_EXT_ZKR, hf->extensions) &&
	      !__test_bit(SBI_HART_EXT_SMAIA, hf->extensions));

	CHECK("open_into", fdt_open_into(buf, rw, sizeof(rw)) == 0);
	node = fdt_path_offset(rw, "/soc/clint@2000000");
	CHECK("setprop_getprop", fdt_setprop_string(rw, node, "status", "disabled") == 0 &&
	      !fdt_node_is_enabled(rw, fdt_path_offset(rw, "/soc/clint@2000000")));
	CHECK("del_node", fdt_del_node(rw, fdt_path_offset(rw, "/soc/serial@10000000")) == 0 &&
	      fdt_path_offset(rw, "/soc/serial@10000000") == -FDT_ERR_NOTFOUND);
	CHECK("pack", fdt_pack(rw) == 0 && fdt_check_full(rw, fdt_totalsize(rw)) == 0 &&
	      fdt_totalsize(rw) < fdt_totalsize(buf));

	printf("passed=%d failed=%d\n", passes, fails);
	return fails ? 1 : 0;
}
