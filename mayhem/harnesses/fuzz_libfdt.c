/*
 * Fuzz OpenSBI's vendored libfdt (lib/utils/libfdt) with an untrusted device
 * tree blob, the way firmware receives it from the previous boot stage.
 *
 * Read side: fdt_check_full + a walk over every node, property, memory
 * reservation, string, phandle and address/size cells.
 * Write side: fdt_open_into a larger buffer, then the rw/wip operations the
 * fixup code uses (setprop, appendprop, delprop, add/del subnode, nop) and
 * fdt_pack.
 */
/* build.sh force-includes sbi_visibility.h (hidden visibility); libc stays default. */
#pragma GCC visibility push(default)
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <libfdt.h>

#define MAX_NODES 512

static void walk_ro(const void *fdt)
{
	int node, depth = 0, prop, len, n = 0, i, rsv;
	uint64_t addr, size;
	const char *name;
	const void *val;
	uint32_t ph;

	rsv = fdt_num_mem_rsv(fdt);
	for (i = 0; i < rsv && i < 64; i++)
		fdt_get_mem_rsv(fdt, i, &addr, &size);

	fdt_get_max_phandle(fdt);
	fdt_path_offset(fdt, "/cpus");
	fdt_path_offset(fdt, "/chosen");
	fdt_get_alias(fdt, "serial0");
	fdt_node_offset_by_compatible(fdt, -1, "riscv,plic0");

	for (node = 0; node >= 0 && depth >= 0 && n < MAX_NODES;
	     node = fdt_next_node(fdt, node, &depth), n++) {
		char path[256];

		fdt_get_name(fdt, node, &len);
		fdt_get_path(fdt, node, path, sizeof(path));
		fdt_parent_offset(fdt, node);
		fdt_node_depth(fdt, node);
		fdt_address_cells(fdt, node);
		fdt_size_cells(fdt, node);
		ph = fdt_get_phandle(fdt, node);
		if (ph)
			fdt_node_offset_by_phandle(fdt, ph);
		fdt_stringlist_count(fdt, node, "compatible");
		fdt_stringlist_get(fdt, node, "compatible", 0, &len);
		fdt_node_check_compatible(fdt, node, "riscv");

		fdt_for_each_property_offset(prop, fdt, node) {
			val = fdt_getprop_by_offset(fdt, prop, &name, &len);
			if (val && name) {
				fdt_stringlist_count(fdt, node, name);
				fdt_stringlist_search(fdt, node, name, "okay");
				fdt_getprop_namelen(fdt, node, name, 1, &len);
			}
		}
		fdt_first_subnode(fdt, node);
	}
}

static void walk_rw(void *fdt)
{
	int node, depth = 0, n = 0, len;
	static const uint32_t cell = 0x12345678;

	for (node = 0; node >= 0 && depth >= 0 && n < 32;
	     node = fdt_next_node(fdt, node, &depth), n++) {
		const char *name = fdt_get_name(fdt, node, &len);
		int sub;

		fdt_setprop_u32(fdt, node, "reg", 0);
		fdt_appendprop(fdt, node, "compatible", "x", 2);
		fdt_setprop_inplace(fdt, node, "status", "okay", 5);
		fdt_delprop(fdt, node, "interrupts-extended");
		sub = fdt_add_subnode(fdt, node, "mayhem@0");
		if (sub >= 0)
			fdt_setprop(fdt, sub, "cell", &cell, sizeof(cell));
		if (name && (n % 7) == 3)
			fdt_nop_node(fdt, node);
		if (n == 5)
			fdt_del_node(fdt, node);
	}
	fdt_pack(fdt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	void *fdt, *rw;
	size_t rwsize;

	/*
	 * fdt_check_header() reads the header fields (fdt.c) before it can
	 * know the blob's size, and does not know the buffer size, so the
	 * caller must make sure the header fits and totalsize <= buffer size
	 * before using any other libfdt call on it.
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

	fdt_check_full(fdt, size);
	walk_ro(fdt);

	rwsize = fdt_totalsize(fdt) + 4096;
	rw = malloc(rwsize);
	if (rw && !fdt_open_into(fdt, rw, rwsize))
		walk_rw(rw);
	free(rw);
	free(fdt);
	return 0;
}
