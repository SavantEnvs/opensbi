/*
 * Host model of an OpenSBI machine for the domain target: HOST_NHARTS harts
 * (ids 0..N-1), a firmware image in a host buffer (fw_start/fw_size, RW part
 * and heap inside it), per-hart scratch areas, a platform whose only hook is
 * domains_init, and a CSR file (host_csr[], see shim/sbi/riscv_asm.h).
 * Locks are single-threaded no-ops (riscv_locks.c is lr/sc assembly).
 */
#pragma GCC visibility push(default)
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#pragma GCC visibility pop
#include <sbi/riscv_asm.h>
#include <sbi/riscv_locks.h>
#include <sbi/sbi_console.h>
#include <sbi/sbi_domain.h>
#include <sbi/sbi_error.h>
#include <sbi/sbi_hart.h>
#include <sbi/sbi_heap.h>
#include <sbi/sbi_hart_protection.h>
#include <sbi/sbi_hsm.h>
#include <sbi/sbi_ipi.h>
#include <sbi/sbi_platform.h>
#include <sbi/sbi_scratch.h>
#include <sbi/sbi_sse.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_timer.h>
#include "host_fw.h"

#define HOST_NHARTS	8
/* 1 MiB "firmware image", aligned to its size, as fw_jump/fw_dynamic lay it
 * out: RX half then RW half (heap inside it), so each is one naturally
 * aligned region and the next stage just past the image is S-mode memory. */
#define FW_SIZE		0x100000UL
#define FW_RW_OFFSET	0x80000UL
#define FW_HEAP_OFFSET	0x80000UL
#define FW_HEAP_SIZE	0x80000UL

unsigned long host_csr[4096];
unsigned long hart_features_offset;

struct sbi_platform_operations host_ops;
static struct sbi_platform host_platform;
static unsigned long host_scratch[HOST_NHARTS][SBI_SCRATCH_SIZE / sizeof(unsigned long)];

static struct sbi_scratch *host_hartid_to_scratch(ulong hartid, ulong hartindex)
{
	return hartid < HOST_NHARTS ? (struct sbi_scratch *)host_scratch[hartid] : NULL;
}

struct sbi_scratch *host_fw_boot(int (*domains_init)(void), void *fdt)
{
	struct sbi_scratch *s;
	char *fw;
	int i, rc;

	fw = aligned_alloc(FW_SIZE, FW_SIZE);
	if (!fw)
		return NULL;
	sbi_memset(fw, 0, FW_SIZE);

	host_ops.domains_init = domains_init;
	host_platform.opensbi_version = OPENSBI_VERSION;
	host_platform.platform_version = 1;
	sbi_strncpy(host_platform.name, "mayhem-host", sizeof(host_platform.name));
	host_platform.hart_count = HOST_NHARTS;
	host_platform.hart_stack_size = 8192;
	host_platform.heap_size = FW_HEAP_SIZE;
	host_platform.platform_ops_addr = (unsigned long)&host_ops;

	for (i = 0; i < HOST_NHARTS; i++) {
		s = (struct sbi_scratch *)host_scratch[i];
		s->fw_start = (unsigned long)fw;
		s->fw_size = FW_SIZE;
		s->fw_rw_offset = FW_RW_OFFSET;
		s->fw_heap_offset = FW_HEAP_OFFSET;
		s->fw_heap_size = FW_HEAP_SIZE;
		s->next_arg1 = (unsigned long)fdt;
		s->next_addr = (unsigned long)fw + FW_SIZE;
		s->next_mode = PRV_S;
		s->platform_addr = (unsigned long)&host_platform;
		s->hartid_to_scratch = (unsigned long)host_hartid_to_scratch;
		s->options = 0;
		s->hartindex = i;
	}
	s = (struct sbi_scratch *)host_scratch[0];
	host_csr[CSR_MHARTID] = 0;
	host_csr[CSR_MSCRATCH] = (unsigned long)s;

	if ((rc = sbi_scratch_init(s)) || (rc = sbi_heap_init(s))) {
		sbi_printf("host_fw: scratch/heap init failed (%d)\n", rc);
		return NULL;
	}
	hart_features_offset = sbi_scratch_alloc_offset(sizeof(struct sbi_hart_features));
	if (!hart_features_offset)
		return NULL;
	if ((rc = sbi_domain_init(s, 0))) {
		sbi_printf("host_fw: sbi_domain_init failed (%d)\n", rc);
		return NULL;
	}
	return s;
}

/* Single hart, no preemption: locks are uncontended. */
bool spin_lock_check(spinlock_t *lock) { return false; }
bool spin_trylock(spinlock_t *lock) { return true; }
void spin_lock(spinlock_t *lock) { }
void spin_unlock(spinlock_t *lock) { }

/* No console device: formatted output is produced (so format bugs still
 * execute) and discarded. */
int sbi_snprintf(char *out, u32 out_sz, const char *format, ...)
{
	va_list ap;
	int rc;

	va_start(ap, format);
	rc = vsnprintf(out, out_sz, format, ap);
	va_end(ap);
	return rc;
}

int sbi_printf(const char *format, ...)
{
	char buf[256];
	va_list ap;
	int rc;

	va_start(ap, format);
	rc = vsnprintf(buf, sizeof(buf), format, ap);
	if (getenv("HOST_FW_VERBOSE"))
		fputs(buf, stderr);
	va_end(ap);
	return rc;
}

void sbi_puts(const char *str) { }

/* Secondary harts are never started on the host. */
int sbi_hsm_hart_start(struct sbi_scratch *scratch,
		       const struct sbi_domain *dom,
		       u32 hartid, ulong saddr, ulong smode, ulong arg1)
{
	return SBI_ENOTSUPP;
}

/*
 * Hart services used only by domain context switching (sbi_domain_context.c),
 * which the domain target never performs: the boot hart has only Sscofpmf/Sdtrig,
 * implements priv spec 1.12, and has no protection hardware to reprogram.
 */
int sbi_hsm_hart_stop(struct sbi_scratch *scratch, bool exitnow)
{
	return SBI_ENOTSUPP;
}

bool sbi_hart_has_extension(struct sbi_scratch *scratch, enum sbi_hart_extensions ext)
{
	/* Sscofpmf (PMU overflow interrupts) and Sdtrig (debug triggers), so the
	 * PMU and DBTR code take their full paths. */
	return ext == SBI_HART_EXT_SSCOFPMF || ext == SBI_HART_EXT_SDTRIG;
}

int sbi_hart_priv_version(struct sbi_scratch *scratch)
{
	return SBI_HART_PRIV_VER_1_12;
}

int sbi_hart_protection_reconfigure(struct sbi_scratch *scratch,
				    struct sbi_domain *current_dom,
				    struct sbi_domain *next_dom)
{
	return 0;
}

void __attribute__((noreturn))
sbi_hart_switch_mode(unsigned long arg0, unsigned long arg1,
		     unsigned long next_addr, unsigned long next_mode,
		     bool next_virt)
{
	fprintf(stderr, "host_fw: unexpected mode switch\n");
	abort();
}

/* riscv_asm.c (CSR access by number) is RISC-V assembly; same CSR file here. */
unsigned long csr_read_num(int csr_num)
{
	return host_csr[csr_num & 0xfff];
}

void csr_write_num(int csr_num, unsigned long val)
{
	host_csr[csr_num & 0xfff] = val;
}

int sbi_dprintf(const char *format, ...)
{
	return 0;
}

/* Hart PMU: 16 programmable counters (mhpmcounter3..18), 64 bits wide. */
unsigned int sbi_hart_mhpm_mask(struct sbi_scratch *scratch)
{
	return 0x7fff8;
}

unsigned int sbi_hart_mhpm_bits(struct sbi_scratch *scratch)
{
	return 64;
}

/* No PMP/Smepmp: M-mode already reaches all of S-mode memory. */
int sbi_hart_protection_temp_map_range(unsigned long base, unsigned long size)
{
	return 0;
}

int sbi_hart_protection_temp_unmap_range(unsigned long base, unsigned long size)
{
	return 0;
}

/* Targets without sbi_sse.c: PMU overflow events are not delivered (weak, so
 * the SSE target's real implementation wins). */
__attribute__((weak)) int sbi_sse_add_event(uint32_t event_id, const struct sbi_sse_cb_ops *cb_ops)
{
	return 0;
}

__attribute__((weak)) int sbi_sse_inject_event(uint32_t event_id)
{
	return SBI_ENOTSUPP;
}

/* No timer device is registered, and the boot hart has the Zicntr CSRs. */
const struct sbi_timer_device *sbi_timer_get_device(void)
{
	return NULL;
}

bool sbi_hart_has_csr(struct sbi_scratch *scratch, enum sbi_hart_csrs csr)
{
	return true;
}

/* misa: RV64IMAFDCSU + H. */
int misa_extension_imp(char ext)
{
	return sbi_strchr("imafdcshu", ext | 0x20) != NULL;
}

/* Every hart of the model is started; IPIs are accepted and not delivered. */
int sbi_hsm_hart_get_state(const struct sbi_domain *dom, u32 hartid)
{
	return hartid < HOST_NHARTS ? SBI_HSM_STATE_STARTED : SBI_EINVAL;
}

int sbi_ipi_event_create(const struct sbi_ipi_event_ops *ops)
{
	return 1;
}

int sbi_ipi_send_many(ulong hmask, ulong hbase, u32 event, void *data)
{
	return 0;
}
