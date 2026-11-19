#ifndef HOST_FW_H
#define HOST_FW_H
struct sbi_scratch;
struct sbi_platform_operations;
/* Platform hooks; set any extra ones (e.g. pmu_init) before host_fw_boot(). */
extern struct sbi_platform_operations host_ops;
/* Boot the host machine model; returns the boot hart's scratch or NULL. */
struct sbi_scratch *host_fw_boot(int (*domains_init)(void), void *fdt);
#endif
