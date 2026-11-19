#ifndef HOST_SHIM_H
#define HOST_SHIM_H
#include <sbi/sbi_types.h>
#define HOST_NHARTS 8
struct sbi_hart_features;
void host_shim_reset(void);
struct sbi_hart_features *host_hart_features(u32 hartid);
#endif
