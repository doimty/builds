#pragma once
#include <stdint.h>

#define IOR_MAX_CH 48
#define IOR_MAX_ST 40

typedef struct {
    char subgroup[64];
    char name[48];
    int nstates;
    char st_name[IOR_MAX_ST][24];
    int64_t st_res[IOR_MAX_ST];
} ior_channel;

typedef struct {
    int ok;
    char error[160];
    int interval_ms;
    int nch;
    ior_channel ch[IOR_MAX_CH];
} ior_result;

// Sample "CPU Stats" / "CPU Core Performance States" + "CPU Complex Performance States"
// over interval_ms and store per-state residency deltas.
void ior_sample(ior_result *r, int interval_ms);

// DVFS table from IODeviceTree:/arm-io/pmgr voltage-statesN-sram (freq Hz, uV pairs).
// Returns count of MHz values written.
int dt_freq_table(const char *prop, uint32_t *mhz, int max);
#include <stddef.h>
// List pmgr property names starting with prefix as "name(len)"; returns count.
int dt_list_keys(const char *prefix, char *out, size_t outlen);
