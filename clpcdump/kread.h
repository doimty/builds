// clpcdump - read-only kernel read abstraction.
// Backend: roothide Dopamine libjailbreak (jbroot:/basebin/libjailbreak.dylib),
// loaded with dlopen at runtime. Only read functions are resolved; no write
// symbol is ever looked up, so this binary cannot write kernel memory.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef struct {
    bool     ready;
    uint64_t slide;        // kernelConstant.slide from jbserver sysinfo
    uint64_t static_base;  // kernelConstant.staticBase (0 if not reported)
    uint64_t kernel_base;  // kernelConstant.base (runtime)
    char     lib_path[512];
    char     error[256];
} kr_state;

extern kr_state g_kr;

// Load libjailbreak, call jbclient_initialize_primitives(), fetch slide.
// Requires real uid 0 (libjailbreak checks getuid()).
int kr_init(void);

// Register an allowed kernel VA window. Every read is checked against the
// windows before it is issued. Returns 0 on success.
void kr_allow(uint64_t start, uint64_t size);

// Safe read: validates [addr, addr+len) lies in an allowed window and in the
// kernel half of the address space, then calls libjailbreak kreadbuf, which on
// Dopamine userland translates VA->PA by walking the kernel page tables and
// reads physical memory (an unmapped VA returns an error instead of faulting).
int kr_read(uint64_t addr, void *out, size_t len);

uint64_t kr_strip_pac(uint64_t p);
