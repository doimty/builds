#include "kread.h"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <roothide.h>

// Minimal libxpc prototypes (the iOS SDK ships no xpc headers).
typedef void *xpc_object_t;
extern uint64_t xpc_dictionary_get_uint64(xpc_object_t xdict, const char *key);
extern void xpc_release(xpc_object_t object);

kr_state g_kr;

typedef int (*fn_init_t)(void);
typedef int (*fn_kreadbuf_t)(uint64_t, void *, size_t);
typedef int (*fn_sysinfo_t)(xpc_object_t *);

static fn_kreadbuf_t p_kreadbuf;

#define MAX_WIN 8
static struct { uint64_t s, e; } g_win[MAX_WIN];
static int g_nwin;

void kr_allow(uint64_t start, uint64_t size)
{
    if (g_nwin < MAX_WIN) { g_win[g_nwin].s = start; g_win[g_nwin].e = start + size; g_nwin++; }
}

uint64_t kr_strip_pac(uint64_t p)
{
    if (!p) return 0;
    return p | 0xffffff8000000000ULL; // kernel pointers: restore the high bits
}

static void *try_open(const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (h) { strncpy(g_kr.lib_path, path, sizeof(g_kr.lib_path) - 1); }
    return h;
}

int kr_init(void)
{
    memset(&g_kr, 0, sizeof(g_kr));
    if (getuid() != 0) {
        snprintf(g_kr.error, sizeof(g_kr.error), "need real uid 0 (run with sudo); uid=%d", getuid());
        return -1;
    }
    void *h = NULL;
    const char *jp = jbroot("/basebin/libjailbreak.dylib");
    if (jp) h = try_open(jp);
    if (!h) h = try_open("/var/jb/basebin/libjailbreak.dylib");
    if (!h) {
        snprintf(g_kr.error, sizeof(g_kr.error), "dlopen libjailbreak failed: %s", dlerror());
        return -1;
    }
    fn_init_t p_init = (fn_init_t)dlsym(h, "jbclient_initialize_primitives");
    fn_sysinfo_t p_sys = (fn_sysinfo_t)dlsym(h, "jbclient_root_get_sysinfo");
    p_kreadbuf = (fn_kreadbuf_t)dlsym(h, "kreadbuf");
    if (!p_init || !p_kreadbuf || !p_sys) {
        snprintf(g_kr.error, sizeof(g_kr.error), "libjailbreak missing symbols (init=%p kreadbuf=%p sysinfo=%p)",
                 (void *)p_init, (void *)p_kreadbuf, (void *)p_sys);
        return -1;
    }
    int r = p_init();
    if (r != 0) {
        snprintf(g_kr.error, sizeof(g_kr.error), "jbclient_initialize_primitives() = %d", r);
        return -1;
    }
    xpc_object_t info = NULL;
    if (p_sys(&info) != 0 || !info) {
        snprintf(g_kr.error, sizeof(g_kr.error), "jbclient_root_get_sysinfo failed");
        return -1;
    }
    g_kr.slide = xpc_dictionary_get_uint64(info, "kernelConstant.slide");
    g_kr.static_base = xpc_dictionary_get_uint64(info, "kernelConstant.staticBase");
    g_kr.kernel_base = xpc_dictionary_get_uint64(info, "kernelConstant.base");
    xpc_release(info);
    if (g_kr.slide == 0 && g_kr.kernel_base == 0) {
        snprintf(g_kr.error, sizeof(g_kr.error), "sysinfo has no kernel slide");
        return -1;
    }
    g_kr.ready = true;
    return 0;
}

int kr_read(uint64_t addr, void *out, size_t len)
{
    memset(out, 0, len);
    if (!g_kr.ready || !p_kreadbuf) return -1;
    if (len == 0 || len > 0x10000) return -2;
    if (addr < 0xffffffe000000000ULL || addr + len < addr) return -3;
    bool ok = false;
    for (int i = 0; i < g_nwin; i++) {
        if (addr >= g_win[i].s && addr + len <= g_win[i].e) { ok = true; break; }
    }
    if (!ok) return -4;
    return p_kreadbuf(addr, out, len) == 0 ? 0 : -5;
}
