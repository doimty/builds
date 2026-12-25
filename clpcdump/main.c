// clpcdump - READ-ONLY AppleCLPC (AppleT8110CLPC) state dumper
// Target: iPhone14,3 (D64AP, A15/T8110), iOS 15.1.1 (19B81), roothide Dopamine.
// Never writes kernel memory: only libjailbreak's kreadbuf is resolved.
//
// Static layout (19B81 kernelcache, static analysis only, runtime = VA + kslide):
//   G   = 0xfffffff009db2680  AppleT8110CLPC global object (__DATA bss)
//   G+0x2c                     u32 flags (bit0 = CLPC active, checked before every update)
//   G+0x68                     pointer (object whose vtable+0xf8 is called; guess: AppleCLPC instance)
//   G+0xbf8 + cpu*4            u32 cluster id of each cpu
//   G+0xc40 + cl*0x90          u64 core bitmap of cluster cl (15.2 popcounts it for the slot-0 count)
//     +0x08..+0x30 5 x f64, +0x30 f64 (85.0 on device), +0x38 4 x u64 cumulative core masks,
//     +0x5c 4 x u32 table A, +0x70 4 x u32 table B (E: 720/1330/1940/2550, P: 4520/6510.. on device;
//     unit unknown, guess per-active-core-count power/limit; A vs B guess current vs default)
//   G+0x1778 + i*3             u16 + u8 "floor" table entries (15.2 reset sites store entry data)
//   OBJ = G+0x2400             first arg of update path 0x844e5c (caller 0x8519a8: add x0,G,#0x2400)
//   OBJ + cpu*0x100 + 0x70     u32 per-cpu field
//   OBJ + cpu*0x100 + 0x75     u8 current requested perf state of cpu (swpb in 0x84594c)
//   OBJ + cl*0x100 + 0x600 + s u8 refcount: number of cpus of cluster cl in state s
//   OBJ + cl*0x100 + 0x610 + s*8  u64 timestamp when state s count last dropped to 0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include "kread.h"
#include "ioreport.h"

#define CLPCDUMP_VERSION "0.1.1"

#define STATIC_KBASE   0xfffffff007004000ULL
#define STATIC_KSIZE   0x02e00000ULL           // up to end of CLPC __DATA (0xfffffff009e0c000) and beyond
#define G_VA           0xfffffff009db2680ULL
#define DATA_SEG_VA    0xfffffff009cc0000ULL
#define DATA_SEG_SIZE  0x14c000ULL
#define OBJ_OFF        0x2400
#define CALLEE_VA      0xfffffff00984594cULL
#define CALLER_VA      0xfffffff0098519f8ULL

static const uint8_t SIG_CALLEE[32] = {
    0x7f,0x23,0x03,0xd5, 0xf8,0x5f,0xbc,0xa9, 0xf6,0x57,0x01,0xa9, 0xf4,0x4f,0x02,0xa9,
    0xfd,0x7b,0x03,0xa9, 0xfd,0xc3,0x00,0x91, 0xf4,0x03,0x01,0xaa, 0xe1,0x03,0x03,0x2a };
static const uint8_t SIG_CALLER[12] = {   // mov w9,#0x2400 ; add x0,x8,x9 ; bl 0x844e5c
    0x09,0x80,0x84,0x52, 0x00,0x01,0x09,0x8b, 0x17,0xcd,0xff,0x97 };

#define MAX_CPU 6
#define MAX_CL  3
#define NSTATE  16

typedef struct {
    // environment
    char osversion[32], machine[32], model[32], kver[256];
    int ncpu;
    // kernel
    int k_ok; char k_err[256];
    uint64_t slide, static_base, kernel_base;
    int sig_callee, sig_caller, magic_ok;
    uint32_t g_flags; uint64_t g_ptr68;
    uint8_t floor_raw[8 * 3];
    uint32_t cpu_cluster[MAX_CPU];
    uint32_t cpu_f70[MAX_CPU];
    uint8_t cpu_state[MAX_CPU];
    int ncl;
    uint64_t cl_bitmap[MAX_CL];
    uint8_t cl_blk[MAX_CL][0x90];
    uint8_t cl_ref[MAX_CL][NSTATE];
    uint64_t cl_ts[MAX_CL][NSTATE];
    int read_errors;
    uint8_t raw_g[0x200]; uint8_t raw_obj[0x800];
    int have_raw;
    uint8_t objdump[0x1000]; int objdump_len;
    // userland
    ior_result ior;
    uint32_t fe[24], fp[24]; int nfe, nfp;
    char dtkeys[512];
} snap_t;

static int opt_json, opt_raw, opt_force, opt_nokernel, opt_objdump, opt_ms = 1000;
static int opt_watch;
static const char *opt_log = "/var/mobile/clpcdump.log";
static volatile sig_atomic_t g_stop;

static void on_sig(int s) { (void)s; g_stop = 1; }

static void sysctl_str(const char *n, char *buf, size_t len)
{
    size_t l = len; buf[0] = 0;
    if (sysctlbyname(n, buf, &l, NULL, 0) != 0) buf[0] = 0; else buf[len - 1] = 0;
}

static int rd(snap_t *s, uint64_t staticva, void *out, size_t len)
{
    int r = kr_read(staticva + s->slide, out, len);
    if (r) s->read_errors++;
    return r;
}

static int popcount64(uint64_t v) { int c = 0; while (v) { c += v & 1; v >>= 1; } return c; }

static void take_kernel(snap_t *s)
{
    s->slide = g_kr.slide; s->static_base = g_kr.static_base; s->kernel_base = g_kr.kernel_base;
    uint32_t magic = 0;
    rd(s, STATIC_KBASE, &magic, 4);
    s->magic_ok = (magic == 0xfeedfacf);
    uint8_t buf[32];
    s->sig_callee = rd(s, CALLEE_VA, buf, 32) == 0 && memcmp(buf, SIG_CALLEE, 32) == 0;
    s->sig_caller = rd(s, CALLER_VA, buf, 12) == 0 && memcmp(buf, SIG_CALLER, 12) == 0;
    if (!(s->magic_ok && s->sig_callee && s->sig_caller) && !opt_force) {
        snprintf(s->k_err, sizeof(s->k_err),
                 "kernel signature mismatch (magic=%d callee=%d caller=%d): offsets do not match this kernel; refusing (use --force)",
                 s->magic_ok, s->sig_callee, s->sig_caller);
        return;
    }
    rd(s, G_VA + 0x2c, &s->g_flags, 4);
    rd(s, G_VA + 0x68, &s->g_ptr68, 8);
    rd(s, G_VA + 0x1778, s->floor_raw, sizeof(s->floor_raw));
    int ncpu = s->ncpu > 0 && s->ncpu <= MAX_CPU ? s->ncpu : MAX_CPU;
    int maxcl = 1;
    for (int c = 0; c < ncpu; c++) {
        rd(s, G_VA + 0xbf8 + c * 4, &s->cpu_cluster[c], 4);
        uint64_t slot = G_VA + OBJ_OFF + (uint64_t)c * 0x100;
        rd(s, slot + 0x70, &s->cpu_f70[c], 4);
        rd(s, slot + 0x75, &s->cpu_state[c], 1);
        if (s->cpu_cluster[c] < MAX_CL && (int)s->cpu_cluster[c] + 1 > maxcl) maxcl = s->cpu_cluster[c] + 1;
    }
    s->ncl = maxcl < 2 ? 2 : maxcl;
    for (int cl = 0; cl < s->ncl; cl++) {
        rd(s, G_VA + 0xc40 + (uint64_t)cl * 0x90, s->cl_blk[cl], sizeof(s->cl_blk[cl]));
        memcpy(&s->cl_bitmap[cl], s->cl_blk[cl], 8);
        uint64_t b = G_VA + OBJ_OFF + (uint64_t)cl * 0x100;
        rd(s, b + 0x600, s->cl_ref[cl], NSTATE);
        rd(s, b + 0x610, s->cl_ts[cl], sizeof(s->cl_ts[cl]));
    }
    if (opt_raw) {
        rd(s, G_VA + 0xbd0, s->raw_g, sizeof(s->raw_g));
        rd(s, G_VA + OBJ_OFF, s->raw_obj, sizeof(s->raw_obj));
        s->have_raw = 1;
    }
    if (opt_objdump > 0 && s->g_ptr68) {
        uint64_t p = kr_strip_pac(s->g_ptr68);
        int n = opt_objdump > (int)sizeof(s->objdump) ? (int)sizeof(s->objdump) : opt_objdump;
        if (kr_read(p, s->objdump, n) == 0) s->objdump_len = n; else s->read_errors++;
    }
    s->k_ok = 1;
}

static void take(snap_t *s, bool kernel)
{
    memset(s, 0, sizeof(*s));
    sysctl_str("kern.osversion", s->osversion, sizeof(s->osversion));
    sysctl_str("hw.machine", s->machine, sizeof(s->machine));
    sysctl_str("hw.model", s->model, sizeof(s->model));
    sysctl_str("kern.version", s->kver, sizeof(s->kver));
    size_t l = sizeof(s->ncpu); sysctlbyname("hw.ncpu", &s->ncpu, &l, NULL, 0);
    s->nfe = dt_freq_table("voltage-states1-sram", s->fe, 24);
    s->nfp = dt_freq_table("voltage-states5-sram", s->fp, 24);
    if (!s->nfe || !s->nfp) dt_list_keys("voltage-states", s->dtkeys, sizeof(s->dtkeys));
    if (kernel) {
        if (!g_kr.ready) snprintf(s->k_err, sizeof(s->k_err), "%s", g_kr.error);
        else take_kernel(s);
    } else {
        snprintf(s->k_err, sizeof(s->k_err), "skipped (--no-kernel)");
    }
    ior_sample(&s->ior, opt_ms);
}

// ---------- text output ----------
static void hexdump(FILE *f, uint64_t base, const uint8_t *p, int n)
{
    for (int i = 0; i < n; i += 16) {
        fprintf(f, "    %016llx  ", (unsigned long long)(base + i));
        for (int j = 0; j < 16 && i + j < n; j++) fprintf(f, "%02x%s", p[i + j], j == 7 ? "  " : " ");
        fprintf(f, "\n");
    }
}

static bool is_idle_state(const char *n)
{
    return !strcmp(n, "IDLE") || !strcmp(n, "DOWN") || !strcmp(n, "OFF");
}

static void print_ior(FILE *f, snap_t *s)
{
    fprintf(f, "== IOReport CPU residency over %d ms ==\n", s->ior.interval_ms);
    if (!s->ior.ok) { fprintf(f, "  unavailable: %s\n", s->ior.error); return; }
    for (int i = 0; i < s->ior.nch; i++) {
        ior_channel *c = &s->ior.ch[i];
        int64_t tot = 0, act = 0;
        for (int k = 0; k < c->nstates; k++) { tot += c->st_res[k]; if (!is_idle_state(c->st_name[k])) act += c->st_res[k]; }
        bool isP = c->name[0] == 'P';
        uint32_t *ft = isP ? s->fp : s->fe; int nft = isP ? s->nfp : s->nfe;
        fprintf(f, "  %-10s [%s] active %.1f%%:", c->name,
                strstr(c->subgroup, "Complex") ? "complex" : "core", tot ? 100.0 * act / tot : 0.0);
        int ai = 0;
        for (int k = 0; k < c->nstates; k++) {
            bool idle = is_idle_state(c->st_name[k]);
            if (c->st_res[k] > 0 && tot) {
                fprintf(f, " %s", c->st_name[k]);
                if (!idle && ai < nft) fprintf(f, "(~%uMHz)", ft[ai]);
                fprintf(f, "=%.1f%%", 100.0 * c->st_res[k] / tot);
            }
            if (!idle) ai++;
        }
        fprintf(f, "\n");
    }
    if (s->nfe || s->nfp) {
        fprintf(f, "  DVFS table (IODeviceTree pmgr, MHz) E:");
        for (int i = 0; i < s->nfe; i++) fprintf(f, " %u", s->fe[i]);
        fprintf(f, " | P:");
        for (int i = 0; i < s->nfp; i++) fprintf(f, " %u", s->fp[i]);
        fprintf(f, "\n  (state->MHz mapping = n-th non-idle state -> n-th table entry; a guess)\n");
    }
    if (s->dtkeys[0]) fprintf(f, "  pmgr DT voltage-states keys: %s\n", s->dtkeys);
}

static void print_perflevels(FILE *f)
{
    fprintf(f, "== hw.perflevel* ==\n");
    int nl = 0; size_t l = sizeof(nl);
    if (sysctlbyname("hw.nperflevels", &nl, &l, NULL, 0) != 0) { fprintf(f, "  hw.nperflevels not available\n"); return; }
    fprintf(f, "  hw.nperflevels = %d\n", nl);
    const char *keys[] = { "physicalcpu", "physicalcpu_max", "logicalcpu", "logicalcpu_max", "l2cachesize", "cpusperl2", "l1icachesize", "l1dcachesize" };
    for (int i = 0; i < nl && i < 4; i++) {
        char n[64], name[32] = "";
        snprintf(n, sizeof(n), "hw.perflevel%d.name", i); sysctl_str(n, name, sizeof(name));
        fprintf(f, "  perflevel%d %s:", i, name);
        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
            int64_t v = 0; size_t vl = sizeof(v);
            snprintf(n, sizeof(n), "hw.perflevel%d.%s", i, keys[k]);
            if (sysctlbyname(n, &v, &vl, NULL, 0) == 0) {
                if (vl == 4) v = (int32_t)v;
                fprintf(f, " %s=%lld", keys[k], (long long)v);
            }
        }
        fprintf(f, "\n");
    }
}

static void blk_tables(const uint8_t *b, uint32_t A[4], uint32_t B[4])
{
    memcpy(A, b + 0x5c, 16); memcpy(B, b + 0x70, 16);
}

static void print_blk(FILE *f, int cl, const uint8_t *b)
{
    double d[6]; uint64_t m[4]; uint32_t A[4], B[4];
    memcpy(d, b + 0x08, sizeof(d)); memcpy(m, b + 0x38, sizeof(m)); blk_tables(b, A, B);
    fprintf(f, "    params(G+0xc40+cl*0x90): f64[0..4]=%.4f %.4f %.4f %.4f %.4f  f64@+0x30=%.1f\n",
            d[0], d[1], d[2], d[3], d[4], d[5]);
    fprintf(f, "      core masks@+0x38: 0x%llx 0x%llx 0x%llx 0x%llx\n",
            (unsigned long long)m[0], (unsigned long long)m[1], (unsigned long long)m[2], (unsigned long long)m[3]);
    bool diff = memcmp(A, B, 16) != 0;
    fprintf(f, "      table A@+0x5c: %u %u %u %u | table B@+0x70: %u %u %u %u  => %s (unit unknown)\n",
            A[0], A[1], A[2], A[3], B[0], B[1], B[2], B[3], diff ? "A!=B (limit applied?)" : "A==B");
}

static void print_text(FILE *f, snap_t *s)
{
    time_t t = time(NULL); char ts[32]; strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %z", localtime(&t));
    fprintf(f, "==== clpcdump %s  %s ====\n", CLPCDUMP_VERSION, ts);
    fprintf(f, "device %s (%s)  iOS build %s  ncpu %d\n", s->machine, s->model, s->osversion, s->ncpu);
    fprintf(f, "kernel %s\n", s->kver);
    if (!s->k_ok) {
        fprintf(f, "== kernel CLPC state ==\n  unavailable: %s\n", s->k_err);
    } else {
        fprintf(f, "== kernel CLPC state (READ-ONLY) ==\n");
        fprintf(f, "  kslide 0x%llx  kbase 0x%llx  staticBase(jb) 0x%llx\n",
                (unsigned long long)s->slide, (unsigned long long)s->kernel_base, (unsigned long long)s->static_base);
        fprintf(f, "  check: macho_magic=%s callee_sig=%s caller_sig=%s read_errors=%d\n",
                s->magic_ok ? "ok" : "BAD", s->sig_callee ? "ok" : "BAD", s->sig_caller ? "ok" : "BAD", s->read_errors);
        fprintf(f, "  G=0x%llx (static 0x%llx)  OBJ=G+0x%x\n",
                (unsigned long long)(G_VA + s->slide), (unsigned long long)G_VA, OBJ_OFF);
        fprintf(f, "  G+0x2c flags=0x%08x (bit0 active=%u)  G+0x68 ptr=0x%016llx\n",
                s->g_flags, s->g_flags & 1, (unsigned long long)s->g_ptr68);
        fprintf(f, "  floor table G+0x1778 (u16,u8) x8:");
        for (int i = 0; i < 8; i++) {
            uint16_t a = (uint16_t)(s->floor_raw[i * 3] | (s->floor_raw[i * 3 + 1] << 8));
            fprintf(f, " [%d]0x%04x/0x%02x", i, a, s->floor_raw[i * 3 + 2]);
        }
        fprintf(f, "\n  per-cpu: cpu cluster state(+0x75) f70(+0x70)\n");
        int ncpu = s->ncpu > 0 && s->ncpu <= MAX_CPU ? s->ncpu : MAX_CPU;
        for (int c = 0; c < ncpu; c++)
            fprintf(f, "    cpu%d  cl=%u  state=%u  f70=0x%08x\n", c, s->cpu_cluster[c], s->cpu_state[c], s->cpu_f70[c]);
        for (int cl = 0; cl < s->ncl; cl++) {
            int expect[NSTATE] = {0}; int ncores = 0;
            for (int c = 0; c < ncpu; c++)
                if ((int)s->cpu_cluster[c] == cl) { ncores++; if (s->cpu_state[c] < NSTATE) expect[s->cpu_state[c]]++; }
            int sum = 0, under = 0, mism = 0;
            for (int k = 0; k < NSTATE; k++) {
                sum += s->cl_ref[cl][k];
                if (s->cl_ref[cl][k] >= 0xf0) under++;
                if (s->cl_ref[cl][k] != expect[k]) mism++;
            }
            fprintf(f, "  cluster %d: bitmap(G+0xc40+cl*0x90)=0x%llx popcnt=%d  cpus-mapped=%d\n",
                    cl, (unsigned long long)s->cl_bitmap[cl], popcount64(s->cl_bitmap[cl]), ncores);
            fprintf(f, "    refcount[0..15] (OBJ+cl*0x100+0x600):");
            for (int k = 0; k < NSTATE; k++) fprintf(f, " %02x", s->cl_ref[cl][k]);
            fprintf(f, "\n    expected from cpu states        :");
            for (int k = 0; k < NSTATE; k++) fprintf(f, " %02x", expect[k]);
            fprintf(f, "\n    sum=%d (u8 sum %d) vs cores %d  underflow-slots(>=0xf0)=%d  mismatching-slots=%d  => %s\n",
                    sum, sum & 0xff, ncores, under, mism,
                    under ? "UNDERFLOW (leak suspected)" : (mism || (sum & 0xff) != ncores) ? "MISMATCH" : "consistent");
            print_blk(f, cl, s->cl_blk[cl]);
            fprintf(f, "    timestamps (OBJ+cl*0x100+0x610+s*8):");
            for (int k = 0; k < NSTATE; k++) if (s->cl_ts[cl][k]) fprintf(f, " [%d]%llu", k, (unsigned long long)s->cl_ts[cl][k]);
            fprintf(f, "\n");
        }
        if (s->have_raw) {
            fprintf(f, "  raw G+0xbd0..+0xdd0:\n"); hexdump(f, G_VA + 0xbd0, s->raw_g, sizeof(s->raw_g));
            fprintf(f, "  raw OBJ+0x000..+0x800:\n"); hexdump(f, G_VA + OBJ_OFF, s->raw_obj, sizeof(s->raw_obj));
        }
        if (s->objdump_len) {
            fprintf(f, "  hexdump *(G+0x68) (runtime addresses):\n");
            hexdump(f, kr_strip_pac(s->g_ptr68), s->objdump, s->objdump_len);
        }
    }
    print_ior(f, s);
    print_perflevels(f);
    fprintf(f, "\n");
    fflush(f);
}

// ---------- JSON output ----------
static void jstr(FILE *f, const char *k, const char *v, bool comma)
{
    fprintf(f, "\"%s\":\"", k);
    for (const char *p = v; *p; p++) {
        if (*p == '"' || *p == '\\') fputc('\\', f);
        if ((unsigned char)*p < 0x20) { fputc(' ', f); continue; }
        fputc(*p, f);
    }
    fprintf(f, "\"%s", comma ? "," : "");
}

static void jhex(FILE *f, const char *k, const uint8_t *p, int n, bool comma)
{
    fprintf(f, "\"%s\":\"", k);
    for (int i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
    fprintf(f, "\"%s", comma ? "," : "");
}

static void print_json(FILE *f, snap_t *s)
{
    fprintf(f, "{\"version\":\"%s\",\"time\":%ld,", CLPCDUMP_VERSION, (long)time(NULL));
    jstr(f, "machine", s->machine, true); jstr(f, "model", s->model, true);
    jstr(f, "osversion", s->osversion, true); jstr(f, "kernel_version", s->kver, true);
    fprintf(f, "\"ncpu\":%d,\"kernel\":{\"ok\":%s,", s->ncpu, s->k_ok ? "true" : "false");
    jstr(f, "error", s->k_err, true);
    if (s->k_ok) {
        fprintf(f, "\"slide\":\"0x%llx\",\"kbase\":\"0x%llx\",\"magic_ok\":%d,\"sig_callee\":%d,\"sig_caller\":%d,\"read_errors\":%d,",
                (unsigned long long)s->slide, (unsigned long long)s->kernel_base, s->magic_ok, s->sig_callee, s->sig_caller, s->read_errors);
        fprintf(f, "\"g_flags\":%u,\"g_ptr68\":\"0x%llx\",", s->g_flags, (unsigned long long)s->g_ptr68);
        jhex(f, "floor_raw", s->floor_raw, sizeof(s->floor_raw), true);
        int ncpu = s->ncpu > 0 && s->ncpu <= MAX_CPU ? s->ncpu : MAX_CPU;
        fprintf(f, "\"cpus\":[");
        for (int c = 0; c < ncpu; c++)
            fprintf(f, "%s{\"cpu\":%d,\"cluster\":%u,\"state\":%u,\"f70\":%u}", c ? "," : "", c, s->cpu_cluster[c], s->cpu_state[c], s->cpu_f70[c]);
        fprintf(f, "],\"clusters\":[");
        for (int cl = 0; cl < s->ncl; cl++) {
            fprintf(f, "%s{\"cluster\":%d,\"bitmap\":\"0x%llx\",\"refcount\":[", cl ? "," : "", cl, (unsigned long long)s->cl_bitmap[cl]);
            for (int k = 0; k < NSTATE; k++) fprintf(f, "%s%u", k ? "," : "", s->cl_ref[cl][k]);
            { uint32_t A[4], B[4]; blk_tables(s->cl_blk[cl], A, B);
              fprintf(f, "],\"table_a\":[%u,%u,%u,%u],\"table_b\":[%u,%u,%u,%u", A[0], A[1], A[2], A[3], B[0], B[1], B[2], B[3]); }
            fprintf(f, "],\"timestamps\":[");
            for (int k = 0; k < NSTATE; k++) fprintf(f, "%s%llu", k ? "," : "", (unsigned long long)s->cl_ts[cl][k]);
            fprintf(f, "]}");
        }
        fprintf(f, "],");
        if (s->have_raw) { jhex(f, "raw_g_bd0", s->raw_g, sizeof(s->raw_g), true); jhex(f, "raw_obj", s->raw_obj, sizeof(s->raw_obj), true); }
        if (s->objdump_len) jhex(f, "objdump_ptr68", s->objdump, s->objdump_len, true);
    }
    fprintf(f, "\"_\":0},\"ioreport\":{\"ok\":%s,\"interval_ms\":%d,", s->ior.ok ? "true" : "false", s->ior.interval_ms);
    jstr(f, "error", s->ior.error, true);
    fprintf(f, "\"channels\":[");
    for (int i = 0; i < s->ior.nch; i++) {
        ior_channel *c = &s->ior.ch[i];
        fprintf(f, "%s{", i ? "," : ""); jstr(f, "subgroup", c->subgroup, true); jstr(f, "name", c->name, true);
        fprintf(f, "\"states\":[");
        for (int k = 0; k < c->nstates; k++) {
            fprintf(f, "%s{", k ? "," : ""); jstr(f, "n", c->st_name[k], true);
            fprintf(f, "\"res\":%lld}", (long long)c->st_res[k]);
        }
        fprintf(f, "]}");
    }
    fprintf(f, "]},");
    jstr(f, "dt_voltage_keys", s->dtkeys, true);
    fprintf(f, "\"dvfs_mhz\":{\"e\":[");
    for (int i = 0; i < s->nfe; i++) fprintf(f, "%s%u", i ? "," : "", s->fe[i]);
    fprintf(f, "],\"p\":[");
    for (int i = 0; i < s->nfp; i++) fprintf(f, "%s%u", i ? "," : "", s->fp[i]);
    fprintf(f, "]}}\n");
    fflush(f);
}

static void usage(void)
{
    printf("clpcdump %s - READ-ONLY AppleCLPC state dump (iPhone14,3 / iOS 15.1.1 19B81)\n"
           "usage: sudo clpcdump [--json] [--raw] [--objdump N] [--ms N] [--watch SEC] [--log PATH] [--force] [--no-kernel]\n"
           "  --json        one JSON object per sample\n"
           "  --raw         also hexdump G+0xbd0..+0xdd0 and OBJ(G+0x2400)+0..+0x800\n"
           "  --objdump N   hexdump first N bytes (<=4096) of the object pointed to by G+0x68\n"
           "  --ms N        IOReport sampling window in ms (default 1000)\n"
           "  --watch SEC   repeat every SEC seconds, append to log (default /var/mobile/clpcdump.log)\n"
           "  --force       skip device/build/signature checks (DANGEROUS on other kernels)\n"
           "  --no-kernel   only IOReport + sysctl (no root needed)\n", CLPCDUMP_VERSION);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--json")) opt_json = 1;
        else if (!strcmp(a, "--raw")) opt_raw = 1;
        else if (!strcmp(a, "--force")) opt_force = 1;
        else if (!strcmp(a, "--no-kernel")) opt_nokernel = 1;
        else if (!strcmp(a, "--objdump") && i + 1 < argc) opt_objdump = atoi(argv[++i]);
        else if (!strcmp(a, "--ms") && i + 1 < argc) opt_ms = atoi(argv[++i]);
        else if (!strcmp(a, "--watch") && i + 1 < argc) opt_watch = atoi(argv[++i]);
        else if (!strcmp(a, "--log") && i + 1 < argc) opt_log = argv[++i];
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        else if (!strcmp(a, "--version")) { printf("%s\n", CLPCDUMP_VERSION); return 0; }
        else { usage(); return 2; }
    }
    if (opt_ms < 100) opt_ms = 100;
    if (opt_ms > 10000) opt_ms = 10000;

    char osv[32], mach[32];
    sysctl_str("kern.osversion", osv, sizeof(osv));
    sysctl_str("hw.machine", mach, sizeof(mach));
    bool kernel = !opt_nokernel;
    if (kernel && !opt_force && (strcmp(osv, "19B81") || strcmp(mach, "iPhone14,3"))) {
        fprintf(stderr, "refusing: built for iPhone14,3 / 19B81, this is %s / %s (use --force or --no-kernel)\n", mach, osv);
        return 3;
    }
    if (kernel) {
        if (kr_init() == 0) {
            // Allowed read windows (runtime): kernelcache static image + CLPC __DATA, and kernel heap for --objdump.
            kr_allow(STATIC_KBASE + g_kr.slide, STATIC_KSIZE);
            kr_allow(DATA_SEG_VA + g_kr.slide, DATA_SEG_SIZE);
            if (opt_objdump > 0) kr_allow(0xffffffe000000000ULL, 0x0000000ff0000000ULL);
            if (g_kr.static_base && g_kr.static_base != STATIC_KBASE && !opt_force) {
                fprintf(stderr, "refusing: jailbreak reports staticBase 0x%llx, expected 0x%llx\n",
                        (unsigned long long)g_kr.static_base, (unsigned long long)STATIC_KBASE);
                return 4;
            }
        } else {
            fprintf(stderr, "kernel read unavailable: %s\n", g_kr.error);
        }
    }

    snap_t *s = calloc(1, sizeof(snap_t));
    if (!s) return 1;
    if (!opt_watch) {
        take(s, kernel);
        if (opt_json) print_json(stdout, s); else print_text(stdout, s);
        return s->k_ok || !kernel ? 0 : 1;
    }
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    FILE *lf = fopen(opt_log, "a");
    if (!lf) { perror(opt_log); return 1; }
    chown(opt_log, 501, 501);
    fprintf(stderr, "watching every %d s, logging to %s (Ctrl-C to stop)\n", opt_watch, opt_log);
    while (!g_stop) {
        take(s, kernel);
        if (opt_json) { print_json(stdout, s); print_json(lf, s); }
        else { print_text(stdout, s); print_text(lf, s); }
        for (int i = 0; i < opt_watch * 10 && !g_stop; i++) usleep(100000);
    }
    fclose(lf);
    return 0;
}
