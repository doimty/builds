#include "ioreport.h"
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

typedef CFMutableDictionaryRef (*f_copy_t)(CFStringRef, CFStringRef, uint64_t, uint64_t, uint64_t);
typedef void (*f_merge_t)(CFMutableDictionaryRef, CFMutableDictionaryRef, CFTypeRef);
typedef void *(*f_sub_t)(void *, CFMutableDictionaryRef, CFMutableDictionaryRef *, uint64_t, CFTypeRef);
typedef CFDictionaryRef (*f_samp_t)(void *, CFMutableDictionaryRef, CFTypeRef);
typedef CFDictionaryRef (*f_delta_t)(CFDictionaryRef, CFDictionaryRef, CFTypeRef);
typedef CFStringRef (*f_str_t)(CFDictionaryRef);
typedef int (*f_cnt_t)(CFDictionaryRef);
typedef CFStringRef (*f_stn_t)(CFDictionaryRef, int);
typedef int64_t (*f_res_t)(CFDictionaryRef, int);

static void cfstr(CFStringRef s, char *buf, size_t n)
{
    buf[0] = 0;
    if (s) CFStringGetCString(s, buf, (CFIndex)n, kCFStringEncodingUTF8);
}

void ior_sample(ior_result *r, int interval_ms)
{
    memset(r, 0, sizeof(*r));
    r->interval_ms = interval_ms;
    void *h = dlopen("/usr/lib/libIOReport.dylib", RTLD_NOW);
    if (!h) { snprintf(r->error, sizeof(r->error), "dlopen libIOReport: %s", dlerror()); return; }
    f_copy_t Copy = (f_copy_t)dlsym(h, "IOReportCopyChannelsInGroup");
    f_merge_t Merge = (f_merge_t)dlsym(h, "IOReportMergeChannels");
    f_sub_t Sub = (f_sub_t)dlsym(h, "IOReportCreateSubscription");
    f_samp_t Samp = (f_samp_t)dlsym(h, "IOReportCreateSamples");
    f_delta_t Delta = (f_delta_t)dlsym(h, "IOReportCreateSamplesDelta");
    f_str_t SubG = (f_str_t)dlsym(h, "IOReportChannelGetSubGroup");
    f_str_t Name = (f_str_t)dlsym(h, "IOReportChannelGetChannelName");
    f_cnt_t Cnt = (f_cnt_t)dlsym(h, "IOReportStateGetCount");
    f_stn_t StN = (f_stn_t)dlsym(h, "IOReportStateGetNameForIndex");
    f_res_t Res = (f_res_t)dlsym(h, "IOReportStateGetResidency");
    if (!Copy || !Sub || !Samp || !Delta || !SubG || !Name || !Cnt || !StN || !Res) {
        snprintf(r->error, sizeof(r->error), "libIOReport symbols missing"); return;
    }
    CFMutableDictionaryRef chans = Copy(CFSTR("CPU Stats"), CFSTR("CPU Core Performance States"), 0, 0, 0);
    CFMutableDictionaryRef cplx = Copy(CFSTR("CPU Stats"), CFSTR("CPU Complex Performance States"), 0, 0, 0);
    if (!chans && cplx) { chans = cplx; cplx = NULL; }
    if (chans && cplx && Merge) Merge(chans, cplx, NULL);
    if (!chans) { snprintf(r->error, sizeof(r->error), "no 'CPU Stats' channels"); return; }
    CFIndex nchan = 0;
    CFArrayRef ca = (CFArrayRef)CFDictionaryGetValue(chans, CFSTR("IOReportChannels"));
    if (ca && CFGetTypeID(ca) == CFArrayGetTypeID()) nchan = CFArrayGetCount(ca);
    CFMutableDictionaryRef subbed = NULL;
    void *sub = Sub(NULL, chans, &subbed, 0, NULL);
    if (!sub || !subbed) {
        // retry with the whole "CPU Stats" group
        CFMutableDictionaryRef all = Copy(CFSTR("CPU Stats"), NULL, 0, 0, 0);
        if (all) { subbed = NULL; sub = Sub(NULL, all, &subbed, 0, NULL); }
        if (!sub || !subbed) {
            snprintf(r->error, sizeof(r->error),
                     "IOReportCreateSubscription failed (channels=%ld, whole-group retry %s; entitlement/user-client denied?)",
                     (long)nchan, all ? "failed" : "unavailable");
            if (all) CFRelease(all);
            return;
        }
        CFRelease(chans); chans = all;
        if (cplx) { CFRelease(cplx); cplx = NULL; }
    }
    CFDictionaryRef a = Samp(sub, subbed, NULL);
    usleep((useconds_t)interval_ms * 1000);
    CFDictionaryRef b = Samp(sub, subbed, NULL);
    if (!a || !b) { snprintf(r->error, sizeof(r->error), "IOReportCreateSamples failed"); return; }
    CFDictionaryRef d = Delta(a, b, NULL);
    if (!d) { snprintf(r->error, sizeof(r->error), "IOReportCreateSamplesDelta failed"); return; }
    CFArrayRef arr = (CFArrayRef)CFDictionaryGetValue(d, CFSTR("IOReportChannels"));
    if (!arr || CFGetTypeID(arr) != CFArrayGetTypeID()) { snprintf(r->error, sizeof(r->error), "no IOReportChannels in delta"); return; }
    CFIndex n = CFArrayGetCount(arr);
    for (CFIndex i = 0; i < n && r->nch < IOR_MAX_CH; i++) {
        CFDictionaryRef ch = (CFDictionaryRef)CFArrayGetValueAtIndex(arr, i);
        ior_channel *c = &r->ch[r->nch];
        cfstr(SubG(ch), c->subgroup, sizeof(c->subgroup));
        cfstr(Name(ch), c->name, sizeof(c->name));
        int ns = Cnt(ch);
        if (ns <= 0) continue;
        if (ns > IOR_MAX_ST) ns = IOR_MAX_ST;
        c->nstates = ns;
        for (int s = 0; s < ns; s++) {
            cfstr(StN(ch, s), c->st_name[s], sizeof(c->st_name[s]));
            c->st_res[s] = Res(ch, s);
        }
        r->nch++;
    }
    r->ok = 1;
    CFRelease(d); CFRelease(a); CFRelease(b);
    CFRelease(subbed); CFRelease(chans);
    if (cplx) CFRelease(cplx);
    CFRelease((CFTypeRef)sub);
}

int dt_freq_table(const char *prop, uint32_t *mhz, int max)
{
    io_registry_entry_t e = IORegistryEntryFromPath(kIOMasterPortDefault, "IODeviceTree:/arm-io/pmgr");
    if (!e) return 0;
    CFStringRef key = CFStringCreateWithCString(NULL, prop, kCFStringEncodingUTF8);
    CFTypeRef v = IORegistryEntryCreateCFProperty(e, key, kCFAllocatorDefault, 0);
    CFRelease(key);
    IOObjectRelease(e);
    if (!v) return 0;
    int n = 0;
    if (CFGetTypeID(v) == CFDataGetTypeID()) {
        CFIndex len = CFDataGetLength((CFDataRef)v);
        const uint8_t *p = CFDataGetBytePtr((CFDataRef)v);
        for (CFIndex o = 0; o + 8 <= len && n < max; o += 8) {
            uint32_t f; memcpy(&f, p + o, 4);
            mhz[n++] = f / 1000000;
        }
    }
    CFRelease(v);
    return n;
}

int dt_list_keys(const char *prefix, char *out, size_t outlen)
{
    out[0] = 0;
    io_registry_entry_t e = IORegistryEntryFromPath(kIOMasterPortDefault, "IODeviceTree:/arm-io/pmgr");
    if (!e) { snprintf(out, outlen, "(no IODeviceTree:/arm-io/pmgr)"); return -1; }
    CFMutableDictionaryRef props = NULL;
    if (IORegistryEntryCreateCFProperties(e, &props, kCFAllocatorDefault, 0) != KERN_SUCCESS || !props) {
        IOObjectRelease(e); snprintf(out, outlen, "(pmgr properties unreadable)"); return -1;
    }
    CFIndex n = CFDictionaryGetCount(props);
    const void **keys = calloc((size_t)n, sizeof(void *)), **vals = calloc((size_t)n, sizeof(void *));
    CFDictionaryGetKeysAndValues(props, keys, vals);
    int cnt = 0; size_t used = 0;
    for (CFIndex i = 0; i < n; i++) {
        char k[96]; cfstr((CFStringRef)keys[i], k, sizeof(k));
        if (strncmp(k, prefix, strlen(prefix))) continue;
        long len = CFGetTypeID(vals[i]) == CFDataGetTypeID() ? (long)CFDataGetLength((CFDataRef)vals[i]) : -1;
        int w = snprintf(out + used, outlen - used, "%s%s(%ld)", cnt ? " " : "", k, len);
        if (w < 0 || (size_t)w >= outlen - used) break;
        used += (size_t)w; cnt++;
    }
    free(keys); free(vals); CFRelease(props); IOObjectRelease(e);
    if (!cnt) snprintf(out, outlen, "(no %s* keys)", prefix);
    return cnt;
}
