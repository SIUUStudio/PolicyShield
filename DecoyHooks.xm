#import <Foundation/Foundation.h>
#import <substrate.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <errno.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <stdatomic.h>
#import "PolicyManager.h"

// Hooks below are pure C: no Objective-C or allocation, so they cannot recurse.
static const char *const kDecoyPath = "/usr/libexec/corelliumd";
static const char *const kDecoyEnv = "CORELLIUM_ENV";

static atomic_bool gDecoysActive;

static int (*orig_stat)(const char *, struct stat *);
static int (*orig_lstat)(const char *, struct stat *);
static int (*orig_access)(const char *, int);
static char *(*orig_getenv)(const char *);
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);

static int PSFakeStat(struct stat *buf) {
    if (!buf) { errno = EFAULT; return -1; }
    memset(buf, 0, sizeof(*buf));
    buf->st_mode = S_IFREG | 0755;
    buf->st_nlink = 1;
    buf->st_size = 4096;
    return 0;
}

static int hook_stat(const char *path, struct stat *buf) {
    if (atomic_load(&gDecoysActive) && path && strcmp(path, kDecoyPath) == 0) return PSFakeStat(buf);
    return orig_stat(path, buf);
}

static int hook_lstat(const char *path, struct stat *buf) {
    if (atomic_load(&gDecoysActive) && path && strcmp(path, kDecoyPath) == 0) return PSFakeStat(buf);
    return orig_lstat(path, buf);
}

static int hook_access(const char *path, int mode) {
    if (atomic_load(&gDecoysActive) && path && strcmp(path, kDecoyPath) == 0 && !(mode & W_OK)) return 0;
    return orig_access(path, mode);
}

static char *hook_getenv(const char *name) {
    static char value[] = "1";
    if (atomic_load(&gDecoysActive) && name && strcmp(name, kDecoyEnv) == 0) return value;
    return orig_getenv(name);
}

static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    // Read-only queries for the "running under a hypervisor" flag report 1.
    if (atomic_load(&gDecoysActive) && name && !newp && oldlenp && strcmp(name, "kern.hv_vmm_present") == 0) {
        if (oldp && *oldlenp < sizeof(int)) { errno = ENOMEM; return -1; }
        if (oldp) { int yes = 1; memcpy(oldp, &yes, sizeof(yes)); }
        *oldlenp = sizeof(int);
        return 0;
    }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

// Hooks are installed only once decoys are first enabled, then gated by the flag.
static void PSUpdateDecoys(void) {
    BOOL active = PSPolicy.current.decoys;
    atomic_store(&gDecoysActive, active);
    if (!active) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        MSHookFunction((void *)stat, (void *)hook_stat, (void **)&orig_stat);
        MSHookFunction((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
        MSHookFunction((void *)access, (void *)hook_access, (void **)&orig_access);
        MSHookFunction((void *)getenv, (void *)hook_getenv, (void **)&orig_getenv);
        MSHookFunction((void *)sysctlbyname, (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname);
    });
}

%ctor {
    @autoreleasepool {
        // Untrusted-content processes only; never Safari, Mail or daemons.
        if (![NSProcessInfo.processInfo.processName hasPrefix:@"com.apple.WebKit.WebContent"]) return;
        [PSPolicy start];
        [NSNotificationCenter.defaultCenter addObserverForName:PSPolicyDidChangeNotification object:nil
                                                         queue:nil
                                                    usingBlock:^(NSNotification *note) { PSUpdateDecoys(); }];
        PSUpdateDecoys();
    }
}
