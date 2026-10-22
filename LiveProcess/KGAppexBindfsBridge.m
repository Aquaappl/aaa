//
//  KGAppexBindfsBridge.m
//  LiveProcess
//
//  KGExecBridge/KGAPTMethods were written against the host's bindfs symbol names. The
//  extension uses KGAppexBindfs; expose the same two entry points so the unchanged bridge
//  source can be linked here.
//
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import "KGAppexBindfs.h"

const char *KGBindfsRoot(void) {
    return KGAppexBindfsRoot();
}

const char *KGBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate) {
    return KGAppexBindfsMapPath(path, buf, n, forceCreate);
}

// KGExecBridge calls this after dlopen'ing KGTools. The extension's libc hooks are already
// installed and litehook's add-image callback handles newly loaded images; nothing extra is
// needed here.
void KGBindfsRebindCGuests(void) {
    KGAppexBindfsRebind();
}

void KGBindfsRebindCNow(void) {
    KGAppexBindfsRebind();
}

// Host main.m provides trampolines for the guest-exit unwind. In the appex there is no
// in-process guest UI loop to unwind into: a guest exit should terminate the extension.
int KGGuestUIHandleExit(int code) {
    (void)code;
    return 0;
}

// Used only by KGExecBridge's spawn probe.
void *KGSym(const char *name) {
    return dlsym(RTLD_NEXT, name);
}
