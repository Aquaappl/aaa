// Escapist — respring requests from apps (guest side). Theme managers and tweak settings ask iOS's
// FrontBoard to relaunch SpringBoard: -[FBSSystemService sendActions:withResult:] with an
// SBSRelaunchAction. That goes to iOS (not allowed, and not ours to restart), so nothing happened:
// LumenBoard's SpringBoard tweak does this after Apply, and its app stayed at "Applying theme —
// Respringing…" (build a1613fe16f72). The request goes to the
// kernel instead, as `sbreload` does (EKBuiltins: Escapist's SpringBoard restarts).
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <mach-o/dyld.h>
#include <sys/wait.h>
#include "EKGuest.h"

static void ek_respring_now(NSString *why)
{
    ek_log("respring: %s → Escapist's SpringBoard restarts", why.UTF8String);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/usr/bin/sbreload", ek_proc.jbroot);
        char *argv[] = { "sbreload", NULL };
        pid_t pid = 0;
        if (ek_task_spawn(&pid, path, argv, NULL, NULL, -1, -1, -1) == 0) {
            int st = 0;
            while (ek_task_wait(pid, &st, 0) < 0 && errno == EINTR) {}
        }
    });
}

static BOOL gHooked;

static void ek_respring_hook(void)
{
    Class svc = objc_lookUpClass("FBSSystemService");
    if (svc == Nil || gHooked) return;
    gHooked = YES;
    SEL sel = NSSelectorFromString(@"sendActions:withResult:");
    Method m = class_getInstanceMethod(svc, sel);
    if (m == NULL) return;
    IMP orig = method_getImplementation(m);
    id block = ^(id self_, NSSet *actions, id result) {
        NSMutableArray *names = [NSMutableArray array];
        BOOL relaunch = NO;
        for (id a in actions) {
            NSString *n = NSStringFromClass([a class]);
            [names addObject:n];
            if ([n containsString:@"Relaunch"] || [n containsString:@"RestartRenderServer"]) relaunch = YES;
        }
        if (relaunch) {
            ek_respring_now([NSString stringWithFormat:@"FBSSystemService sendActions: %@", [names componentsJoinedByString:@", "]]);
            if (result) ((void (^)(id))result)(nil);
            return;
        }
        ek_log("respring: FBSSystemService sendActions: %s (left to iOS)", [names componentsJoinedByString:@", "].UTF8String);
        ((void (*)(id, SEL, NSSet *, id))orig)(self_, sel, actions, result);
    };
    method_setImplementation(m, imp_implementationWithBlock(block));
}

static void ek_respring_image_added(const struct mach_header *mh, intptr_t slide)
{
    if (!gHooked && objc_lookUpClass("FBSSystemService")) ek_respring_hook();
}

void ek_respring_install(void)
{
    ek_respring_hook();
    _dyld_register_func_for_add_image(ek_respring_image_added);
}
