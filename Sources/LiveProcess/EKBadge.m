// Escapist — icon badges (guest side). An app sets its badge with
// -[UIApplication setApplicationIconBadgeNumber:] or -[UNUserNotificationCenter setBadgeCount:…];
// both would go to iOS's SpringBoard, which knows nothing of the guest. They go to the kernel instead
// (EK_OP_BADGE), which keeps them and hands them to Escapist's SpringBoard with the app list.
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach-o/dyld.h>
#include "EKGuest.h"

// The badge as last set or read: apps read applicationIconBadgeNumber often (some on every
// refresh), and each read was a call to the kernel.
static NSInteger gBadge = -1;

static void ek_badge_send(NSInteger value)
{
    if (value < 0) value = 0;
    gBadge = value;
    CFMutableDictionaryRef req = ek_dict_new();
    if (value > 0) {
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberNSIntegerType, &value);
        CFDictionarySetValue(req, CFSTR("value"), n);
        CFRelease(n);
    }
    int err = ek_call0(EK_OP_BADGE, req, NULL);
    CFRelease(req);
    static NSInteger last = -1;
    if (value != last) { last = value; ek_log("badge: %ld (%d)", (long)value, err); }
}

static NSInteger ek_badge_get(void)
{
    if (gBadge >= 0) return gBadge;
    CFMutableDictionaryRef req = ek_dict_new();
    CFDictionarySetValue(req, CFSTR("get"), kCFBooleanTrue);
    CFDictionaryRef r = NULL;
    NSInteger v = 0;
    if (ek_call0(EK_OP_BADGE, req, &r) == 0 && r) {
        id value = ((__bridge NSDictionary *)r)[@"value"];
        if ([value isKindOfClass:NSNumber.class]) v = [value integerValue];
    }
    if (r) CFRelease(r);
    CFRelease(req);
    gBadge = v;
    return v;
}

static BOOL gCenterHooked;

static void ek_badge_hook_center(void)
{
    Class center = objc_lookUpClass("UNUserNotificationCenter");
    if (center == Nil || gCenterHooked) return;
    gCenterHooked = YES;
    // iOS 16+: -setBadgeCount:withCompletionHandler:
    SEL sel = NSSelectorFromString(@"setBadgeCount:withCompletionHandler:");
    Method m = class_getInstanceMethod(center, sel);
    if (m) {
        id block = ^(id self_, NSInteger count, void (^done)(NSError *)) {
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                ek_badge_send(count);
                if (done) done(nil);
            });
        };
        class_replaceMethod(center, sel, imp_implementationWithBlock(block), method_getTypeEncoding(m));
    }
}

static void ek_badge_image_added(const struct mach_header *mh, intptr_t slide)
{
    if (!gCenterHooked && objc_lookUpClass("UNUserNotificationCenter")) ek_badge_hook_center();
}

void ek_badge_install(void)
{
    Class app = UIApplication.class;
    SEL set = @selector(setApplicationIconBadgeNumber:), get = @selector(applicationIconBadgeNumber);
    Method ms = class_getInstanceMethod(app, set), mg = class_getInstanceMethod(app, get);
    if (ms) {
        class_replaceMethod(app, set, imp_implementationWithBlock(^(id self_, NSInteger n) { ek_badge_send(n); }),
                            method_getTypeEncoding(ms));
    }
    if (mg) {
        class_replaceMethod(app, get, imp_implementationWithBlock(^NSInteger(id self_) { return ek_badge_get(); }),
                            method_getTypeEncoding(mg));
    }
    _dyld_register_func_for_add_image(ek_badge_image_added);
}
