// Small helpers, opening apps, and handing a widget link to its app.

#import "WGSpringBoard.h"
#include "../../Shared/EKProtocol.h"

#pragma mark - Objective-C helpers

id WGCall(id obj, NSString *selector) {
    SEL sel = NSSelectorFromString(selector);
    if (!obj || ![obj respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

id WGCall1(id obj, NSString *selector, id arg) {
    SEL sel = NSSelectorFromString(selector);
    if (!obj || ![obj respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL, id))objc_msgSend)(obj, sel, arg);
}

void WGSend1(id obj, NSString *selector, id arg) {
    SEL sel = NSSelectorFromString(selector);
    if (obj && [obj respondsToSelector:sel]) ((void (*)(id, SEL, id))objc_msgSend)(obj, sel, arg);
}

BOOL WGCallBool(id obj, NSString *selector) {
    SEL sel = NSSelectorFromString(selector);
    if (!obj || ![obj respondsToSelector:sel]) return NO;
    return ((BOOL (*)(id, SEL))objc_msgSend)(obj, sel);
}

BOOL WGHook(NSString *className, NSString *selector, IMP replacement, IMP *original) {
    Class cls = NSClassFromString(className);
    SEL sel = NSSelectorFromString(selector);
    Method m = cls ? class_getInstanceMethod(cls, sel) : NULL;
    if (!m) {
        WGLog(@"Not hooked (not found): -[%@ %@]", className, selector);
        return NO;
    }
    class_addMethod(cls, sel, method_getImplementation(m), method_getTypeEncoding(m));
    m = class_getInstanceMethod(cls, sel);
    *original = method_setImplementation(m, replacement);
    return YES;
}

#pragma mark - Opening apps

// As an app is opened from its icon.
void WGLaunchApp(NSString *bundleID) {
    static CFAbsoluteTime last;
    static NSString *lastID;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (now - last < 0.8 && [lastID isEqualToString:bundleID]) return; // one tap, seen twice
    last = now;
    lastID = bundleID;
    SBApplication *app = [SBApplicationController.sharedInstance applicationWithBundleIdentifier:bundleID];
    if (!app) {
        WGLogImportant(@"Cannot open %@", bundleID);
        return;
    }
    WGLog(@"Open %@", bundleID);
    [SBIconController.sharedInstance launchApplication:app];
}

#pragma mark - Widget links

// The kernel opens the app with the URL: it leaves the URL in the app's data container, and the
// guest runtime hands it to the app once it is in front, as iOS would (EKAppSupport.m).
void WGOpenWidgetURL(NSURL *url, WGExtension *source) {
    WGExtension *target = [WGExtensions extensionForURL:url] ?: source;
    NSString *bundleID = target.appID;
    if (!url.absoluteString) return;
    NSMutableDictionary *req = [@{ @"url": url.absoluteString } mutableCopy];
    if (bundleID) req[@"bundleId"] = bundleID;
    int err = 0;
    [SBKernel call:EK_OP_OPEN_APP request:req error:&err];
    WGLog(@"Widget link %@ → %@%@", url, bundleID ?: @"(by scheme)", err ? [NSString stringWithFormat:@" (error %d)", err] : @"");
}
