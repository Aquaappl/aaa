#import "KGNativeIconInput.h"
#import "KGObjCHook.h"
#import <objc/message.h>
#import <objc/runtime.h>

@interface KGNativeIconLaunchDelegate : NSObject
@property(nonatomic, weak) id forwardingDelegate;
@property(nonatomic, copy) KGNativeIconLaunchHandler launchHandler;
@end

@implementation KGNativeIconLaunchDelegate
- (BOOL)respondsToSelector:(SEL)selector {
    return [super respondsToSelector:selector] || [self.forwardingDelegate respondsToSelector:selector];
}
- (BOOL)conformsToProtocol:(Protocol *)protocol {
    return [super conformsToProtocol:protocol] || [self.forwardingDelegate conformsToProtocol:protocol];
}
- (NSMethodSignature *)methodSignatureForSelector:(SEL)selector {
    return [super methodSignatureForSelector:selector] ?: [self.forwardingDelegate methodSignatureForSelector:selector];
}
- (void)forwardInvocation:(NSInvocation *)invocation {
    id delegate = self.forwardingDelegate;
    if ([delegate respondsToSelector:invocation.selector]) [invocation invokeWithTarget:delegate];
    else [super forwardInvocation:invocation];
}
- (void)iconManager:(id)manager launchIconForIconView:(id)iconView {
    if (self.launchHandler(manager, iconView, nil, 0)) return;
    id delegate = self.forwardingDelegate;
    if ([delegate respondsToSelector:_cmd]) ((void(*)(id,SEL,id,id))objc_msgSend)(delegate, _cmd, manager, iconView);
}
- (void)iconManager:(id)manager launchIconForIconView:(id)iconView withActions:(id)actions {
    if (self.launchHandler(manager, iconView, actions, 0)) return;
    id delegate = self.forwardingDelegate;
    if ([delegate respondsToSelector:_cmd]) ((void(*)(id,SEL,id,id,id))objc_msgSend)(delegate, _cmd, manager, iconView, actions);
}
- (void)iconManager:(id)manager launchIconForIconView:(id)iconView withActions:(id)actions modifierFlags:(NSInteger)flags {
    if (self.launchHandler(manager, iconView, actions, flags)) return;
    id delegate = self.forwardingDelegate;
    if ([delegate respondsToSelector:_cmd])
        ((void(*)(id,SEL,id,id,id,NSInteger))objc_msgSend)(delegate, _cmd, manager, iconView, actions, flags);
}
@end

BOOL KGInstallNativeIconLaunchDelegate(id manager, Protocol *protocol, KGNativeIconLaunchHandler handler) {
    if (!manager || !protocol || !handler) return NO;
    Method getter = class_getInstanceMethod(object_getClass(manager), @selector(delegate));
    Method setter = class_getInstanceMethod(object_getClass(manager), @selector(setDelegate:));
    if (!getter || !setter || !KGMethodSignaturesMatch(method_getTypeEncoding(getter), "@@:") ||
        !KGMethodSignaturesMatch(method_getTypeEncoding(setter), "v@:@")) return NO;
    for (NSString *name in @[@"iconManager:launchIconForIconView:",
                             @"iconManager:launchIconForIconView:withActions:",
                             @"iconManager:launchIconForIconView:withActions:modifierFlags:"]) {
        SEL selector = NSSelectorFromString(name);
        struct objc_method_description description = protocol_getMethodDescription(protocol, selector, YES, YES);
        if (!description.name) description = protocol_getMethodDescription(protocol, selector, NO, YES);
        Method method = class_getInstanceMethod(KGNativeIconLaunchDelegate.class, selector);
        if (!description.name || !method || !KGMethodSignaturesMatch(description.types, method_getTypeEncoding(method))) return NO;
    }
    id original = ((id(*)(id,SEL))objc_msgSend)(manager, @selector(delegate));
    if ([original isKindOfClass:KGNativeIconLaunchDelegate.class]) return NO;
    KGNativeIconLaunchDelegate *adapter = [KGNativeIconLaunchDelegate new];
    adapter.forwardingDelegate = original;
    adapter.launchHandler = handler;
    // Managers use weak delegates. Associate the adapter with the manager, not
    // the original delegate, to preserve lifetime without a manager/delegate cycle.
    static char associationKey;
    objc_setAssociatedObject(manager, &associationKey, adapter, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    @try {
        ((void(*)(id,SEL,id))objc_msgSend)(manager, @selector(setDelegate:), adapter);
        if (((id(*)(id,SEL))objc_msgSend)(manager, @selector(delegate)) == adapter) return YES;
    } @catch (NSException *exception) {
        // Leave the previous input route usable if the runtime rejects wiring.
    }
    ((void(*)(id,SEL,id))objc_msgSend)(manager, @selector(setDelegate:), original);
    objc_setAssociatedObject(manager, &associationKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return NO;
}
