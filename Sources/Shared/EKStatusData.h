// UIKit's legacy data may be a borrowed struct pointer. Never guess its size, retain it
// across ticks or send it over RPC. Only UIKit in the same process interprets it.
#pragma once
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>

static inline NSMethodSignature *EKStatusSignature(id target, SEL sel)
{
    return [target respondsToSelector:sel] ? [target methodSignatureForSelector:sel] : nil;
}

static inline const char *EKStatusType(const char *t)
{
    return t ? t + strspn(t, "rnNoORV") : "";
}

static inline NSString *EKStatusMethods(Class cls)
{
    unsigned count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    NSMutableArray *list = [NSMutableArray array];
    for (unsigned i = 0; i < count; i++) {
        NSString *name = NSStringFromSelector(method_getName(methods[i]));
        if ([name localizedCaseInsensitiveContainsString:@"data"] ||
            [name localizedCaseInsensitiveContainsString:@"observer"]) [list addObject:name];
    }
    free(methods);
    return [list componentsJoinedByString:@","];
}

static inline id EKStatusObject(id target, NSString *name)
{
    SEL sel = NSSelectorFromString(name);
    NSMethodSignature *sig = EKStatusSignature(target, sel);
    if (sig.numberOfArguments != 2 || *EKStatusType(sig.methodReturnType) != '@') return nil;
    return ((id (*)(id, SEL))objc_msgSend)(target, sel);
}

// Time can be supplied in either layout, and UIKit can aggregate it locally.
static inline NSString *EKStatusTime(id data)
{
    for (NSString *key in @[@"timeEntry", @"shortTimeEntry"]) {
        id value = EKStatusObject(EKStatusObject(data, key), @"stringValue");
        if ([value isKindOfClass:NSString.class] && [value length]) return value;
        if ([value isKindOfClass:NSAttributedString.class] && [value length]) return [value string];
    }
    return nil;
}

static inline NSString *EKStatusFields(id data)
{
    if (!data) return @"nil";
    id normal = EKStatusObject(data, @"timeEntry");
    id compact = EKStatusObject(data, @"shortTimeEntry");
    return [NSString stringWithFormat:@"time=%@/%@ short=%@/%@ text=%d battery=%d wifi=%d cell=%d",
            [normal class], [EKStatusObject(normal, @"stringValue") class],
            [compact class], [EKStatusObject(compact, @"stringValue") class], EKStatusTime(data) != nil,
            EKStatusObject(data, @"mainBatteryEntry") != nil, EKStatusObject(data, @"wifiEntry") != nil,
            EKStatusObject(data, @"cellularEntry") != nil];
}

static inline BOOL EKStatusApply(id bar, id data)
{
    SEL update = NSSelectorFromString(@"_updateWithData:force:");
    NSMethodSignature *sig = EKStatusSignature(bar, update);
    if (![data isKindOfClass:NSClassFromString(@"_UIStatusBarData")] || sig.numberOfArguments != 4 ||
        *sig.methodReturnType != 'v' || *[sig getArgumentTypeAtIndex:2] != '@' ||
        !strchr("Bc", *[sig getArgumentTypeAtIndex:3])) return NO;
    ((void (*)(id, SEL, id, BOOL))objc_msgSend)(bar, update, data, YES);
    return YES;
}

// On the guest prefer the normal receiver. On the host ask UIKit to convert to NSSecureCoding.
static inline id EKStatusRead(id bar, BOOL deliver, NSString **route)
{
    Class server = NSClassFromString(@"UIStatusBarServer");
    SEL get = NSSelectorFromString(@"getStatusBarData");
    NSMethodSignature *sig = EKStatusSignature(server, get);
    if (sig.numberOfArguments != 2) { *route = @"no getter"; return nil; }
    const char *type = EKStatusType(sig.methodReturnType);
    if (*type == '@') {
        *route = @"object";
        return EKStatusObject(server, @"getStatusBarData");
    }
    if (strncmp(type, "^{", 2)) { *route = @"unsupported getter ABI"; return nil; }
    const void *raw = ((const void *(*)(id, SEL))objc_msgSend)(server, get);
    if (!raw) { *route = @"null pointer"; return nil; }
    SEL receive = NSSelectorFromString(@"statusBarServer:didReceiveStatusBarData:withActions:");
    NSMethodSignature *r = EKStatusSignature(bar, receive);
    if (deliver && r.numberOfArguments == 5 && *r.methodReturnType == 'v' &&
        *[r getArgumentTypeAtIndex:2] == '@' && !strcmp(type, EKStatusType([r getArgumentTypeAtIndex:3])) &&
        strchr("iI", *[r getArgumentTypeAtIndex:4])) {
        *route = @"server callback";
        ((void (*)(id, SEL, id, const void *, int))objc_msgSend)(bar, receive, nil, raw, 0);
        return nil;
    }
    SEL convert = NSSelectorFromString(@"_dataFromLegacyData:");
    NSMethodSignature *c = EKStatusSignature(bar, convert);
    if (c.numberOfArguments == 3 && *c.methodReturnType == '@' &&
        !strcmp(type, EKStatusType([c getArgumentTypeAtIndex:2]))) {
        *route = @"legacy conversion";
        return ((id (*)(id, SEL, const void *))objc_msgSend)(bar, convert, raw);
    }
    *route = @"no compatible receiver";
    return nil;
}
