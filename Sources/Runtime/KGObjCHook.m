#import "KGObjCHook.h"
#include <string.h>

static const char *KGUnqualifiedType(const char *type) {
    while (*type && strchr("rnNoORV", *type)) type++;
    return type;
}

BOOL KGMethodSignaturesMatch(const char *left, const char *right) {
    if (!left || !right) return NO;
    NSMethodSignature *a = [NSMethodSignature signatureWithObjCTypes:left];
    NSMethodSignature *b = [NSMethodSignature signatureWithObjCTypes:right];
    if (!a || !b || a.numberOfArguments != b.numberOfArguments ||
        strcmp(KGUnqualifiedType(a.methodReturnType), KGUnqualifiedType(b.methodReturnType))) return NO;
    for (NSUInteger i = 0; i < a.numberOfArguments; i++)
        if (strcmp(KGUnqualifiedType([a getArgumentTypeAtIndex:i]),
                   KGUnqualifiedType([b getArgumentTypeAtIndex:i]))) return NO;
    return YES;
}

id KGInvokeObjectMethodWithStructGetter(id target, SEL selector, id source, SEL getter) {
    if (![target respondsToSelector:selector] || ![source respondsToSelector:getter]) return nil;
    NSMethodSignature *call = [target methodSignatureForSelector:selector];
    NSMethodSignature *read = [source methodSignatureForSelector:getter];
    if (!call || !read || call.numberOfArguments != 3 || read.numberOfArguments != 2 ||
        strcmp(KGUnqualifiedType(call.methodReturnType), "@") ||
        *KGUnqualifiedType(read.methodReturnType) != '{' || !read.methodReturnLength ||
        read.methodReturnLength > 1024 ||
        strcmp(KGUnqualifiedType([call getArgumentTypeAtIndex:2]), KGUnqualifiedType(read.methodReturnType))) return nil;
    NSMutableData *argument = [NSMutableData dataWithLength:read.methodReturnLength];
    NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:read];
    invocation.selector = getter;
    [invocation invokeWithTarget:source];
    [invocation getReturnValue:argument.mutableBytes];
    invocation = [NSInvocation invocationWithMethodSignature:call];
    invocation.selector = selector;
    [invocation setArgument:argument.mutableBytes atIndex:2];
    [invocation invokeWithTarget:target];
    __unsafe_unretained id result = nil;
    [invocation getReturnValue:&result];
    return result;
}

BOOL KGReplaceInstanceMethod(Class cls, SEL selector, IMP replacement,
                             IMP *original, const char *expectedTypes) {
    if (!cls || !selector || !replacement) return NO;
    Method method = class_getInstanceMethod(cls, selector);
    if (!method) return NO;
    const char *types = method_getTypeEncoding(method);
    if (expectedTypes) {
        if (!KGMethodSignaturesMatch(types, expectedTypes)) return NO;
    }
    IMP previous = method_getImplementation(method);
    if (previous == replacement) return NO;
    // class_addMethod copies an inherited slot onto cls; only if it already has
    // its own slot is method_setImplementation safe to use.
    if (!class_addMethod(cls, selector, replacement, types)) {
        method = class_getInstanceMethod(cls, selector);
        previous = method_setImplementation(method, replacement);
    }
    if (original) *original = previous;
    return YES;
}
