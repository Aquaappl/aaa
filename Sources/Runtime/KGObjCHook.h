#import <Foundation/Foundation.h>
#import <objc/runtime.h>

/// Replace an instance method on this class only. Never mutates a superclass or
/// falls back to a class method. Optional ABI validation ignores frame offsets.
BOOL KGReplaceInstanceMethod(Class cls, SEL selector, IMP replacement,
                             IMP *original, const char *expectedTypes);

BOOL KGMethodSignaturesMatch(const char *left, const char *right);
/// Invoke an object-returning method with one struct argument obtained from a
/// zero-argument getter. Requires exact matching struct encodings; no ABI casts.
id KGInvokeObjectMethodWithStructGetter(id target, SEL selector, id source, SEL getter);
