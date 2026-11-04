#import <Foundation/Foundation.h>
#import <objc/runtime.h>

/// Replace or install an instance method. out (optional) receives the previous implementation.
void swizzleAny(Class cls, const char *selector, IMP replacement, IMP *out);

/// Same for a class method.
void swizzleCls(Class cls, const char *selector, IMP replacement, IMP *out);

/// Install an instance method without the "already installed" guard; for Foundation classes
/// where every call site must go through the replacement.
void swizzle(Class cls, const char *selector, IMP replacement, IMP *out);
