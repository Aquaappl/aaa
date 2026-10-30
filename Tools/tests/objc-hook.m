#import <Foundation/Foundation.h>
#import "KGObjCHook.h"

@interface KGHookParent : NSObject
- (NSInteger)value;
+ (NSInteger)classOnly;
@end
@implementation KGHookParent
- (NSInteger)value { return 7; }
+ (NSInteger)classOnly { return 3; }
@end
@interface KGHookChild : KGHookParent @end
@implementation KGHookChild @end
typedef struct { double width, height, scale, radius; } KGTestImageInfo;
@interface KGStructImageFixture : NSObject
- (KGTestImageInfo)info;
- (NSNumber *)image:(KGTestImageInfo)info;
@end
@implementation KGStructImageFixture
- (KGTestImageInfo)info { return (KGTestImageInfo){64, 64, 3, 12}; }
- (NSNumber *)image:(KGTestImageInfo)info { return @(info.width + info.height + info.scale + info.radius); }
@end
static IMP previous;
static NSInteger replacement(id self, SEL cmd) {
    return ((NSInteger (*)(id, SEL))previous)(self, cmd) + 1;
}
static void Check(BOOL condition) { if (!condition) exit(1); }
int main(void) {
    @autoreleasepool {
        Check(!KGReplaceInstanceMethod(KGHookChild.class, @selector(classOnly), (IMP)replacement, &previous, NULL));
        Check(!KGReplaceInstanceMethod(KGHookChild.class, @selector(value), (IMP)replacement, &previous, "v@:"));
        Check(KGReplaceInstanceMethod(KGHookChild.class, @selector(value), (IMP)replacement, &previous, "q@:"));
        Check([[KGHookParent new] value] == 7);
        Check([[KGHookChild new] value] == 8);
        Check(!KGReplaceInstanceMethod(KGHookChild.class, @selector(value), (IMP)replacement, &previous, "q@:"));
        Check([[KGHookChild new] value] == 8);
        Check(KGMethodSignaturesMatch("q16@0:8", "q@:"));
        Check(!KGMethodSignaturesMatch("q@:", "v@:"));
        Check(!KGMethodSignaturesMatch(NULL, "v@:"));
        KGStructImageFixture *fixture = [KGStructImageFixture new];
        Check([KGInvokeObjectMethodWithStructGetter(fixture, @selector(image:), fixture, @selector(info)) isEqual:@143]);
        Check(!KGInvokeObjectMethodWithStructGetter(fixture, @selector(image:), [KGHookParent new], @selector(value)));
        Check(!KGInvokeObjectMethodWithStructGetter(fixture, @selector(image:), fixture, sel_registerName("missing")));
        puts("PASS: scoped Objective-C hooks (13 assertions)");
    }
    return 0;
}
