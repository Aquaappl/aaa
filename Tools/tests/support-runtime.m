#import <Foundation/Foundation.h>
#import <objc/message.h>
#import "../../LiveProcess/KGGuestSupportLoader.h"

void KGGuestLogf(const char *format, ...) {
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
}
static void Check(BOOL condition, NSString *label) {
    if (!condition) { NSLog(@"FAIL: %@", label); exit(1); }
}
int main(int argc, const char **argv) {
    @autoreleasepool {
        Check(argc == 2 || argc == 3, @"fixture directory supplied");
        NSString *root = @(argv[1]);
        Check(!NSClassFromString(@"KGExampleSupportDependency"), @"dependency is initially unloaded");
        KGGuestSupportLoaderStart(root);
        Check(!NSClassFromString(@"KGUnprovidedDependency"), @"unknown class remains missing");
        if (argc == 3) {
            Check(!NSClassFromString(@"KGExampleSupportDependency"), @"ambiguous providers are not loaded");
            puts("PASS: ambiguous guest support runtime (4 assertions)");
            return 0;
        }
        Class cls = NSClassFromString(@"KGExampleSupportDependency");
        Check(cls != Nil, @"missing class loads its actual provider");
        NSString *value = ((id(*)(id,SEL))objc_msgSend)(cls, sel_registerName("value"));
        Check([value isEqual:@"real dependency implementation"], @"provider executes unmodified implementation");
        Check(NSClassFromString(@"KGExampleSupportDependency") == cls, @"repeated lookup reuses class");
        NSString *bundlePath = [root stringByAppendingPathComponent:@"PreferenceBundles/Example.bundle"];
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm createDirectoryAtPath:bundlePath withIntermediateDirectories:YES attributes:nil error:nil];
        [@{ @"CFBundleIdentifier": @"org.example.support-test", @"CFBundleName": @"Example" }
            writeToFile:[bundlePath stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
        NSBundle *bundle = [[NSBundle alloc] initWithPath:@"/var/jb/Library/PreferenceBundles/Example.bundle"];
        Check([bundle.bundleIdentifier isEqual:@"org.example.support-test"], @"bundle init resolves staged rootless copy");
        NSBundle *rootful = [NSBundle bundleWithPath:@"/Library/PreferenceBundles/Example.bundle"];
        Check([rootful.bundleIdentifier isEqual:@"org.example.support-test"], @"bundle factory resolves staged rootful copy");
        [fm removeItemAtPath:[root stringByAppendingPathComponent:@"PreferenceBundles"] error:nil];
        puts("PASS: guest support runtime (8 assertions)");
    }
    return 0;
}
