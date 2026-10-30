#import <Foundation/Foundation.h>
#import <objc/message.h>
#import "KGNativeIconInput.h"

@protocol KGTestLaunchProtocol <NSObject>
- (void)iconManager:(id)manager launchIconForIconView:(id)view;
- (void)iconManager:(id)manager launchIconForIconView:(id)view withActions:(id)actions;
- (void)iconManager:(id)manager launchIconForIconView:(id)view withActions:(id)actions modifierFlags:(NSInteger)flags;
@end
@protocol KGIncompatibleLaunchProtocol <NSObject>
- (BOOL)iconManager:(id)manager launchIconForIconView:(id)view;
@end
@interface KGTestInputManager : NSObject
@property(nonatomic, weak) id delegate;
@end
@implementation KGTestInputManager @end
@interface KGTestInputDelegate : NSObject <KGTestLaunchProtocol>
@property(nonatomic) NSUInteger launches;
@property(nonatomic) NSInteger lastFlags;
@property(nonatomic, weak) id editingManager;
- (void)iconManagerEditingDidChange:(id)manager;
- (NSInteger)unrelatedValue:(NSInteger)value;
@end
@implementation KGTestInputDelegate
- (void)iconManagerEditingDidChange:(id)manager { self.editingManager = manager; }
- (NSInteger)unrelatedValue:(NSInteger)value { return value + 7; }
- (void)iconManager:(id)manager launchIconForIconView:(id)view { self.launches++; }
- (void)iconManager:(id)manager launchIconForIconView:(id)view withActions:(id)actions { self.launches++; }
- (void)iconManager:(id)manager launchIconForIconView:(id)view withActions:(id)actions modifierFlags:(NSInteger)flags {
    self.launches++; self.lastFlags = flags;
}
@end
@interface KGRejectingInputManager : KGTestInputManager @end
@implementation KGRejectingInputManager
- (void)setDelegate:(id)delegate {
    if (delegate && ![delegate isKindOfClass:KGTestInputDelegate.class])
        [NSException raise:NSInvalidArgumentException format:@"Rejected fixture delegate"];
    [super setDelegate:delegate];
}
@end
static unsigned checks;
static void Check(BOOL condition, NSString *label) {
    checks++;
    if (!condition) { NSLog(@"FAIL: %@", label); exit(1); }
}
int main(void) {
    @autoreleasepool {
        KGTestInputManager *manager = [KGTestInputManager new];
        KGTestInputDelegate *original = [KGTestInputDelegate new];
        manager.delegate = original;
        __block NSUInteger handled = 0;
        __block id seenActions;
        __block NSInteger seenFlags;
        __weak KGTestInputManager *weakManager = manager;
        KGNativeIconLaunchHandler handler = ^BOOL(id source, id view, id actions, NSInteger flags) {
            if (![view isEqual:@"guest"]) return NO;
            Check(source == weakManager, @"manager preserved");
            handled++; seenActions = actions; seenFlags = flags;
            return YES;
        };
        Check(!KGInstallNativeIconLaunchDelegate(manager, @protocol(KGIncompatibleLaunchProtocol), handler), @"incompatible ABI rejected");
        Check(manager.delegate == original, @"failed installation leaves original delegate");
        Check(KGInstallNativeIconLaunchDelegate(manager, @protocol(KGTestLaunchProtocol), handler), @"valid launch delegate installed");
        id<KGTestLaunchProtocol> delegate = manager.delegate;
        Check(delegate && delegate != original, @"weak delegate adapter retained by manager");
        Check([(id)delegate respondsToSelector:@selector(unrelatedValue:)], @"unrelated capabilities preserved");
        Check(![(id)delegate respondsToSelector:NSSelectorFromString(@"notImplemented")], @"missing capabilities remain missing");
        NSInteger result = ((NSInteger(*)(id,SEL,NSInteger))objc_msgSend)(delegate, @selector(unrelatedValue:), 5);
        Check(result == 12, @"unrelated methods forward with scalar ABI intact");
        Check([(id)delegate respondsToSelector:@selector(iconManagerEditingDidChange:)], @"editing callback capability preserved");
        ((void(*)(id,SEL,id))objc_msgSend)(delegate, @selector(iconManagerEditingDidChange:), manager);
        Check(original.editingManager == manager && handled == 0, @"editing callback forwards unchanged without launching");
        [delegate iconManager:manager launchIconForIconView:@"guest"];
        Check(handled == 1 && !original.launches && !seenActions && !seenFlags, @"plain guest launch consumed once");
        [delegate iconManager:manager launchIconForIconView:@"guest" withActions:@[@"default"]];
        Check(handled == 2 && [seenActions isEqual:@[@"default"]], @"actions preserved");
        [delegate iconManager:manager launchIconForIconView:@"guest" withActions:@[@"default"] modifierFlags:42];
        Check(handled == 3 && seenFlags == 42 && !original.launches, @"modifier flags preserved without double launch");
        [delegate iconManager:manager launchIconForIconView:@"system"];
        Check(original.launches == 1 && handled == 3, @"unhandled plain launch forwarded");
        [delegate iconManager:manager launchIconForIconView:@"system" withActions:nil];
        Check(original.launches == 2 && handled == 3, @"unhandled actions launch forwarded");
        [delegate iconManager:manager launchIconForIconView:@"system" withActions:nil modifierFlags:17];
        Check(original.launches == 3 && original.lastFlags == 17 && handled == 3, @"unhandled launch forwarded unchanged");
        Check(!KGInstallNativeIconLaunchDelegate(manager, @protocol(KGTestLaunchProtocol), handler), @"duplicate installation rejected");
        Check(manager.delegate == delegate, @"duplicate installation preserves working route");
        __weak id releasedAdapter;
        @autoreleasepool {
            KGTestInputManager *transient = [KGTestInputManager new];
            Check(KGInstallNativeIconLaunchDelegate(transient, @protocol(KGTestLaunchProtocol),
                ^BOOL(id m, id v, id a, NSInteger f) { return NO; }), @"nil original delegate supported");
            releasedAdapter = transient.delegate;
        }
        Check(!releasedAdapter, @"adapter lifetime ends with manager");
        KGRejectingInputManager *rejecting = [KGRejectingInputManager new];
        rejecting.delegate = original;
        Check(!KGInstallNativeIconLaunchDelegate(rejecting, @protocol(KGTestLaunchProtocol), handler), @"runtime rejection fails closed");
        Check(rejecting.delegate == original, @"runtime rejection restores original delegate");
        printf("PASS: native icon launch boundary (%u assertions)\n", checks);
    }
    return 0;
}
