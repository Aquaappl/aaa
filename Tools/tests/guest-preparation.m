#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import "KGGuestSigning.h"
#import "KGCSigner.h"

static void Check(BOOL value, NSString *message) {
    if (!value) { NSLog(@"FAIL: %@", message); exit(1); }
}
static BOOL UnexpectedVerify(id self, SEL command, NSString *path, NSError **error) {
    Check(NO, @"metadata fast path must not verify executable pages"); return NO;
}
int main(int argc, char **argv) {
    @autoreleasepool {
        NSString *root = @(argv[1]);
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *active = [root stringByAppendingPathComponent:@"active"];
        NSString *candidate = [root stringByAppendingPathComponent:@"candidate"];
        [fm createDirectoryAtPath:active withIntermediateDirectories:YES attributes:nil error:nil];
        [@"old" writeToFile:[active stringByAppendingPathComponent:@"version"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        Check(![KGGuestSigning publishCandidate:candidate atPath:active keepPrevious:YES error:nil], @"failed swap reported");
        Check([[NSString stringWithContentsOfFile:[active stringByAppendingPathComponent:@"version"] encoding:NSUTF8StringEncoding error:nil] isEqual:@"old"], @"failed publication preserves active tree");
        [fm createDirectoryAtPath:candidate withIntermediateDirectories:YES attributes:nil error:nil];
        [@"new" writeToFile:[candidate stringByAppendingPathComponent:@"version"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        Check([KGGuestSigning publishCandidate:candidate atPath:active keepPrevious:YES error:nil], @"atomic replacement");
        Check([[NSString stringWithContentsOfFile:[active stringByAppendingPathComponent:@"version"] encoding:NSUTF8StringEncoding error:nil] isEqual:@"new"], @"candidate becomes active");
        Check([[NSString stringWithContentsOfFile:[candidate stringByAppendingPathComponent:@"version"] encoding:NSUTF8StringEncoding error:nil] isEqual:@"old"], @"old app retained at candidate path");
        Check(![KGGuestSigning publishCandidate:active atPath:active keepPrevious:NO error:nil], @"self replacement rejected");
        Check([KGGuestSigning publishCandidate:candidate atPath:active keepPrevious:NO error:nil], @"cache replacement");
        Check(![fm fileExistsAtPath:candidate], @"old cache removed only after publication");
        NSString *fresh = [root stringByAppendingPathComponent:@"fresh"];
        Check([KGGuestSigning publishCandidate:active atPath:fresh keepPrevious:NO error:nil], @"first publication");
        NSString *app = [root stringByAppendingPathComponent:@"Fixture.app"];
        [fm createDirectoryAtPath:app withIntermediateDirectories:YES attributes:nil error:nil];
        [@{@"CFBundleExecutable":@"Fixture"} writeToFile:[app stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
        [@"fixture" writeToFile:[app stringByAppendingPathComponent:@"Fixture"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        Check([KGGuestSigning preparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"cert"] == nil, @"missing receipt rejected");
        Check([KGGuestSigning writePreparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"cert" error:nil], @"issue receipt");
        Method verify = class_getClassMethod(KGCSigner.class, @selector(verifyFileAt:error:));
        IMP original = method_setImplementation(verify, (IMP)UnexpectedVerify);
        NSDictionary *(^read)(void) = ^{ return [KGGuestSigning preparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"cert"]; };
        NSDictionary *first = read();
        Check(first != nil, @"current receipt accepted without integrity read");
        NSString *receiptPath = [app stringByAppendingPathComponent:@".kagura-prepared.plist"];
        NSMutableDictionary *bad = [first mutableCopy]; bad[@"schema"] = @999;
        [bad writeToFile:receiptPath atomically:YES];
        Check(read() == nil, @"unknown schema rejected");
        bad = [first mutableCopy]; bad[@"signer"] = @0;
        [bad writeToFile:receiptPath atomically:YES];
        Check(read() == nil, @"old signer rejected");
        bad = [first mutableCopy]; bad[@"generation"] = @[];
        [bad writeToFile:receiptPath atomically:YES];
        Check(read() == nil, @"malformed generation rejected");
        [first writeToFile:receiptPath atomically:YES];
        Check([KGGuestSigning preparedReceiptAt:app team:@"OTHER" identifier:@"loader" fingerprint:@"cert"] == nil, @"team changed");
        Check([KGGuestSigning preparedReceiptAt:app team:@"TEAM" identifier:@"other" fingerprint:@"cert"] == nil, @"loader changed");
        Check([KGGuestSigning preparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"other"] == nil, @"certificate changed");
        Check([KGGuestSigning writePreparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"cert" error:nil], @"repair receipt");
        Check(![read()[@"generation"] isEqual:first[@"generation"]], @"repair/reinstall always rotates generation");
        NSString *support = [app stringByAppendingPathComponent:@"Support"];
        [fm createDirectoryAtPath:support withIntermediateDirectories:YES attributes:nil error:nil];
        [@"new" writeToFile:[support stringByAppendingPathComponent:@"new.dylib"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        Check(read() == nil, @"nested support change invalidates receipt");
        Check([KGGuestSigning writePreparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"cert" error:nil], @"restage support");
        Check(read() != nil, @"new support accepted after preparation");
        [fm removeItemAtPath:[app stringByAppendingPathComponent:@"Fixture"] error:nil];
        Check(read() == nil, @"missing executable rejected");
        [@{@"CFBundleExecutable":@"../escape"} writeToFile:[app stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
        Check(![KGGuestSigning writePreparedReceiptAt:app team:@"TEAM" identifier:@"loader" fingerprint:@"cert" error:nil], @"path traversal rejected");
        method_setImplementation(verify, original);

        NSString *report = [root stringByAppendingPathComponent:@"report.plist"];
        [KGGuestSigning reportLaunchStage:@"failed" code:1];
        Check(![fm fileExistsAtPath:report], @"unconfigured reporter no-op");
        [KGGuestSigning configureLaunchReport:@{@"launchReportPath":report, @"launchReportNotification":@"jp.amania.kagura.test.launch", @"launchReportID":@"request-a", @"signingPass":@"secret"}];
        [KGGuestSigning reportLaunchStage:@"requestReceived" code:0];
        [KGGuestSigning reportLaunchStage:@"loadStarted" code:0];
        NSDictionary *state = [NSDictionary dictionaryWithContentsOfFile:report];
        Check([state[@"sequence"] isEqual:@2] && [state[@"request"] isEqual:@"request-a"], @"ordered request state");
        [KGGuestSigning reportLaunchStage:@"https://secret-token" code:0];
        Check([[NSDictionary dictionaryWithContentsOfFile:report][@"sequence"] isEqual:@2], @"arbitrary text not reported");
        [KGGuestSigning reportLaunchStage:@"failed" code:3];
        state = [NSDictionary dictionaryWithContentsOfFile:report];
        Check([state[@"stage"] isEqual:@"failed"] && [state[@"code"] isEqual:@3] && state.count == 4, @"categorical failure, no credentials");
        [KGGuestSigning reportLaunchStage:@"failed" code:6];
        [KGGuestSigning reportLaunchStage:@"mainEntered" code:0];
        Check([[NSDictionary dictionaryWithContentsOfFile:report][@"code"] isEqual:@3], @"first failure is terminal and not overwritten");
        NSLog(@"PASS: preparation receipts and structured launch reports");
    }
    return 0;
}
