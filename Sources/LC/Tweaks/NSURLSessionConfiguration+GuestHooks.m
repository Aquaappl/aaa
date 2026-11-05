//
//  NSURLSessionConfiguration+GuestHooks.m
//  LiveContainer
//
//  Created by Duy Tran on 27/6/26.
//
#import "utils.h"
#import "LCSharedUtils.h"

@implementation NSURLSessionConfiguration(LiveContainerHook)
- (void)hook_encodeWithCoder:(NSCoder *)coder {
    // Fix background download failing in LiveProcess. Only supply a container id
    // we actually have: KAGURA is re-signed without app groups, so "Unknown"
    // makes iOS reject the background session and its upload tasks never finish.
    NSString *group = LCSharedUtils.appGroupID;
    if ([group hasPrefix:@"group."]) self.sharedContainerIdentifier = group;
    [self hook_encodeWithCoder:coder];
}
@end

void NSURLSCGuestHooksInit(void) {
    swizzle(NSURLSessionConfiguration.class, @selector(encodeWithCoder:), @selector(hook_encodeWithCoder:));
}
