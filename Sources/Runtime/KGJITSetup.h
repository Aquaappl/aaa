#ifndef KGJITSetup_h
#define KGJITSetup_h

#import <Foundation/Foundation.h>

// Built-in StikJIT bring-up: reads Documents/StikJIT/pairingFile.plist,
// launches a LiveProcess JIT helper, prepares the Developer Disk Image, and
// attaches the debugger to this process. After CS_DEBUGGED appears it runs the
// Henge probe. Results go to tmp/kagura-jit-setup.txt.
@interface KGJITSetup : NSObject
+ (void)enable;
// Attach the built-in debugger to an already running helper process.
+ (void)enableTargetPID:(int)pid;
@end

#endif /* KGJITSetup_h */
