//
//  SBHLinuxRuntime.h
//  SBHost
//
//  linux-support PoC: run a static aarch64 Linux binary (busybox) inside this process.
//  The binary's `svc #0` instructions are turned into exceptions, which a dedicated Mach
//  exception thread converts into Linux syscalls executed against Darwin APIs. Processes are
//  not created (the sandbox denies exec); a Linux "process" is a thread plus a virtual PID.
//

#import <Foundation/Foundation.h>

@interface SBHLinuxRuntime : NSObject

// Load `path` (ELF64 aarch64, static) and run it with argv/envp in a dedicated thread.
// Returns the virtual PID (>0) or -1. `outputBlock` receives anything the program writes.
+ (void)setRootPath:(NSString *)rootPath;

+ (int)launch:(NSString *)path
         argv:(NSArray<NSString *> *)argv
         envp:(NSDictionary<NSString *, NSString *> *)envp
      onOutput:(void (^)(NSString *chunk))outputBlock;

// Whether the previous launch reached an exit (status is its waitpid-style code).
+ (BOOL)hasExited;
+ (int)exitStatus;

// Statistics for the diagnostics log.
+ (NSString *)statsString;

@end
