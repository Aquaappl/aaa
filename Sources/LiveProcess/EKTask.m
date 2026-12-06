// Escapist — NSTask.
//
// NSTask lives in the shared cache and starts its process with the shared cache's own posix_spawn,
// which the GOT rebinding never sees: from a guest it asked iOS directly and failed (TweakSettings'
// Actions — respring, uicache, ldrestart — run "sh -c tweaksettings-utility --…" through NSTask and did
// nothing). The launch, wait, and signal methods of NSTask's concrete class are answered here with the
// guest's own spawn/wait/kill (the kernel's processes); everything else (paths, arguments, pipes) is
// NSTask's own. A program in the jbroot sees paths in the jbroot's namespace, so in arguments handed to
// one the jbroot's real path is removed ("$JB/usr/bin/x" → "/usr/bin/x"; libroothide would add it again).
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include "EKGuest.h"
#include <signal.h>
#include <string.h>
#include <sys/wait.h>

// NSTask is macOS-only in the iOS SDK's headers; the class is in iOS's Foundation all the same.
typedef NSInteger EKTaskReason;
enum { EKTaskReasonExit = 1, EKTaskReasonUncaughtSignal = 2 };
@protocol EKTask <NSObject>
- (NSURL *)executableURL;
- (NSString *)launchPath;
- (NSArray<NSString *> *)arguments;
- (NSDictionary<NSString *, NSString *> *)environment;
- (NSURL *)currentDirectoryURL;
- (NSString *)currentDirectoryPath;
- (id)standardInput;
- (id)standardOutput;
- (id)standardError;
- (void (^)(id))terminationHandler;
@end
typedef id<EKTask> NSTask_t;

@interface EKTaskState : NSObject {
@public
    pid_t pid;
    int status;
    EKTaskReason reason;
    BOOL done;
    NSCondition *cond;
}
@end
@implementation EKTaskState
@end

static const void *kStateKey = &kStateKey;

static EKTaskState *ek_state(id task) { return objc_getAssociatedObject(task, kStateKey); }

static int ek_child_fd(id io, BOOL childReads)
{
    if ([io isKindOfClass:NSPipe.class]) return childReads ? [io fileHandleForReading].fileDescriptor : [io fileHandleForWriting].fileDescriptor;
    if ([io isKindOfClass:NSFileHandle.class]) return [io fileDescriptor];
    return -1;   // inherit ours
}

static void ek_close_child_side(id io, BOOL childReads)
{
    if (![io isKindOfClass:NSPipe.class]) return;
    @try { [(childReads ? [io fileHandleForReading] : [io fileHandleForWriting]) closeFile]; } @catch (NSException *e) {}
}

static NSString *ek_without_jbroot(NSString *arg, NSArray<NSString *> *roots)
{
    for (NSString *r in roots) arg = [arg stringByReplacingOccurrencesOfString:r withString:@""];
    return arg;
}

static NSArray<NSString *> *ek_jbroot_spellings(void)
{
    if (ek_proc.jbrootLen == 0) return @[];
    NSString *jb = @(ek_proc.jbroot);
    NSString *other = [jb hasPrefix:@"/private/var/"] ? [jb substringFromIndex:8] : [jb hasPrefix:@"/var/"] ? [@"/private" stringByAppendingString:jb] : nil;
    // the longer spelling first, so "/private$JB" does not leave "/private" behind
    if (other == nil) return @[ jb ];
    return other.length > jb.length ? @[ other, jb ] : @[ jb, other ];
}

static BOOL ek_task_launch(NSTask_t task, NSError **error)
{
    NSString *path = task.executableURL.path ?: task.launchPath;
    if (path.length == 0) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return NO;
    }
    char found[PATH_MAX];
    BOOL inJBRoot = ek_find_executable(path.fileSystemRepresentation, found, sizeof(found)) && strstr(found, "/.jbroot-") != NULL;
    NSArray<NSString *> *roots = inJBRoot ? ek_jbroot_spellings() : @[];

    NSMutableArray<NSString *> *args = [NSMutableArray arrayWithObject:path];
    BOOL rewrote = NO;
    for (NSString *a in task.arguments ?: @[]) {
        NSString *b = roots.count ? ek_without_jbroot(a, roots) : a;
        rewrote |= ![a isEqualToString:b];
        [args addObject:b];
    }
    size_t argc = args.count;
    char **argv = calloc(argc + 1, sizeof(char *));
    for (size_t i = 0; i < argc; i++) argv[i] = strdup(args[i].UTF8String ?: "");
    char **envp = NULL;
    NSDictionary<NSString *, NSString *> *env = task.environment;
    if (env) {
        envp = calloc(env.count + 1, sizeof(char *));
        size_t k = 0;
        for (NSString *key in env) envp[k++] = strdup([NSString stringWithFormat:@"%@=%@", key, env[key]].UTF8String ?: "");
    }
    NSString *cwd = task.currentDirectoryURL.path;
    if (cwd == nil) { @try { cwd = task.currentDirectoryPath; } @catch (NSException *e) {} }

    id in = task.standardInput, out = task.standardOutput, err = task.standardError;
    pid_t pid = 0;
    int r = ek_task_spawn(&pid, path.fileSystemRepresentation, argv, envp, cwd.fileSystemRepresentation,
                          ek_child_fd(in, YES), ek_child_fd(out, NO), ek_child_fd(err, NO));
    for (size_t i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    if (envp) { for (size_t i = 0; envp[i]; i++) free(envp[i]); free(envp); }
    ek_log("task: %s%s%s", path.UTF8String, rewrote ? " (jbroot left out of its arguments)" : "", r ? " — failed" : "");
    if (r != 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:r userInfo:nil];
        return NO;
    }
    ek_close_child_side(in, YES);
    ek_close_child_side(out, NO);
    ek_close_child_side(err, NO);

    EKTaskState *s = [EKTaskState new];
    s->pid = pid;
    s->cond = [NSCondition new];
    objc_setAssociatedObject(task, kStateKey, s, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    // NSTask keeps itself alive while its process runs: a caller may launch it, set a
    // terminationHandler and let go of it. The waiting thread holds it until the process ends.
    NSTask_t strongTask = task;
    [NSThread detachNewThreadWithBlock:^{
        int st = 0;
        pid_t got;
        do { got = ek_task_wait(pid, &st, 0); } while (got < 0 && errno == EINTR);
        [s->cond lock];
        if (WIFSIGNALED(st)) { s->status = WTERMSIG(st); s->reason = EKTaskReasonUncaughtSignal; }
        else { s->status = WEXITSTATUS(st); s->reason = EKTaskReasonExit; }
        s->done = YES;
        [s->cond broadcast];
        [s->cond unlock];
        NSTask_t t = strongTask;
        void (^handler)(id) = t.terminationHandler;
        if (handler) handler(t);
        dispatch_async(dispatch_get_main_queue(), ^{
            [NSNotificationCenter.defaultCenter postNotificationName:@"NSTaskDidTerminateNotification" object:t];
        });
    }];
    return YES;
}

static void ek_replace(Class cls, SEL sel, id block, IMP *orig)
{
    Method m = class_getInstanceMethod(cls, sel);
    if (m == NULL) return;
    IMP imp = imp_implementationWithBlock(block);
    IMP old = class_replaceMethod(cls, sel, imp, method_getTypeEncoding(m));
    if (orig) *orig = old ?: method_getImplementation(m);
}

void ek_task_install(void)
{
    Class cls = NSClassFromString(@"NSConcreteTask") ?: NSClassFromString(@"NSTask");
    if (cls == Nil) return;
    static IMP oWait, oRunning, oPid, oStatus, oReason, oTerminate, oInterrupt;
    ek_replace(cls, @selector(launchAndReturnError:), ^BOOL(NSTask_t t, NSError **e) { return ek_task_launch(t, e); }, NULL);
    ek_replace(cls, @selector(launch), ^(NSTask_t t) {
        NSError *e = nil;
        if (!ek_task_launch(t, &e)) [NSException raise:NSInvalidArgumentException format:@"launch path not accessible (%@)", e];
    }, NULL);
    ek_replace(cls, @selector(waitUntilExit), ^(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        if (s == nil) { ((void (*)(id, SEL))oWait)(t, @selector(waitUntilExit)); return; }
        for (;;) {
            [s->cond lock];
            BOOL done = s->done;
            if (!done && !NSThread.isMainThread) [s->cond waitUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
            [s->cond unlock];
            if (done) break;
            if (NSThread.isMainThread) [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
    }, &oWait);
    ek_replace(cls, @selector(isRunning), ^BOOL(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        if (s == nil) return ((BOOL (*)(id, SEL))oRunning)(t, @selector(isRunning));
        [s->cond lock]; BOOL done = s->done; [s->cond unlock];
        return !done;
    }, &oRunning);
    ek_replace(cls, @selector(processIdentifier), ^int(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        return s ? s->pid : ((int (*)(id, SEL))oPid)(t, @selector(processIdentifier));
    }, &oPid);
    ek_replace(cls, @selector(terminationStatus), ^int(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        return s ? s->status : ((int (*)(id, SEL))oStatus)(t, @selector(terminationStatus));
    }, &oStatus);
    ek_replace(cls, @selector(terminationReason), ^EKTaskReason(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        return s ? s->reason : ((EKTaskReason (*)(id, SEL))oReason)(t, @selector(terminationReason));
    }, &oReason);
    ek_replace(cls, @selector(terminate), ^(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        if (s) ek_task_kill(s->pid, SIGTERM); else ((void (*)(id, SEL))oTerminate)(t, @selector(terminate));
    }, &oTerminate);
    ek_replace(cls, @selector(interrupt), ^(NSTask_t t) {
        EKTaskState *s = ek_state(t);
        if (s) ek_task_kill(s->pid, SIGINT); else ((void (*)(id, SEL))oInterrupt)(t, @selector(interrupt));
    }, &oInterrupt);
}
