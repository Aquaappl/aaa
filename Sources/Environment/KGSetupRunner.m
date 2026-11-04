#import "KGSetupRunner.h"
#include <TargetConditionals.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#if TARGET_OS_IPHONE
#import "KGExecBridge.h"
#else
extern int minish_main(int argc, char **argv);
#endif

@implementation KGSetupRunner
+ (BOOL)runScript:(NSString *)script prefix:(NSString *)prefix log:(NSString *)log error:(NSError **)error {
    int result = -1;
    char *args[] = {"sh", (char *)script.fileSystemRepresentation, (char *)prefix.fileSystemRepresentation, NULL};
#if TARGET_OS_IPHONE
    // Dedicated, fork-free entry; diagnostic /bin/sh overrides cannot select dash.
    KGExecBridgeStart();
    posix_spawn_file_actions_t actions;
    KGExecBridgeFaInit(&actions);
    KGExecBridgeFaAddOpen(&actions, 0, "/dev/null", O_RDONLY, 0);
    KGExecBridgeFaAddOpen(&actions, 1, log.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0600);
    KGExecBridgeFaAddDup2(&actions, 1, 2);
    pid_t pid = -1;
    int spawned = KGExecBridgePosixSpawn(&pid, "/kagura/setup-sh", &actions, NULL, args, NULL);
    KGExecBridgeFaDestroy(&actions);
    if (!spawned) {
        int status = 0;
        pid_t waited;
        do { waited = KGExecBridgeWaitPid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        if (waited == pid && WIFEXITED(status)) result = WEXITSTATUS(status);
    }
#else
    // Host-only regression harness: execute the SAME interpreter, with real
    // native child commands. No host Keychain or active environment is used.
    int savedIn = dup(0), savedOut = dup(1), savedErr = dup(2);
    int output = open(log.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    int input = open("/dev/null", O_RDONLY);
    if (savedIn >= 0 && savedOut >= 0 && savedErr >= 0 && output >= 0 && input >= 0) {
        fflush(NULL);
        dup2(input, 0); dup2(output, 1); dup2(output, 2);
        result = minish_main(3, args);
        fflush(NULL);
    }
    if (savedIn >= 0) { dup2(savedIn, 0); close(savedIn); }
    if (savedOut >= 0) { dup2(savedOut, 1); close(savedOut); }
    if (savedErr >= 0) { dup2(savedErr, 2); close(savedErr); }
    if (output >= 0) close(output);
    if (input >= 0) close(input);
#endif
    if (result != 0 && error) *error = [NSError errorWithDomain:@"KAGURA.Setup" code:result
        userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Setup failed (exit %d). Export setup.log from Recovery.", result]}];
    return result == 0;
}
@end
