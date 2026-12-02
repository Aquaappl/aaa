//
//  tools.c
//  KAGURA
//
//  Exported entry points for the converted Unix tool dylib (KGTools.framework). Each tool
//  keeps its original main() renamed to <tool>_main; the ExecBridge registers these under
//  their logical bootstrap paths (/var/jb/usr/bin/dpkg, /bin/sh, ...).
//
//  All tool sources are compiled with hidden visibility so cross-tool globals cannot
//  collide inside the single dylib; only these entry points are exported.
//

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

/* Early-exit breadcrumb: this framework is load-linked into the host app, so
 * its initializers run before the app's own; a silent exit(0) during them is
 * otherwise untraceable (no crash report, no kagura.log). */
__attribute__((constructor(101)))
static void kg_tools_ctor_mark(void) {
    const char* t = getenv("TMPDIR"); if (!t) t = "/tmp";
    char p[512]; snprintf(p, sizeof(p), "%s/kagura-early.log", t);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, "ctor KGTools\n", 13);
    close(fd);
}

/* In-process bridge API from the host binary (hostapp links Contacts
 * the bridge; these resolve at dlopen time against the app's exports). */
extern int KGExecBridgePosixSpawn(pid_t *pid, const char *path,
                                   const void *file_actions, const void *attr,
                                   char *const argv[], char *const envp[]);
extern int KGExecBridgeWaitPid(pid_t pid, int *status, int options);

/* dash (Procursus's /bin/sh; sources vendored from dash-0.5.12) */
extern int dash_main(int argc, char **argv);

/* busybox (sources vendored from busybox-1.36.1; main renamed busybox_main).
 * The applet name is argv[0]/argv[1] just like the standalone binary:
 *   busybox_main(2, {"busybox","ls","/"}) runs `busybox ls /`. */
extern int busybox_main(int argc, char **argv);

__attribute__((visibility("default")))
int busy_entry(int argc, char **argv) {
    return busybox_main(argc, argv);
}

__attribute__((visibility("default")))
int sh_main(int argc, char **argv, char **envp) {
    (void)envp;    // dash reads the environment through libc getenv (h_getenv covers it)
    return dash_main(argc, argv);
}

__attribute__((visibility("default")))
int dash_entry(int argc, char **argv, char **envp) {
    (void)envp;
    return dash_main(argc, argv);
}

/* dash's in-process fork child bookkeeping (Tools/dash-src/init.h). The host
 * bridge runs the fork child inline, so dash must not reset the shared shell
 * state that belongs to the parent. */
extern int dash_emulated_child;

__attribute__((visibility("default")))
void dash_emulated_child_enter(void) {
    dash_emulated_child++;
}

__attribute__((visibility("default")))
void dash_emulated_child_leave(void) {
    if (dash_emulated_child > 0) dash_emulated_child--;
}

/* system() is marked unavailable in the iOS SDK headers; the tool code is compiled with
 * -Dsystem=sbh_system, which routes through the in-process bridge: spawn /var/jb/bin/sh -c
 * (the dash dylib) and wait for it. Return convention: wait-status (like libc system). */
__attribute__((visibility("default")))
int sbh_system(const char *command) {
    if (!command || !command[0]) return 1 << 8;
    char *cargv[4] = { "sh", "-c", (char *)command, NULL };
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    pid_t pid = -1;
    int r = KGExecBridgePosixSpawn(&pid, "/var/jb/bin/sh", &fa, NULL, cargv, NULL);
    posix_spawn_file_actions_destroy(&fa);
    if (r != 0) return -1;
    int st = 0;
    KGExecBridgeWaitPid(pid, &st, 0);
    return st;
}
