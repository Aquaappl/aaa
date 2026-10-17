//
//  tools.c
//  SBHost
//
//  Exported entry points for the converted Unix tool dylib (SBHTools.framework). Each tool
//  keeps its original main() renamed to <tool>_main; the ExecBridge registers these under
//  their logical bootstrap paths (/var/jb/usr/bin/dpkg, /bin/sh, ...).
//
//  All tool sources are compiled with hidden visibility so cross-tool globals cannot
//  collide inside the single dylib; only these entry points are exported.
//

#include <string.h>

/* dash (Procursus's /bin/sh; sources vendored from dash-0.5.12) */
extern int dash_main(int argc, char **argv);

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
