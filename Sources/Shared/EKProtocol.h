// Escapist — the protocol between the host (Escapist.app, the "kernel") and its guests (every
// program running inside a LiveProcess extension instance).
//
// One guest process = one LiveProcess extension process. The host starts it with an NSExtension
// request whose userInfo carries an XPC endpoint and a one-time token; the guest checks in over
// that XPC connection once (EK_XPC_*), receiving its spawn information, its file descriptors,
// sandbox extensions for the host's data folders and a send right to the kernel's Mach port.
// After that every request is a raw Mach message (EKRPC.h): no library state is involved, which
// matters because the fork emulation rolls the guest's memory back to the moment of fork().
#pragma once

#include <stdint.h>

#define EK_LIVEPROCESS_BUNDLE_SUFFIX   ".LiveProcess"     // appended to the host's bundle id
#define EK_USERINFO_ENDPOINT           "ek.endpoint"      // NSXPCListenerEndpoint
#define EK_USERINFO_TOKEN              "ek.token"         // NSString

// XPC check-in (guest → host, once per process)
#define EK_XPC_KEY_OP                  "op"
#define EK_XPC_OP_CHECKIN              "checkin"
#define EK_XPC_KEY_TOKEN               "token"
#define EK_XPC_KEY_INFO                "info"             // data: binary plist (EK_INFO_*)
#define EK_XPC_KEY_FDS                 "fds"              // array of xpc fd objects, order = EK_INFO_FD_TARGETS
#define EK_XPC_KEY_PORT                "kport"            // mach send right to the kernel port
#define EK_XPC_KEY_SANDBOX             "sandbox"          // array of strings: sandbox extension tokens
#define EK_XPC_KEY_ERROR               "error"            // string

// Spawn information keys (EK_XPC_KEY_INFO)
#define EK_INFO_PID         "pid"
#define EK_INFO_PPID        "ppid"
#define EK_INFO_PGID        "pgid"
#define EK_INFO_SID         "sid"
#define EK_INFO_UID         "uid"
#define EK_INFO_EUID        "euid"
#define EK_INFO_SUID        "suid"
#define EK_INFO_GID         "gid"
#define EK_INFO_EGID        "egid"
#define EK_INFO_SGID        "sgid"
#define EK_INFO_PATH        "path"        // executable, real path
#define EK_INFO_ARGV        "argv"
#define EK_INFO_ENV         "env"         // array of "KEY=VALUE"
#define EK_INFO_CWD         "cwd"
#define EK_INFO_FD_TARGETS  "fdTargets"   // array of ints
#define EK_INFO_KIND        "kind"        // "cli" | "app"
#define EK_INFO_BUNDLE_ID   "bundleId"
#define EK_INFO_BUNDLE_PATH "bundlePath"
#define EK_INFO_HOME        "home"        // an app's data container
#define EK_INFO_JBROOT      "jbroot"      // real path of the jailbreak root (bootstrap)
#define EK_INFO_ROOTFS      "rootfs"      // real path standing in for the sandbox-denied parts of "/"
#define EK_INFO_LOGDIR      "logdir"      // where guests append their logs
#define EK_INFO_TWEAKS      "tweaks"      // bool: load ellekit's injector
#define EK_INFO_UMASK       "umask"
#define EK_INFO_BOOT        "boot"        // double: when the kernel started (seconds since 1970)
#define EK_INFO_LINKEDIT    "linkeditBypass" // bool: LiveContainer's iOS 27 linkedit check bypass

// Every request may carry EK_REQ_AS: while a guest emulates a fork() child, its requests act for
// that child (a reserved descendant of the caller), not for the process that sends them.
#define EK_REQ_AS "as"

// Raw RPC operations (EKRPC.h). Request/reply payloads are binary-plist dictionaries; every reply
// has "errno" (0 = success) and, where there is one, "ret".
enum {
    EK_OP_FORK_RESERVE = 1,  // {}                                  → {pid}       a child pid for fork()
    EK_OP_SPAWN,             // {path argv env cwd fdTargets pgroup setsid exec reserved resetids}
                             //   + ports: fileports in fdTargets order                → {pid}
    EK_OP_CHILD_EXIT,        // {pid status}  a fork() child that ended without exec
    EK_OP_WAIT,              // {pid options}                       → {pid status} (answered when ready)
    EK_OP_KILL,              // {pid sig}
    EK_OP_PROC_GET,          // {pid} or {realpid}                  → {pid ppid pgid sid uid euid gid egid
                             //                                         ruid rgid path name realpid argv}
    EK_OP_PROC_LIST,         // {}                                  → {pids}
    EK_OP_SETPGID,           // {pid pgid}
    EK_OP_SETSID,            // {}                                  → {ret: sid}
    EK_OP_SETCRED,           // {uid euid suid gid egid sgid}
    EK_OP_ENTITLEMENT,       // {pid key}  (pid may be a real pid)  → {value} (absent = none)
    EK_OP_PREPARE,           // {path}  sign a library (and its dependencies) before dlopen
    EK_OP_SVC_REGISTER,      // {name} + port: a send right         (a Mach service listener)
    EK_OP_SVC_LOOKUP,        // {name}                              → port (answered when registered)
    EK_OP_OPENPTY,           // {}                                  → ports: master, slave fileports; {name}
    EK_OP_LOG,               // {line}
    EK_OP_APPS,              // {generation}                        → {generation apps[{id name path data hidden badge?}]}
    EK_OP_OPEN_APP,          // {bundleId url?}
    EK_OP_SHELL,             // {action: "switcher" | "home" | "loader" | "respring" | "statusbar" (hidden)}
    EK_OP_SB_INFO,           // {}                                  → {wallpaper running[] jbroot}
    EK_OP_EXEC_NOTE,         // {} the caller is about to be replaced by exec (no exit status follows)
    EK_OP_TTY,               // {dev ino req …}  emulated terminals (see EKTTY.h)  → {…}
    EK_OP_EXIT,              // {status}  the caller is exiting (faster and surer than waiting for FrontBoard)
    EK_OP_NOW_PLAYING,       // {req …}  what an app is playing, for SpringBoard's widget (see EK_NP_*)
    EK_OP_UNINSTALL,         // {bundleId}  SpringBoard's Delete App: an imported app and its data → {} or {refused}
    EK_OP_BADGE,             // {value? (number | string; absent clears)} the caller's icon badge; {get:1} → {value}
    EK_OP_MAX
};

#define EK_LOADER_BUNDLE_ID  "org.aquaappl.escapist.loader"
#define EK_SPRINGBOARD_ID    "com.apple.springboard"
// EK_OP_OPEN_APP with a URL: the kernel leaves {url app time} in the app's Library/Caches under this
// name, and the app's guest runtime delivers it once the app is in front.
#define EK_SHORTCUT_FILE     "org.aquaappl.escapist.shortcuts.plist"
#define EK_OPEN_URL_FILE     "org.aquaappl.escapist.openurl.plist"
// Darwin notifications between Escapist and a guest app (the name ends with the app's bundle id):
//   openurl: a URL was left in EK_OPEN_URL_FILE (the app may already be running)
//   back: the navigation bar's ◀ (the app goes back a screen); back.handled: it did
// Escapist's navigation bar along the bottom of the screen (◀ ● ▢). Apps end above it; the home
// screen covers the whole screen and the bar lies over its bottom edge, with SpringBoardHome's dock
// moved up above it (Sources/SpringBoard/SBHomeLayout.m).
#define EK_NAV_BAR_HEIGHT    52
#define EK_NOTE_OPEN_URL     "org.aquaappl.escapist.openurl."
// The home screen's wallpaper picture (rootfs/var/mobile/Library/SpringBoard/Wallpaper.jpg) changed.
#define EK_NOTE_HOME_OPEN "org.aquaappl.escapist.home-open."
#define EK_NOTE_HOME_ZOOM "org.aquaappl.escapist.home-zoom."
#define EK_NOTE_WALLPAPER    "org.aquaappl.escapist.wallpaper"
#define EK_NOTE_BACK         "org.aquaappl.escapist.back."
#define EK_NOTE_BACK_HANDLED "org.aquaappl.escapist.back.handled."
// SpringBoard's status bar (Sources/SpringBoard/SBStatusBar.m): SpringBoard draws UIKit's status bar in
// a remote CAContext and gives Escapist its id (EK_OP_SHELL "statusbar-context" {id height}); Escapist
// shows it above everything. Escapist tells SpringBoard the colour and the height of iOS's bar in the
// notification's state: bits 0-3 the colour, bits 8-23 the height in quarter points.
#define EK_NOTE_STATUSBAR    "org.aquaappl.escapist.statusbar"
#define EK_SB_STATE_STYLE_MASK    0xfULL
#define EK_SB_STATE_LIGHT_TEXT    0ULL
#define EK_SB_STATE_DARK_TEXT     1ULL
#define EK_SB_STATE_HEIGHT_SHIFT  8

// EK_OP_NOW_PLAYING requests ("req"). Apps report what MPNowPlayingInfoCenter is told; SpringBoard
// long-polls for changes and sends remote commands back, which the app long-polls for.
#define EK_NP_SET       "set"       // app: {info{title artist album duration elapsed rate} artwork(data) state}
#define EK_NP_CLEAR     "clear"     // app: nothing is playing any more
#define EK_NP_GET       "get"       // SpringBoard: {generation} → {generation pid bundleId info artwork state} (answered on change)
#define EK_NP_COMMAND   "command"   // SpringBoard: {pid command}  play | pause | toggle | next | previous
#define EK_NP_COMMANDS  "commands"  // app: → {command} (answered when SpringBoard sends one)

// EK_OP_TTY requests ("req"). A terminal is a pair of socket ends the kernel joins with a line
// discipline; a guest names the descriptor it means by the socket's st_dev / st_ino.
#define EK_TTY_PROBE     "probe"     // → {tty side name}            (ENOTTY if not a terminal)
#define EK_TTY_GETATTR   "getattr"   // → {termios: data}
#define EK_TTY_SETATTR   "setattr"   // {termios: data, when: TCSANOW|TCSADRAIN|TCSAFLUSH}
#define EK_TTY_GETWINSZ  "getwinsz"  // → {winsz: data}
#define EK_TTY_SETWINSZ  "setwinsz"  // {winsz: data}  (SIGWINCH to the foreground group)
#define EK_TTY_GETPGRP   "getpgrp"   // → {pgrp}
#define EK_TTY_SETPGRP   "setpgrp"   // {pgrp}
#define EK_TTY_SCTTY     "sctty"     // make it the caller's controlling terminal
#define EK_TTY_NOTTY     "notty"     // TIOCNOTTY
#define EK_TTY_CTTY      "ctty"      // {} → ports: [slave fileport] {name}  (open("/dev/tty"))
#define EK_TTY_FLUSH     "flush"     // {queue}
#define EK_TTY_SID       "sid"       // → {sid}
