// dpkg family in-process glue.
//
// The dpkg sources (prebuilt into libsbhdpkg.a via the tools build) expose renamed
// entry points: dpkg_main, dpkg_deb_main, dpkg_query_main, dpkg_trigger_main,
// dpkg_split_main. The ExecBridge registry dlsym()s those names and calls them with
// (argc, argv, envp) — dpkg's main(int, const char *const *) simply ignores the
// third argument.
//
// sbh_system already lives in tools.c (routes /bin/sh -c through the bridge), so
// dpkg's maintainer-hook usage of system() resovles against it. This TU exists to
// give xcodegen a source to compile; the dpkg objects come in via OTHER_LDFLAGS.
// Keep at least one symbol so the object is not optimized away entirely.
__attribute__((visibility("default")))
int sbh_dpkg_glue_marker(void) { return 1; }
