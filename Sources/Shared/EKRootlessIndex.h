// Escapist — rootless packages offered as roothide ones (the loader's "Rootless packages" switch).
#pragma once
#include <stdbool.h>

/// The switch: this file in the jbroot exists while the mode is on.
#define EK_ROOTLESS_MODE_FLAG "/var/lib/escapist/rootless-mode"

/// What the Patcher-converted package needs before it is unpacked (AutoPatches mode).
#define EK_ROOTLESS_PREDEPENDS "rootless-compat (>= 0.9), com.roothide.patcher"

/// Rewrites an apt Packages index in place. convert: each rootless (iphoneos-arm64) package that has
/// no roothide (iphoneos-arm64e) build in the same index is listed as iphoneos-arm64e, pre-depending on
/// rootless-compat and RootHide Patcher, and marked "X-Escapist-Rootless: yes"; Procursus' own packages
/// and ellekit/oldabi stay as they are (Patcher refuses them). !convert: undoes exactly that.
/// Returns the number of packages changed, or -1 if the file could not be read or written.
int ek_rootless_index_rewrite(const char *path, bool convert);

/// Whether a path is an apt Packages index (…/var/lib/apt/lists|sileolists/…_Packages).
bool ek_rootless_is_index(const char *path);
/// Every downloaded index in the jbroot (lists and sileolists): returns packages changed or -1 on rewrite failure. *files counts successful rewrites.
int ek_rootless_index_rewrite_all(const char *jbroot, bool convert, int *files);
