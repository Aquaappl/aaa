// Escapist — the one place that touches ZSign (C++). ZSign brings its own Mach-O structure
// definitions, which clash with <mach-o/loader.h>, so everything else stays in plain Objective-C.
#pragma once
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif
/// A signing identity from a .p12 and its password, or NULL.
void *EKZSignAssetCreate(const void *p12, int length, const char *password);
void EKZSignAssetFree(void *asset);
/// Signs one Mach-O file in place (all slices).
bool EKZSignFile(void *asset, const char *path, const char *bundleID);
#ifdef __cplusplus
}
#endif
