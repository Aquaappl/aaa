#pragma once
#include <stdio.h>
#include <string.h>

// Mobile preferences are shared device state, not a guest data container.
// Keep missing-file reads in the virtual namespace too (never real /var/mobile).
static inline const char *KGMapSharedPreferencesPath(const char *path, const char *root,
                                                    char *buffer, size_t size) {
    if (!path || !root || !root[0] || !buffer || !size) return NULL;
    const char *p = path;
    if (!strncmp(p, "/private/var/", 13)) p += 8;
    const char *prefix = "/var/mobile/Library/Preferences";
    size_t length = strlen(prefix);
    if (strncmp(p, prefix, length) || (p[length] && p[length] != '/')) return NULL;
    int written = snprintf(buffer, size, "%s%s", root, p);
    return written >= 0 && (size_t)written < size ? buffer : NULL;
}
