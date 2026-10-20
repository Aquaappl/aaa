//
//  KGRuntime.h
//  KAGURA
//
//  Environment lookup for the KAGURA_* variables. The project was renamed from SBHost, and
//  existing scripts/CI still export SBHOST_*, so the legacy name is accepted as a fallback.
//
#ifndef KGRuntime_h
#define KGRuntime_h

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline const char *KGRGetenv(const char *name) {
    const char *value = getenv(name);
    if (value) return value;
    if (name && strncmp(name, "KAGURA_", 7) == 0) {
        static _Thread_local char legacy[192];
        snprintf(legacy, sizeof legacy, "SBHOST_%s", name + 7);
        return getenv(legacy);
    }
    return NULL;
}

#endif /* KGRuntime_h */
