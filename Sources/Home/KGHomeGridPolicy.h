#pragma once
typedef struct { unsigned short columns; unsigned short rows; } KGGridSize;

// Native SBHIconModel falls back to a folder-sized 3x3 grid when its delegate
// has not been wired yet. Only replace that bootstrap fallback for the root.
static inline KGGridSize KGHomeRootGridFallback(KGGridSize native, int root, int hasDelegate) {
    if (root && !hasDelegate && native.columns == 3 && native.rows == 3)
        return (KGGridSize){4, 6};
    return native;
}
