#pragma once

// Background touches during folder presentation or a native drag belong to
// SpringBoardHome (including second-finger folder dismissal), not edit exit.
static inline int KGHomeBackgroundMayEndEditing(int editing, int folderOpen, int dragging) {
    return editing && !folderOpen && !dragging;
}
