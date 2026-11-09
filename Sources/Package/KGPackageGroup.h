#import <Foundation/Foundation.h>

// Shared container for the package-process boundary. Both the host app and
// LiveProcess.appex must carry this App Group in their provisioning profiles.
// The group holds only package-process scratch/status data; KAGURA's normal
// Documents tree stays where it is.
#define KGPackageGroupIdentifier @"group.jp.amania.kagura"

static inline NSURL *KGPackageGroupURL(void) {
    return [NSFileManager.defaultManager
        containerURLForSecurityApplicationGroupIdentifier:KGPackageGroupIdentifier];
}
