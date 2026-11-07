#ifndef KAGURAURLAPI_h
#define KAGURAURLAPI_h

#import <Foundation/Foundation.h>

// Version 1: host-side kagura:// actions that do not need private router state.
// The host calls handle() before its built-in switch. Returning YES consumes the
// action; NO leaves it to the host.
typedef struct KAGURAURLAPI {
    int version;
    BOOL (*handle)(NSString *action, NSURLComponents *components);
} KAGURAURLAPI;

// Exported by the kagura-url extension.
const KAGURAURLAPI *kagura_url_api(void);

// Host callbacks used by the extension (defined in main.m).
void KAGURAImportWallpaper(NSString *source);
void KAGURAReloadWallpaper(void);
BOOL KAGURAImportLiveWallpaper(NSString *source);
void KAGURARunDpkgConfigure(void);
int  KAGURARepairPackages(void);
void KAGURAResetTweaks(void);

#endif
