#import <Foundation/Foundation.h>

// Symbols the host entry point (main.m) shares with the files split out of it.

/// Appends a line to kagura.log (and stderr when KAGURA_LOG_STDERR is set).
void CLOG(const char *format, ...);

/// Hook engine entry points resolved from the "ellekit" extension.
extern void (*g_ek_MSHookFunction)(void *, void *, void **);
extern void (*g_ek_MSHookMessageEx)(Class, SEL, void *, void **);
extern void *(*g_ek_MSFindSymbol)(void *, const char *);
extern void *(*g_ek_MSGetImageByName)(const char *);
/// Hooks installed and hooks whose target was missing while tweaks loaded.
extern int g_tweak_hook_count;
extern int g_tweak_hook_missing;

// Tweak host (Tweaks/KGTweakHost.m)
int sbh_load_tweaks(void);
void sbh_notify_springboard_class(void);
void sbh_notify_front_application(id application);
void sbh_clear_tweak_pending(void);

// Home (main.m)
BOOL sbh_editing_now(void);
