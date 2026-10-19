#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <mach/mach.h>
#include <mach-o/loader.h>

#ifdef __arm64__
typedef struct mach_header_64 mach_header_u;
typedef struct segment_command_64 segment_command_u;
typedef struct section_64 section_u;
typedef struct nlist_64 nlist_u;
#define LC_SEGMENT_U LC_SEGMENT_64
#else
typedef struct mach_header mach_header_u;
typedef struct segment_command segment_command_u;
typedef struct section section_u;
typedef struct nlist nlist_u;
#define LC_SEGMENT_U LC_SEGMENT
#endif

const char *litehook_locate_dsc(void);

void *litehook_find_symbol(const mach_header_u *header, const char *symbolName);
void *litehook_find_symbol_file(const mach_header_u *header, const char *symbolName);
void *litehook_find_dsc_symbol(const char *imagePath, const char *symbolName);
kern_return_t litehook_hook_function(void *source, void *target);

#define LITEHOOK_REBIND_GLOBAL NULL
void litehook_rebind_symbol(const mach_header_u *targetHeader, void *replacee, void *replacement, bool (*exceptionFilter)(const mach_header_u *header));

// Fixed-size records written by the dyld add-image callback. The callback deliberately
// performs no Objective-C, symbolication, or logging; consumers can drain records later.
typedef struct {
	const mach_header_u *imageHeader;
	const void *replacement;
} litehook_rebind_event_t;

typedef struct {
	uint64_t attempts;
	uint64_t sourceHeaderMisses;
	uint64_t registered;
	uint64_t addImageCallbacks;
	uint64_t rebindApplications;
	uint64_t sectionMatches;
	uint64_t writes;
	uint64_t unprotectFailures;
} litehook_rebind_stats_t;

uint32_t litehook_copy_rebind_events(litehook_rebind_event_t *out, uint32_t capacity,
									 uint64_t *totalWritten);
void litehook_get_rebind_stats(litehook_rebind_stats_t *out);

bool os_tpro_is_supported(void);
void os_thread_self_restrict_tpro_to_rw(void);
void os_thread_self_restrict_tpro_to_ro(void);

typedef struct {
    const mach_header_u *sourceHeader;
    void *replacee;
    void *replacement;
    bool (*exceptionFilter)(const mach_header_u *header);
} global_rebind;

extern uint32_t gRebindCount;
extern global_rebind *gRebinds;
