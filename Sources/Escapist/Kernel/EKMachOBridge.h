// Escapist — C declarations of the LiveContainer Mach-O helpers (LCMachOUtils.m), usable from
// Objective-C++ without importing LCMachOUtils.h (which uses @import).
#pragma once
#include <mach-o/loader.h>
#include <stdbool.h>
#include <stdint.h>
#ifdef __OBJC__
#import <Foundation/Foundation.h>
#endif

#define PATCH_EXEC_RESULT_NO_SPACE_FOR_TWEAKLOADER 1
#define PATCH_EXEC_RESULT_SEG_COUNT_MISMATCH 2
#define PATCH_EXEC_RESULT_MISALIGNED_LINKEDIT_STRING_POOL 4

#ifdef __cplusplus
extern "C" {
#endif
typedef void (^LCParseMachOCallback)(const char *path, struct mach_header_64 *header, int fd, void *filePtr);
NSString *LCParseMachO(const char *path, bool readOnly, NS_NOESCAPE LCParseMachOCallback callback);
int LCPatchExecSlice(const char *path, struct mach_header_64 *header, bool doInject);
NSString *LCPatchMachOFixupARM64eSlice(const char *path);
NSString *getEntitlementXML(struct mach_header_64 *header, void **entitlementXMLPtrOut);
bool checkCodeSignature(const char *path);
#ifdef __cplusplus
}
#endif
