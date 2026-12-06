// Escapist — private system API the host uses (declarations only).
#pragma once
#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <xpc/xpc.h>

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif
extern pid_t EKXPCConnectionGetPID(xpc_connection_t connection) __asm("_xpc_connection_get_pid");
extern void xpc_dictionary_set_mach_send(xpc_object_t dict, const char *key, mach_port_t port);
extern mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t dict, const char *key);
extern int fileport_makeport(int fd, mach_port_t *port);
extern int fileport_makefd(mach_port_t port);
extern char *_Nullable sandbox_extension_issue_file(const char *extension_class, const char *path, uint32_t flags);
#ifdef __cplusplus
}
#endif

@interface NSXPCListenerEndpoint (EKEndpoint)
- (xpc_endpoint_t)_endpoint;
- (void)_setEndpoint:(xpc_endpoint_t)endpoint;
@end

// FrontBoard / RunningBoard pieces used to watch guest processes (and get their exit status).
@interface EKRBSProcessExitContext : NSObject
@property (nonatomic, readonly) int legacyCode;
@end
@interface EKFBProcessExitContext : NSObject
@property (nonatomic, readonly, nullable) id underlyingContext;   // RBSProcessExitContext
@end

NS_ASSUME_NONNULL_END
