// Escapist — raw Mach message RPC between guests and the host kernel.
//
// A request is one complex Mach message with two descriptors: an out-of-line binary plist (the
// request dictionary) and an out-of-line port array (file ports or send rights). The reply has
// the same shape. A fresh reply port is made for every call and destroyed afterwards, so a call
// leaves no state behind in the caller (the fork emulation relies on that).
#pragma once

#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>

#define EK_RPC_MAGIC 0x454b5250u   // 'EKRP'

typedef struct {
    mach_msg_header_t head;
    mach_msg_body_t body;
    mach_msg_ool_descriptor_t data;
    mach_msg_ool_ports_descriptor_t ports;
    uint32_t magic;
    uint32_t op;
} ek_msg_t;

typedef struct {
    ek_msg_t msg;
    mach_msg_max_trailer_t trailer;
} ek_msg_rcv_t;

#ifdef __cplusplus
extern "C" {
#endif

// Encode/decode the payload. ek_decode returns a retained dictionary or NULL.
CFDataRef ek_encode(CFDictionaryRef dict);
CFDictionaryRef ek_decode(const void *bytes, size_t length);

// Client call. `ports` are sent with `disposition` (MACH_MSG_TYPE_COPY_SEND / MOVE_SEND).
// On success returns 0 and fills *reply (retained, may be NULL if the reply had no payload) and
// *rports / *nrports (vm_allocate'd array, free with ek_free_ports). Returns a Mach error code on
// transport failure.
kern_return_t ek_rpc(mach_port_t server, uint32_t op, CFDictionaryRef request,
                     const mach_port_t *ports, uint32_t nports, mach_msg_type_name_t disposition,
                     CFDictionaryRef *reply, mach_port_t **rports, uint32_t *nrports);
void ek_free_ports(mach_port_t *ports, uint32_t n, bool deallocateRights);

// Server side: send a reply to a send-once right.
kern_return_t ek_rpc_reply(mach_port_t replyPort, uint32_t op, CFDictionaryRef payload,
                           const mach_port_t *ports, uint32_t nports, mach_msg_type_name_t disposition);

// Dictionary helpers (all tolerate NULL / wrong types).
int64_t ek_dict_int(CFDictionaryRef d, const char *key, int64_t fallback);
bool ek_dict_bool(CFDictionaryRef d, const char *key);
// Copies a string value into buf; returns false if absent.
bool ek_dict_string(CFDictionaryRef d, const char *key, char *buf, size_t size);
CFTypeRef ek_dict_get(CFDictionaryRef d, const char *key);
void ek_dict_set_int(CFMutableDictionaryRef d, const char *key, int64_t value);
void ek_dict_set_bool(CFMutableDictionaryRef d, const char *key, bool value);
void ek_dict_set_string(CFMutableDictionaryRef d, const char *key, const char *value);
void ek_dict_set(CFMutableDictionaryRef d, const char *key, CFTypeRef value);
CFMutableDictionaryRef ek_dict_new(void);
// A C string array → CFArray of strings (NULL-terminated input).
CFArrayRef ek_strv_to_array(char *const *strv);

#ifdef __cplusplus
}
#endif
