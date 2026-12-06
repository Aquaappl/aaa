// Escapist — raw Mach message RPC (see EKRPC.h).
#include "EKRPC.h"
#include <string.h>

CFDataRef ek_encode(CFDictionaryRef dict)
{
    if (dict == NULL) return NULL;
    return CFPropertyListCreateData(kCFAllocatorDefault, dict, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
}

CFDictionaryRef ek_decode(const void *bytes, size_t length)
{
    if (bytes == NULL || length == 0) return NULL;
    CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, (const UInt8 *)bytes, (CFIndex)length, kCFAllocatorNull);
    if (data == NULL) return NULL;
    CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data, kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    if (plist != NULL && CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
        CFRelease(plist);
        return NULL;
    }
    return (CFDictionaryRef)plist;
}

static void ek_fill(ek_msg_t *m, uint32_t op, CFDataRef data, const mach_port_t *ports, uint32_t nports,
                    mach_msg_type_name_t disposition)
{
    m->body.msgh_descriptor_count = 2;
    m->data.type = MACH_MSG_OOL_DESCRIPTOR;
    m->data.copy = MACH_MSG_VIRTUAL_COPY;
    m->data.deallocate = FALSE;
    m->data.address = data ? (void *)CFDataGetBytePtr(data) : NULL;
    m->data.size = data ? (mach_msg_size_t)CFDataGetLength(data) : 0;
    m->ports.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
    m->ports.copy = MACH_MSG_PHYSICAL_COPY;
    m->ports.deallocate = FALSE;
    m->ports.disposition = disposition ? disposition : MACH_MSG_TYPE_COPY_SEND;
    m->ports.address = (nports && ports) ? (void *)ports : NULL;
    m->ports.count = (nports && ports) ? nports : 0;
    m->magic = EK_RPC_MAGIC;
    m->op = op;
}

kern_return_t ek_rpc(mach_port_t server, uint32_t op, CFDictionaryRef request,
                     const mach_port_t *ports, uint32_t nports, mach_msg_type_name_t disposition,
                     CFDictionaryRef *reply, mach_port_t **rports, uint32_t *nrports)
{
    if (reply) *reply = NULL;
    if (rports) *rports = NULL;
    if (nrports) *nrports = 0;
    if (!MACH_PORT_VALID(server)) return MACH_SEND_INVALID_DEST;

    mach_port_t rp = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &rp);
    if (kr != KERN_SUCCESS) return kr;

    CFDataRef data = ek_encode(request);
    union {
        ek_msg_t send;
        ek_msg_rcv_t rcv;
    } buf;
    memset(&buf, 0, sizeof(buf));
    buf.send.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE) | MACH_MSGH_BITS_COMPLEX;
    buf.send.head.msgh_size = sizeof(ek_msg_t);
    buf.send.head.msgh_remote_port = server;
    buf.send.head.msgh_local_port = rp;
    buf.send.head.msgh_id = (mach_msg_id_t)op;
    ek_fill(&buf.send, op, data, ports, nports, disposition);

    kr = mach_msg(&buf.send.head, MACH_SEND_MSG | MACH_RCV_MSG, sizeof(ek_msg_t), sizeof(buf), rp,
                  MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (data) CFRelease(data);

    if (kr == KERN_SUCCESS) {
        ek_msg_t *r = &buf.rcv.msg;
        if (r->magic != EK_RPC_MAGIC || !(r->head.msgh_bits & MACH_MSGH_BITS_COMPLEX)) {
            mach_msg_destroy(&r->head);
            kr = MIG_BAD_ARGUMENTS;
        } else {
            if (r->data.address && r->data.size) {
                if (reply) *reply = ek_decode(r->data.address, r->data.size);
                vm_deallocate(mach_task_self(), (vm_address_t)r->data.address, r->data.size);
            }
            if (r->ports.address && r->ports.count) {
                if (rports && nrports) {
                    *rports = (mach_port_t *)r->ports.address;
                    *nrports = r->ports.count;
                } else {
                    ek_free_ports((mach_port_t *)r->ports.address, r->ports.count, true);
                }
            }
        }
    }
    mach_port_mod_refs(mach_task_self(), rp, MACH_PORT_RIGHT_RECEIVE, -1);
    return kr;
}

void ek_free_ports(mach_port_t *ports, uint32_t n, bool deallocateRights)
{
    if (ports == NULL) return;
    if (deallocateRights) {
        for (uint32_t i = 0; i < n; i++) {
            if (MACH_PORT_VALID(ports[i])) mach_port_deallocate(mach_task_self(), ports[i]);
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)ports, n * sizeof(mach_port_t));
}

kern_return_t ek_rpc_reply(mach_port_t replyPort, uint32_t op, CFDictionaryRef payload,
                           const mach_port_t *ports, uint32_t nports, mach_msg_type_name_t disposition)
{
    if (!MACH_PORT_VALID(replyPort)) return MACH_SEND_INVALID_DEST;
    CFDataRef data = ek_encode(payload);
    ek_msg_t m;
    memset(&m, 0, sizeof(m));
    m.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0) | MACH_MSGH_BITS_COMPLEX;
    m.head.msgh_size = sizeof(ek_msg_t);
    m.head.msgh_remote_port = replyPort;
    m.head.msgh_local_port = MACH_PORT_NULL;
    m.head.msgh_id = (mach_msg_id_t)(op + 100);
    ek_fill(&m, op, data, ports, nports, disposition);
    kern_return_t kr = mach_msg(&m.head, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(m), 0, MACH_PORT_NULL, 2000, MACH_PORT_NULL);
    if (data) CFRelease(data);
    if (kr != KERN_SUCCESS) {
        // the send-once right is still ours on failure; drop it
        mach_port_deallocate(mach_task_self(), replyPort);
    }
    return kr;
}

CFTypeRef ek_dict_get(CFDictionaryRef d, const char *key)
{
    if (d == NULL || key == NULL) return NULL;
    CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFTypeRef v = CFDictionaryGetValue(d, k);
    CFRelease(k);
    return v;
}

int64_t ek_dict_int(CFDictionaryRef d, const char *key, int64_t fallback)
{
    CFTypeRef v = ek_dict_get(d, key);
    if (v == NULL) return fallback;
    if (CFGetTypeID(v) == CFNumberGetTypeID()) {
        int64_t n = fallback;
        CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &n);
        return n;
    }
    if (CFGetTypeID(v) == CFBooleanGetTypeID()) return CFBooleanGetValue((CFBooleanRef)v) ? 1 : 0;
    return fallback;
}

bool ek_dict_bool(CFDictionaryRef d, const char *key)
{
    return ek_dict_int(d, key, 0) != 0;
}

bool ek_dict_string(CFDictionaryRef d, const char *key, char *buf, size_t size)
{
    CFTypeRef v = ek_dict_get(d, key);
    if (v == NULL || CFGetTypeID(v) != CFStringGetTypeID() || size == 0) return false;
    return CFStringGetCString((CFStringRef)v, buf, (CFIndex)size, kCFStringEncodingUTF8);
}

CFMutableDictionaryRef ek_dict_new(void)
{
    return CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

void ek_dict_set(CFMutableDictionaryRef d, const char *key, CFTypeRef value)
{
    if (d == NULL || key == NULL || value == NULL) return;
    CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFDictionarySetValue(d, k, value);
    CFRelease(k);
}

void ek_dict_set_int(CFMutableDictionaryRef d, const char *key, int64_t value)
{
    CFNumberRef n = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &value);
    ek_dict_set(d, key, n);
    CFRelease(n);
}

void ek_dict_set_bool(CFMutableDictionaryRef d, const char *key, bool value)
{
    ek_dict_set(d, key, value ? kCFBooleanTrue : kCFBooleanFalse);
}

void ek_dict_set_string(CFMutableDictionaryRef d, const char *key, const char *value)
{
    if (value == NULL) return;
    CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, value, kCFStringEncodingUTF8);
    if (s == NULL) return;
    ek_dict_set(d, key, s);
    CFRelease(s);
}

CFArrayRef ek_strv_to_array(char *const *strv)
{
    CFMutableArrayRef a = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
    for (int i = 0; strv && strv[i]; i++) {
        CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, strv[i], kCFStringEncodingUTF8);
        if (s == NULL) s = CFStringCreateWithCString(kCFAllocatorDefault, strv[i], kCFStringEncodingISOLatin1);
        if (s) { CFArrayAppendValue(a, s); CFRelease(s); }
    }
    return a;
}
