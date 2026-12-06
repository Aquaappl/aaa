// Escapist guest runtime — the keychain.
//
// Apps name their own keychain access group (kSecAttrAccessGroup, "<their team>.<group>"), which
// the extension Escapist runs them in does not have: SecItem* failed with errSecMissingEntitlement
// (-34018; FirebaseAuth in the ToDo app and its widget, 2026-12-05). When a call fails so and names
// a group, it is made again without one, so the item goes to (or is found in) the extension's own
// default group. All guest apps share that group (the extension has no other).
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import "EKGuest.h"

static OSStatus (*pAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*pCopy)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*pUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus (*pDelete)(CFDictionaryRef);

static NSDictionary *EKWithoutGroup(CFDictionaryRef d)
{
    NSMutableDictionary *m = [(__bridge NSDictionary *)d mutableCopy];
    id group = m[(__bridge id)kSecAttrAccessGroup];
    if (group == nil) return nil;
    [m removeObjectForKey:(__bridge id)kSecAttrAccessGroup];
    ek_log_once("keychain", [[NSString stringWithFormat:@"access group %@ is not Escapist's; the default group is used", group] UTF8String]);
    return m;
}

static OSStatus ek_SecItemAdd(CFDictionaryRef a, CFTypeRef *r)
{
    OSStatus s = pAdd(a, r);
    NSDictionary *d = s == errSecMissingEntitlement ? EKWithoutGroup(a) : nil;
    return d ? pAdd((__bridge CFDictionaryRef)d, r) : s;
}

static OSStatus ek_SecItemCopyMatching(CFDictionaryRef q, CFTypeRef *r)
{
    OSStatus s = pCopy(q, r);
    NSDictionary *d = s == errSecMissingEntitlement ? EKWithoutGroup(q) : nil;
    return d ? pCopy((__bridge CFDictionaryRef)d, r) : s;
}

static OSStatus ek_SecItemUpdate(CFDictionaryRef q, CFDictionaryRef a)
{
    OSStatus s = pUpdate(q, a);
    if (s != errSecMissingEntitlement) return s;
    NSDictionary *dq = EKWithoutGroup(q) ?: (__bridge NSDictionary *)q, *da = EKWithoutGroup(a) ?: (__bridge NSDictionary *)a;
    return pUpdate((__bridge CFDictionaryRef)dq, (__bridge CFDictionaryRef)da);
}

static OSStatus ek_SecItemDelete(CFDictionaryRef q)
{
    OSStatus s = pDelete(q);
    NSDictionary *d = s == errSecMissingEntitlement ? EKWithoutGroup(q) : nil;
    return d ? pDelete((__bridge CFDictionaryRef)d) : s;
}

void ek_keychain_install(void)
{
    pAdd = SecItemAdd;
    pCopy = SecItemCopyMatching;
    pUpdate = SecItemUpdate;
    pDelete = SecItemDelete;
    ek_rebind((void *)SecItemAdd, (void *)ek_SecItemAdd);
    ek_rebind((void *)SecItemCopyMatching, (void *)ek_SecItemCopyMatching);
    ek_rebind((void *)SecItemUpdate, (void *)ek_SecItemUpdate);
    ek_rebind((void *)SecItemDelete, (void *)ek_SecItemDelete);
}
