#import "KGBetaPolicy.h"
#import "KGBetaConfig.h"
#import <Security/Security.h>
#import <math.h>
#import <stdlib.h>

static NSString *const KGBetaKeychainService = @"jp.amania.kagura.beta";
static NSString *const KGBetaConsentKey = @"KAGURA_BETA_TELEMETRY_CONSENT";
static NSString *const KGBetaInstallIDFallbackKey = @"KAGURA_BETA_INSTALL_ID";

static NSDictionary *KGBetaKeychainQuery(NSString *account) {
    return @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: KGBetaKeychainService,
        (__bridge id)kSecAttrAccount: account,
    };
}

static NSData *KGBetaKeychainRead(NSString *account) {
    NSMutableDictionary *query = [KGBetaKeychainQuery(account) mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess || !result) return nil;
    return CFBridgingRelease(result);
}

static BOOL KGBetaKeychainWrite(NSString *account, NSData *data) {
    NSDictionary *query = KGBetaKeychainQuery(account);
    NSDictionary *values = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    };
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)values);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *add = [query mutableCopy];
        [add addEntriesFromDictionary:values];
        status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
    return status == errSecSuccess;
}

static void KGBetaKeychainDelete(NSString *account) {
    SecItemDelete((__bridge CFDictionaryRef)KGBetaKeychainQuery(account));
}

static NSNumber *KGBetaKeychainNumber(NSString *account) {
    NSData *data = KGBetaKeychainRead(account);
    if (!data) return nil;
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return string.length ? @(string.doubleValue) : nil;
}

static void KGBetaKeychainNumberWrite(NSString *account, double value) {
    NSString *string = [NSString stringWithFormat:@"%.6f", value];
    KGBetaKeychainWrite(account, [string dataUsingEncoding:NSUTF8StringEncoding]);
}

static BOOL KGBetaKeychainFlag(NSString *account) {
    NSData *data = KGBetaKeychainRead(account);
    return data.length > 0 && [data isEqualToData:[@"1" dataUsingEncoding:NSUTF8StringEncoding]];
}

static void KGBetaKeychainFlagWrite(NSString *account, BOOL value) {
    KGBetaKeychainWrite(account, [value ? @"1" : @"0" dataUsingEncoding:NSUTF8StringEncoding]);
}

static NSString *KGBetaBetaDirectory(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Beta"];
}

@implementation KGBetaPolicy

+ (NSDate *)expirationDate {
    static NSDate *date;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *text = KGBETA_EXPIRES;
        if (!text.length) return;
        NSISO8601DateFormatter *formatter = [NSISO8601DateFormatter new];
        formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime;
        date = [formatter dateFromString:text];
    });
    return date;
}

+ (void)recordLaunch {
    if (![self expirationDate]) return;
    NSDate *now = [NSDate date];
    double stamp = now.timeIntervalSince1970;
    NSNumber *first = KGBetaKeychainNumber(@"firstSeen");
    if (!first) {
        KGBetaKeychainNumberWrite(@"firstSeen", stamp);
        [NSUserDefaults.standardUserDefaults setDouble:stamp forKey:@"KAGURA_BETA_FIRST_SEEN"];
    }
    NSNumber *last = KGBetaKeychainNumber(@"lastSeen");
    BOOL rolledBack = last && stamp + 24.0 * 60.0 * 60.0 < last.doubleValue;
    if (rolledBack) {
        KGBetaKeychainFlagWrite(@"tampered", YES);
    } else if (KGBetaKeychainFlag(@"tampered")) {
        // A clock glitch should not lock the tester out forever. Recover once
        // the clock is sane again and still inside the beta window.
        NSDate *expiration = [self expirationDate];
        if (!expiration || stamp <= expiration.timeIntervalSince1970)
            KGBetaKeychainFlagWrite(@"tampered", NO);
    }
    KGBetaKeychainNumberWrite(@"lastSeen", stamp);
    [NSUserDefaults.standardUserDefaults setDouble:stamp forKey:@"KAGURA_BETA_LAST_SEEN"];
}

+ (KGBetaState)state {
#if DEBUG
    if (getenv("KAGURA_BETA_FORCE_EXPIRED")) return KGBetaStateExpired;
    if (getenv("KAGURA_BETA_FORCE_TAMPERED")) return KGBetaStateTampered;
#endif
    if (![self expirationDate]) return KGBetaStateUnconfigured;
    if (KGBetaKeychainFlag(@"tampered")) return KGBetaStateTampered;
    NSTimeInterval remaining = [[self expirationDate] timeIntervalSinceNow];
    if (remaining <= 0) return KGBetaStateExpired;
    if (remaining <= 7.0 * 24.0 * 60.0 * 60.0) return KGBetaStateExpiringSoon;
    return KGBetaStateActive;
}

+ (NSInteger)daysRemaining {
    NSTimeInterval remaining = [[self expirationDate] timeIntervalSinceNow];
    if (remaining <= 0) return 0;
    return (NSInteger)ceil(remaining / (24.0 * 60.0 * 60.0));
}

+ (NSString *)stateName {
    switch ([self state]) {
        case KGBetaStateActive: return @"active";
        case KGBetaStateExpiringSoon: return @"expiringSoon";
        case KGBetaStateExpired: return @"expired";
        case KGBetaStateTampered: return @"tampered";
        default: return @"unconfigured";
    }
}

+ (NSString *)versionString {
    NSDictionary *info = NSBundle.mainBundle.infoDictionary;
    NSString *version = info[@"CFBundleShortVersionString"] ?: @"0";
    NSString *build = info[@"CFBundleVersion"] ?: @"0";
    return [NSString stringWithFormat:@"%@ (%@)", version, build];
}

+ (NSString *)installID {
    NSData *data = KGBetaKeychainRead(@"installID");
    if (data.length) {
        NSString *value = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (value.length) return value;
    }
    NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:KGBetaInstallIDFallbackKey];
    if (!value.length) value = NSUUID.UUID.UUIDString;
    KGBetaKeychainWrite(@"installID", [value dataUsingEncoding:NSUTF8StringEncoding]);
    [NSUserDefaults.standardUserDefaults setObject:value forKey:KGBetaInstallIDFallbackKey];
    return value;
}

+ (void)resetInstallID {
    KGBetaKeychainDelete(@"installID");
    [NSUserDefaults.standardUserDefaults removeObjectForKey:KGBetaInstallIDFallbackKey];
    [self installID];
}

+ (NSDictionary *)status {
    NSDate *expiration = [self expirationDate];
    NSISO8601DateFormatter *formatter = [NSISO8601DateFormatter new];
    formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime;
    id consent = [NSUserDefaults.standardUserDefaults objectForKey:KGBetaConsentKey];
    return @{
        @"channel": KGBETA_CHANNEL,
        @"state": [self stateName],
        @"version": [self versionString],
        @"expires": expiration ? [formatter stringFromDate:expiration] : @"",
        @"daysRemaining": @([self daysRemaining]),
        @"telemetry": @(consent ? [consent boolValue] : NO),
        @"telemetryAsked": @(consent != nil),
        @"installID": [self installID],
        @"firmwareURL": KGBETA_FIRMWARE_URL,
        @"language": KGBetaLanguageCode(),
    };
}

+ (void)writeStatus {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *directory = KGBetaBetaDirectory();
    [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
    NSData *data = [NSJSONSerialization dataWithJSONObject:[self status]
                                                   options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                     error:nil];
    if (data) [data writeToFile:[directory stringByAppendingPathComponent:@"status.json"] atomically:YES];
}

@end
