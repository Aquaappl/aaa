// Minimal Cephei-compatible shim for KAGURA.
//
// Tweaks link libCephei / Cephei.framework for HBPreferences, HBRespringController
// and the legacy HBLog* helpers. None of that exists on a stock device, so the
// host bridges this dylib into the emulated rootless paths:
//   /var/jb/usr/lib/libCephei.dylib
//   /var/jb/Library/Frameworks/Cephei.framework/Cephei
//   /var/jb/Library/Frameworks/CepheiPrefs.framework/CepheiPrefs
//   /var/jb/Library/Frameworks/CepheiUI.framework/CepheiUI
//
// Preferences live in the same shared location the host exposes to preference
// bundles ($HOME/Documents/bindfs/var/mobile/Library/Preferences), so a tweak's
// settings bundle and the tweak itself read one file.
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <notify.h>

#pragma mark - Logging helpers

void HBLog(NSString *format, ...);
void HBLogDebug(NSString *format, ...);
void HBLogInfo(NSString *format, ...);
void HBLogWarn(NSString *format, ...);
void HBLogError(NSString *format, ...);

static void KGCepheiLogv(NSString *level, NSString *format, va_list args) {
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    NSLog(@"[cephei/%@] %@", level, message);
}
#define KG_CEPHI_LOG_FN(name, level) \
    void name(NSString *format, ...) { \
        va_list args; va_start(args, format); \
        KGCepheiLogv(level, format, args); \
        va_end(args); \
    }
KG_CEPHI_LOG_FN(HBLog, @"log")
KG_CEPHI_LOG_FN(HBLogDebug, @"debug")
KG_CEPHI_LOG_FN(HBLogInfo, @"info")
KG_CEPHI_LOG_FN(HBLogWarn, @"warn")
KG_CEPHI_LOG_FN(HBLogError, @"error")

NSString *const HBPreferencesDidChangeNotification = @"HBPreferencesDidChangeNotification";

#pragma mark - Paths

static NSString *KGCepheiPreferencesDirectory(void) {
    const char *home = getenv("HOME");
    if (!home) return NSTemporaryDirectory();
    return [[NSString stringWithUTF8String:home]
        stringByAppendingPathComponent:@"Documents/bindfs/var/mobile/Library/Preferences"];
}
static NSString *KGCepheiPreferencesPath(NSString *identifier) {
    return [KGCepheiPreferencesDirectory() stringByAppendingPathComponent:
        [identifier stringByAppendingPathExtension:@"plist"]];
}
static NSString *KGCepheiNotificationName(NSString *identifier) {
    return [@"com.hbang.cephei.preferences." stringByAppendingString:identifier ?: @"default"];
}

#pragma mark - HBPreferences

typedef NS_ENUM(NSInteger, KGCepheiRegistrationKind) {
    KGCepheiRegistrationObject,
    KGCepheiRegistrationInteger,
    KGCepheiRegistrationUnsigned,
    KGCepheiRegistrationFloat,
    KGCepheiRegistrationDouble,
    KGCepheiRegistrationBool,
};

@interface HBPreferences : NSObject
+ (instancetype)preferencesForIdentifier:(NSString *)identifier;
+ (instancetype)preferencesWithIdentifier:(NSString *)identifier;   // legacy spelling
- (instancetype)initWithIdentifier:(NSString *)identifier NS_DESIGNATED_INITIALIZER;
@property (nonatomic, copy, readonly) NSString *identifier;
@property (nonatomic, copy, readonly) NSMutableDictionary<NSString *, id> *defaults;

- (void)registerDefaults:(NSDictionary<NSString *, id> *)defaultValues;
- (NSDictionary<NSString *, id> *)dictionaryRepresentation;

- (id)objectForKey:(NSString *)key;
- (NSInteger)integerForKey:(NSString *)key;
- (NSUInteger)unsignedIntegerForKey:(NSString *)key;
- (CGFloat)floatForKey:(NSString *)key;
- (double)doubleForKey:(NSString *)key;
- (BOOL)boolForKey:(NSString *)key;

- (id)objectForKeyedSubscript:(id)key;
- (id)objectForKey:(NSString *)key default:(id)defaultValue;
- (NSInteger)integerForKey:(NSString *)key default:(NSInteger)defaultValue;
- (NSUInteger)unsignedIntegerForKey:(NSString *)key default:(NSUInteger)defaultValue;
- (CGFloat)floatForKey:(NSString *)key default:(CGFloat)defaultValue;
- (double)doubleForKey:(NSString *)key default:(double)defaultValue;
- (BOOL)boolForKey:(NSString *)key default:(BOOL)defaultValue;

- (void)setObject:(id)value forKey:(NSString *)key;
- (void)setInteger:(NSInteger)value forKey:(NSString *)key;
- (void)setUnsignedInteger:(NSUInteger)value forKey:(NSString *)key;
- (void)setFloat:(CGFloat)value forKey:(NSString *)key;
- (void)setDouble:(double)value forKey:(NSString *)key;
- (void)setBool:(BOOL)value forKey:(NSString *)key;
- (void)setObject:(id)object forKeyedSubscript:(id)key;
- (void)removeObjectForKey:(NSString *)key;
- (void)removeAllObjects;
- (BOOL)synchronize;

- (void)registerObject:(id __strong *)object default:(id)defaultValue forKey:(NSString *)key;
- (void)registerInteger:(NSInteger *)object default:(NSInteger)defaultValue forKey:(NSString *)key;
- (void)registerUnsignedInteger:(NSUInteger *)object default:(NSUInteger)defaultValue forKey:(NSString *)key;
- (void)registerFloat:(CGFloat *)object default:(CGFloat)defaultValue forKey:(NSString *)key;
- (void)registerDouble:(double *)object default:(double)defaultValue forKey:(NSString *)key;
- (void)registerBool:(BOOL *)object default:(BOOL)defaultValue forKey:(NSString *)key;

- (void)registerPreferenceChangeBlock:(void (^)(void))callback;
- (void)registerPreferenceChangeBlockForKey:(NSString *)key block:(void (^)(NSString *key, id value))callback;
@end

@implementation HBPreferences {
    NSString *_identifier;
    NSMutableDictionary<NSString *, id> *_defaults;
    NSMutableDictionary<NSString *, id> *_values;
    NSMutableArray<void (^)(void)> *_changeBlocks;
    NSMutableArray<NSDictionary *> *_registrations;   // {key, pointer(NSValue), kind}
    NSMutableArray<NSDictionary *> *_keyBlocks;       // {key, block}
    int _notifyToken;
    BOOL _observing;
}

+ (instancetype)preferencesForIdentifier:(NSString *)identifier {
    static NSMutableDictionary<NSString *, HBPreferences *> *instances;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ instances = [NSMutableDictionary dictionary]; });
    NSString *name = identifier.length ? identifier : @"com.hbang.cephei.default";
    @synchronized(instances) {
        HBPreferences *preferences = instances[name];
        if (!preferences) {
            preferences = [[HBPreferences alloc] initWithIdentifier:name];
            instances[name] = preferences;
        }
        return preferences;
    }
}

+ (instancetype)preferencesWithIdentifier:(NSString *)identifier {
    return [self preferencesForIdentifier:identifier];
}

- (instancetype)initWithIdentifier:(NSString *)identifier {
    self = [super init];
    if (!self) return nil;
    _identifier = [identifier copy] ?: @"com.hbang.cephei.default";
    _defaults = [NSMutableDictionary dictionary];
    _values = [NSMutableDictionary dictionary];
    _changeBlocks = [NSMutableArray array];
    _registrations = [NSMutableArray array];
    _keyBlocks = [NSMutableArray array];
    [self reloadFromDisk];
    [self startObserving];
    return self;
}

- (NSString *)identifier { return _identifier; }
- (NSMutableDictionary<NSString *, id> *)defaults { return _defaults; }

- (void)reloadFromDisk {
    NSDictionary *stored = [NSDictionary dictionaryWithContentsOfFile:
        KGCepheiPreferencesPath(_identifier)] ?: @{};
    @synchronized(self) {
        _values = [stored mutableCopy] ?: [NSMutableDictionary dictionary];
    }
}

- (void)startObserving {
    if (_observing) return;
    _observing = YES;
    __weak typeof(self) weakSelf = self;
    notify_register_dispatch(KGCepheiNotificationName(_identifier).UTF8String, &_notifyToken,
                             dispatch_get_main_queue(), ^(int token) {
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        [self reloadFromDisk];
        [self pushRegisteredValues];
        [self fireChangeCallbacks];
    });
}

- (BOOL)writeToDisk {
    NSDictionary *snapshot;
    @synchronized(self) { snapshot = [_values copy]; }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *directory = KGCepheiPreferencesDirectory();
    [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
    return [snapshot writeToFile:KGCepheiPreferencesPath(_identifier) atomically:YES];
}

- (void)broadcast {
    notify_post(KGCepheiNotificationName(_identifier).UTF8String);
    notify_post("com.hbang.cephei.preferences.changed");
}

- (void)fireChangeCallbacks {
    NSArray<void (^)(void)> *blocks;
    @synchronized(self) { blocks = [_changeBlocks copy]; }
    for (void (^block)(void) in blocks) {
        @try { block(); } @catch (NSException *exception) {
            NSLog(@"[cephei] change block threw: %@", exception.reason);
        }
    }
    [[NSNotificationCenter defaultCenter] postNotificationName:HBPreferencesDidChangeNotification
                                                        object:self];
}

- (void)fireKeyCallbacksForKey:(NSString *)key value:(id)value {
    NSArray<NSDictionary *> *callbacks;
    @synchronized(self) { callbacks = [_keyBlocks copy]; }
    for (NSDictionary *entry in callbacks) {
        NSString *watched = entry[@"key"];
        if (watched && ![watched isEqualToString:key]) continue;
        void (^block)(NSString *, id) = entry[@"block"];
        @try { block(key, value); } @catch (NSException *exception) {
            NSLog(@"[cephei] key block threw: %@", exception.reason);
        }
    }
}

#pragma mark Defaults

- (void)registerDefaults:(NSDictionary<NSString *, id> *)defaultValues {
    if (![defaultValues isKindOfClass:NSDictionary.class]) return;
    @synchronized(self) { [_defaults addEntriesFromDictionary:defaultValues]; }
    [self pushRegisteredValues];
}

#pragma mark Accessors

- (id)objectForKey:(NSString *)key {
    if (!key.length) return nil;
    @synchronized(self) {
        id value = _values[key];
        return value ?: _defaults[key];
    }
}

- (NSInteger)integerForKey:(NSString *)key {
    id value = [self objectForKey:key];
    return [value respondsToSelector:@selector(integerValue)] ? [value integerValue] : 0;
}
- (NSUInteger)unsignedIntegerForKey:(NSString *)key {
    id value = [self objectForKey:key];
    return [value respondsToSelector:@selector(unsignedIntegerValue)] ? [value unsignedIntegerValue] : 0;
}
- (CGFloat)floatForKey:(NSString *)key {
    id value = [self objectForKey:key];
    return [value respondsToSelector:@selector(doubleValue)] ? (CGFloat)[value doubleValue] : 0;
}
- (double)doubleForKey:(NSString *)key {
    id value = [self objectForKey:key];
    return [value respondsToSelector:@selector(doubleValue)] ? [value doubleValue] : 0;
}
- (BOOL)boolForKey:(NSString *)key {
    id value = [self objectForKey:key];
    return [value respondsToSelector:@selector(boolValue)] ? [value boolValue] : NO;
}

- (id)objectForKeyedSubscript:(id)key { return [self objectForKey:key]; }

- (id)objectForKey:(NSString *)key default:(id)defaultValue {
    id value = [self objectForKey:key];
    return value ?: defaultValue;
}
- (NSInteger)integerForKey:(NSString *)key default:(NSInteger)defaultValue {
    if (![self objectForKey:key]) return defaultValue;
    return [self integerForKey:key];
}
- (NSUInteger)unsignedIntegerForKey:(NSString *)key default:(NSUInteger)defaultValue {
    if (![self objectForKey:key]) return defaultValue;
    return [self unsignedIntegerForKey:key];
}
- (CGFloat)floatForKey:(NSString *)key default:(CGFloat)defaultValue {
    if (![self objectForKey:key]) return defaultValue;
    return [self floatForKey:key];
}
- (double)doubleForKey:(NSString *)key default:(double)defaultValue {
    if (![self objectForKey:key]) return defaultValue;
    return [self doubleForKey:key];
}
- (BOOL)boolForKey:(NSString *)key default:(BOOL)defaultValue {
    if (![self objectForKey:key]) return defaultValue;
    return [self boolForKey:key];
}

#pragma mark Mutations

- (void)setObject:(id)value forKey:(NSString *)key {
    if (!key.length) return;
    @synchronized(self) {
        if (value) _values[key] = value;
        else [_values removeObjectForKey:key];
    }
    [self willChangeValueForKey:key];
    [self writeToDisk];
    [self didChangeValueForKey:key];
    [self broadcast];
    [self pushRegisteredValues];
    [self fireKeyCallbacksForKey:key value:value];
    [self fireChangeCallbacks];
}

- (void)setInteger:(NSInteger)value forKey:(NSString *)key { [self setObject:@(value) forKey:key]; }
- (void)setUnsignedInteger:(NSUInteger)value forKey:(NSString *)key { [self setObject:@(value) forKey:key]; }
- (void)setFloat:(CGFloat)value forKey:(NSString *)key { [self setObject:@(value) forKey:key]; }
- (void)setDouble:(double)value forKey:(NSString *)key { [self setObject:@(value) forKey:key]; }
- (void)setBool:(BOOL)value forKey:(NSString *)key { [self setObject:@(value) forKey:key]; }
- (void)setObject:(id)object forKeyedSubscript:(id)key { [self setObject:object forKey:key]; }
- (void)removeObjectForKey:(NSString *)key { [self setObject:nil forKey:key]; }

- (void)removeAllObjects {
    @synchronized(self) { [_values removeAllObjects]; }
    [self writeToDisk];
    [self broadcast];
    [self pushRegisteredValues];
    [self fireChangeCallbacks];
}

- (BOOL)synchronize {
    [self reloadFromDisk];
    [self pushRegisteredValues];
    return YES;
}

- (NSDictionary<NSString *, id> *)dictionaryRepresentation {
    @synchronized(self) {
        NSMutableDictionary *merged = [_defaults mutableCopy] ?: [NSMutableDictionary dictionary];
        [merged addEntriesFromDictionary:_values];
        return merged;
    }
}

#pragma mark Variable registration

- (void)addRegistrationForObject:(void *)pointer kind:(KGCepheiRegistrationKind)kind
                          key:(NSString *)key defaultValue:(id)defaultValue {
    if (!key.length) return;
    if (defaultValue) [self registerDefaults:@{key: defaultValue}];
    @synchronized(self) {
        [_registrations addObject:@{@"key": key, @"pointer": [NSValue valueWithPointer:pointer],
                                    @"kind": @(kind)}];
    }
    [self pushRegisteredValues];
}

- (void)registerObject:(id __strong *)object default:(id)defaultValue forKey:(NSString *)key {
    [self addRegistrationForObject:(void *)object kind:KGCepheiRegistrationObject
                               key:key defaultValue:defaultValue];
}
- (void)registerInteger:(NSInteger *)object default:(NSInteger)defaultValue forKey:(NSString *)key {
    [self addRegistrationForObject:(void *)object kind:KGCepheiRegistrationInteger
                               key:key defaultValue:@(defaultValue)];
}
- (void)registerUnsignedInteger:(NSUInteger *)object default:(NSUInteger)defaultValue forKey:(NSString *)key {
    [self addRegistrationForObject:(void *)object kind:KGCepheiRegistrationUnsigned
                               key:key defaultValue:@(defaultValue)];
}
- (void)registerFloat:(CGFloat *)object default:(CGFloat)defaultValue forKey:(NSString *)key {
    [self addRegistrationForObject:(void *)object kind:KGCepheiRegistrationFloat
                               key:key defaultValue:@(defaultValue)];
}
- (void)registerDouble:(double *)object default:(double)defaultValue forKey:(NSString *)key {
    [self addRegistrationForObject:(void *)object kind:KGCepheiRegistrationDouble
                               key:key defaultValue:@(defaultValue)];
}
- (void)registerBool:(BOOL *)object default:(BOOL)defaultValue forKey:(NSString *)key {
    [self addRegistrationForObject:(void *)object kind:KGCepheiRegistrationBool
                               key:key defaultValue:@(defaultValue)];
}

- (void)pushRegisteredValues {
    NSArray<NSDictionary *> *registrations;
    @synchronized(self) { registrations = [_registrations copy]; }
    for (NSDictionary *entry in registrations) {
        NSString *key = entry[@"key"];
        void *pointer = [entry[@"pointer"] pointerValue];
        if (!key.length || !pointer) continue;
        id value = [self objectForKey:key];
        switch ((KGCepheiRegistrationKind)[entry[@"kind"] integerValue]) {
            case KGCepheiRegistrationObject: {
                id __strong *slot = (id __strong *)pointer;
                @try { *slot = value; } @catch (__unused NSException *exception) {}
                break;
            }
            case KGCepheiRegistrationInteger:
                *(NSInteger *)pointer = [self integerForKey:key];
                break;
            case KGCepheiRegistrationUnsigned:
                *(NSUInteger *)pointer = [self unsignedIntegerForKey:key];
                break;
            case KGCepheiRegistrationFloat:
                *(CGFloat *)pointer = [self floatForKey:key];
                break;
            case KGCepheiRegistrationDouble:
                *(double *)pointer = [self doubleForKey:key];
                break;
            case KGCepheiRegistrationBool:
                *(BOOL *)pointer = [self boolForKey:key];
                break;
        }
    }
}

- (void)registerPreferenceChangeBlock:(void (^)(void))callback {
    if (!callback) return;
    @synchronized(self) { [_changeBlocks addObject:[callback copy]]; }
}

- (void)registerPreferenceChangeBlockForKey:(NSString *)key block:(void (^)(NSString *, id))callback {
    if (!callback) return;
    @synchronized(self) {
        [_keyBlocks addObject:@{@"key": key ?: @"", @"block": [callback copy]}];
    }
}

@end

#pragma mark - HBRespringController

@interface HBRespringController : NSObject
+ (void)respring;
+ (void)respringAndReturnTo:(NSURL *)returnURL;
@end

@implementation HBRespringController

+ (void)respring {
    [self respringAndReturnTo:nil];
}

+ (void)respringAndReturnTo:(NSURL *)returnURL {
    // There is no real SpringBoard to restart inside KAGURA; the host reloads its
    // home view, which is the equivalent for a hosted tweak.
    NSLog(@"[cephei] respring requested (returnURL=%@)", returnURL);
    notify_post("jp.amania.kagura.tweak.respring");
}

@end
