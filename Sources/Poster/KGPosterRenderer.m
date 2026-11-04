#import "KGPosterRenderer.h"
#import <objc/message.h>
#import <objc/runtime.h>

// The authored transitions are 1s at speed 1.0; the system unlock reads a bit
// quicker, so drive them faster.
static const float kKGPosterTransitionSpeed = 1.8f;


@interface KGPosterNativeParserDelegate : NSObject
@end
@implementation KGPosterNativeParserDelegate
- (Class)CAMLParser:(id)parser didFailToFindClassWithName:(NSString *)name {
    NSDictionary *aliases = @{@"LKState": @"CAState", @"LKStateSetValue": @"CAStateSetValue",
        @"LKStateTransition": @"CAStateTransition",
        @"LKStateTransitionElement": @"CAStateTransitionElement"};
    NSString *replacement = aliases[name];
    return replacement ? NSClassFromString(replacement) : Nil;
}
@end

@class KGPosterCAMLParserDelegate;

// A parsed node of a CAML document. CAML is an XML serialization of a Core
// Animation tree: CALayer elements carry geometry/contents attributes, and the
// non-layer child elements (contents, filters, states, ...) carry extras.
@interface KGPosterNode : NSObject
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSDictionary *attributes;
@property (nonatomic, strong) NSMutableArray<KGPosterNode *> *children;
@property (nonatomic, strong) NSMutableString *text;
- (void)appendTextNode:(NSString *)text;
- (nullable KGPosterNode *)firstChildNamed:(NSString *)name;
- (nullable NSString *)valueForChildNamed:(NSString *)name;
@end

@implementation KGPosterNode
- (instancetype)init {
    if ((self = [super init])) {
        _children = [NSMutableArray array];
        _text = [NSMutableString string];
        _attributes = @{};
    }
    return self;
}
- (void)appendTextNode:(NSString *)text {
    NSString *trimmed = [text stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmed.length) [self.text appendFormat:@"%@ ", trimmed];
}
- (nullable KGPosterNode *)firstChildNamed:(NSString *)name {
    for (KGPosterNode *child in self.children)
        if ([child.name isEqualToString:name]) return child;
    return nil;
}
- (nullable NSString *)valueForChildNamed:(NSString *)name {
    KGPosterNode *child = [self firstChildNamed:name];
    return child.attributes[@"value"] ?: child.text;
}
@end

@interface KGPosterCAMLParserDelegate : NSObject <NSXMLParserDelegate>
@property (nonatomic, strong, nullable) KGPosterNode *root;
@property (nonatomic, strong) NSMutableArray<KGPosterNode *> *stack;
@end

@implementation KGPosterRenderer

static void KGPosterApplyModelValue(CALayer *layer, NSString *keyPath, id value) {
    if (!layer || !keyPath.length || !value) return;
    @try {
        if ([keyPath isEqualToString:@"transform.scale.xy"]) {
            CGFloat scale = [value doubleValue];
            CATransform3D transform = layer.transform;
            transform.m11 = scale;
            transform.m22 = scale;
            layer.transform = transform;
        } else if ([keyPath isEqualToString:@"transform.translation.x"]) {
            CATransform3D transform = layer.transform;
            transform.m41 = [value doubleValue];
            layer.transform = transform;
        } else if ([keyPath isEqualToString:@"transform.translation.y"]) {
            CATransform3D transform = layer.transform;
            transform.m42 = [value doubleValue];
            layer.transform = transform;
        } else if ([keyPath isEqualToString:@"position.x"]) {
            CGPoint position = layer.position;
            position.x = [value doubleValue];
            layer.position = position;
        } else if ([keyPath isEqualToString:@"position.y"]) {
            CGPoint position = layer.position;
            position.y = [value doubleValue];
            layer.position = position;
        } else if ([keyPath isEqualToString:@"position"]) {
            // A CGPoint only when the value really is one; NSNumber is also an
            // NSValue, and asking it for CGPointValue raises.
            if ([value isKindOfClass:NSValue.class] && value != (id)@0 &&
                strcmp([(NSValue *)value objCType], @encode(CGPoint)) == 0) {
                layer.position = [(NSValue *)value CGPointValue];
            }
        } else if ([value isKindOfClass:NSNumber.class] && ![keyPath hasPrefix:@"filters."]) {
            [layer setValue:value forKeyPath:keyPath];
        }
    } @catch (NSException *exception) {
        KGPosterLog(@"apply %@ failed: %@", keyPath, exception.reason);
    }
}

+ (void)collectLayerIDs:(KGPosterNode *)node into:(NSMutableDictionary<NSString *, NSString *> *)map {
    if (!node) return;
    if ([node.name isEqualToString:@"CALayer"]) {
        NSString *identifier = node.attributes[@"id"];
        NSString *name = node.attributes[@"name"];
        if (identifier.length && name.length) map[identifier] = name;
    }
    for (KGPosterNode *child in node.children) [self collectLayerIDs:child into:map];
}

+ (nullable KGPosterNode *)findStateNode:(NSString *)stateName in:(KGPosterNode *)node {
    if (!node) return nil;
    if ([node.name isEqualToString:@"LKState"] &&
        [node.attributes[@"name"] isEqualToString:stateName]) return node;
    for (KGPosterNode *child in node.children) {
        KGPosterNode *found = [self findStateNode:stateName in:child];
        if (found) return found;
    }
    return nil;
}

+ (nullable CALayer *)findLayerNamed:(NSString *)name in:(CALayer *)layer {
    if (!layer) return nil;
    if ([layer.name isEqualToString:name]) return layer;
    for (CALayer *child in layer.sublayers) {
        CALayer *found = [self findLayerNamed:name in:child];
        if (found) return found;
    }
    return nil;
}

+ (void)commitStateValues:(NSString *)stateName onLayer:(CALayer *)layer {
    NSURL *camlURL = objc_getAssociatedObject(layer, "KGPosterCAMLURLKey");
    if (!camlURL) { KGPosterLog(@"commit %@: no caml url", stateName); return; }
    KGPosterNode *root = [self parseCAMLAtURL:camlURL];
    if (!root) { KGPosterLog(@"commit %@: caml parse failed", stateName); return; }
    NSMutableDictionary<NSString *, NSString *> *names = [NSMutableDictionary dictionary];
    [self collectLayerIDs:root into:names];
    KGPosterNode *state = [self findStateNode:stateName in:root];
    KGPosterNode *elements = [state firstChildNamed:@"elements"];
    if (!elements) { KGPosterLog(@"commit %@: no elements", stateName); return; }
    NSInteger applied = 0;
    for (KGPosterNode *entry in elements.children) {
        if (![entry.name isEqualToString:@"LKStateSetValue"]) continue;
        NSString *targetId = entry.attributes[@"targetId"];
        NSString *keyPath = entry.attributes[@"keyPath"];
        KGPosterNode *valueNode = [entry firstChildNamed:@"value"];
        NSString *type = valueNode.attributes[@"type"] ?: @"";
        NSString *text = valueNode.attributes[@"value"] ?: valueNode.text ?: @"";
        if ([type isEqualToString:@"CAColorMatrix"]) continue;   // private CAFilter
        NSString *layerName = names[targetId] ?: targetId;
        CALayer *target = [self findLayerNamed:layerName in:layer];
        if (!target) { KGPosterLog(@"commit %@: layer %@ not found", stateName, layerName); continue; }
        KGPosterApplyModelValue(target, keyPath, @(text.doubleValue));
        applied++;
        KGPosterLog(@"commit %@ %@=%@ on %@", stateName, keyPath, text, layerName);
    }
    KGPosterLog(@"committed %@ (%ld values)", stateName, (long)applied);
}

+ (void)applyState:(NSString *)stateName toLayer:(CALayer *)layer {
    if (!layer || !stateName.length) return;
    const void *key = (__bridge const void *)layer;
    id controller = objc_getAssociatedObject(layer.superlayer, key);
    if (!controller) {
        [self activatePosterLayer:layer];
        controller = objc_getAssociatedObject(layer.superlayer, key);
    }
    SEL setState = NSSelectorFromString(@"setState:ofLayer:");
    SEL setStateSpeed = NSSelectorFromString(@"setState:ofLayer:transitionSpeed:");
    if (!controller) {
        KGPosterLog(@"applyState %@: no controller", stateName);
        return;
    }
    @try {
        id state = KGPosterStateNamed(layer, stateName) ?: stateName;
        if ([controller respondsToSelector:setStateSpeed]) {
            ((void (*)(id, SEL, id, id, float))objc_msgSend)(controller, setStateSpeed,
                                                            state, layer, kKGPosterTransitionSpeed);
        } else if ([controller respondsToSelector:setState]) {
            ((void (*)(id, SEL, id, id))objc_msgSend)(controller, setState, state, layer);
        }
        KGPosterLog(@"state %@ applied keys=%@", stateName, layer.animationKeys ?: @[]);
        // fillMode=backwards returns the layer to its old model value after the
        // transition, which would bring the characters back; commit the values.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [self commitStateValues:stateName onLayer:layer];
        });
    } @catch (NSException *exception) {
        KGPosterLog(@"state %@ failed: %@", stateName, exception.reason);
    }
}

static void KGPosterLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"[poster-render] %@", message);
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-poster-state.txt"];
    NSData *data = [[message stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (handle) {
        [handle seekToEndOfFile];
        [handle writeData:data];
        [handle closeFile];
    } else {
        [data writeToFile:path atomically:YES];
    }
}

static id KGPosterStateNamed(CALayer *layer, NSString *name) {
    if (!layer || !name.length) return nil;
    SEL statesSel = NSSelectorFromString(@"states");
    if (![layer respondsToSelector:statesSel]) return nil;
    NSArray *states = ((id (*)(id, SEL))objc_msgSend)(layer, statesSel);
    SEL nameSel = NSSelectorFromString(@"name");
    for (id state in states) {
        id stateName = [state respondsToSelector:nameSel]
            ? ((id (*)(id, SEL))objc_msgSend)(state, nameSel) : nil;
        if ([stateName isEqual:name]) return state;
    }
    return nil;
}

+ (void)activatePosterLayer:(CALayer *)layer {
    Class cls = NSClassFromString(@"CAStateController");
    SEL init = NSSelectorFromString(@"initWithLayer:");
    SEL setState = NSSelectorFromString(@"setState:ofLayer:");
    SEL statesSelector = NSSelectorFromString(@"states");
    if (!cls || ![cls instancesRespondToSelector:init] ||
        ![cls instancesRespondToSelector:setState] || ![layer respondsToSelector:statesSelector]) return;
    @try {
        NSArray *states = ((id(*)(id, SEL))objc_msgSend)(layer, statesSelector);
        BOOL locked = NO, unlocked = NO;
        for (id state in states) {
            NSString *name = ((id(*)(id, SEL))objc_msgSend)(state, NSSelectorFromString(@"name"));
            locked |= [name isEqualToString:@"Locked"];
            unlocked |= [name isEqualToString:@"Unlock"];
        }
        if (!locked && !unlocked) return;
        id controller = ((id(*)(id, SEL, id))objc_msgSend)([cls alloc], init, layer);
        static char controllerKey;
        // Store controllers on the composite, not on their own target layer
        // (the controller retains its target). Each part needs its own key.
        objc_setAssociatedObject(layer.superlayer, (__bridge const void *)layer,
                                 controller, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

        // Establish the authored initial states first; CAStateController expects
        // that bookkeeping before a transition is requested.
        SEL setInitial = NSSelectorFromString(@"setInitialStatesOfLayer:");
        if ([controller respondsToSelector:setInitial]) {
            ((void (*)(id, SEL, id))objc_msgSend)(controller, setInitial, layer);
            KGPosterLog(@"initial states applied (%@)", layer.name ?: @"-");
        }

        SEL setStateSpeed = NSSelectorFromString(@"setState:ofLayer:transitionSpeed:");
        SEL stateOfLayer = NSSelectorFromString(@"stateOfLayer:");

        id lockedState = KGPosterStateNamed(layer, @"Locked");
        if (lockedState) {
            ((void (*)(id, SEL, id, id))objc_msgSend)(controller, setState, lockedState, layer);
            KGPosterLog(@"state Locked applied (object)");
        }
        if (unlocked) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{
                if (!layer.superlayer) return;
                @try {
                    id unlockState = KGPosterStateNamed(layer, @"Unlock");
                    if (!unlockState) { KGPosterLog(@"Unlock state missing"); return; }
                    if ([controller respondsToSelector:setStateSpeed]) {
                        ((void (*)(id, SEL, id, id, float))objc_msgSend)(controller, setStateSpeed,
                                                                        unlockState, layer, kKGPosterTransitionSpeed);
                    } else {
                        ((void (*)(id, SEL, id, id))objc_msgSend)(controller, setState, unlockState, layer);
                    }
                    if ([controller respondsToSelector:stateOfLayer]) {
                        id state = ((id (*)(id, SEL, id))objc_msgSend)(controller, stateOfLayer, layer);
                        SEL nameSel = NSSelectorFromString(@"name");
                        NSString *name = (state && [state respondsToSelector:nameSel])
                            ? ((id(*)(id, SEL))objc_msgSend)(state, nameSel) : nil;
                        KGPosterLog(@"transition Unlock -> state=%@ keys=%@", name ?: @"nil",
                                    layer.animationKeys ?: @[]);
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                                       dispatch_get_main_queue(), ^{
                            [self commitStateValues:@"Unlock" onLayer:layer];
                        });
                    } else {
                        KGPosterLog(@"transition Unlock requested (no stateOfLayer)");
                    }
                } @catch (NSException *exception) {
                    KGPosterLog(@"transition failed: %@", exception.reason);
                }
            });
        }
    } @catch (NSException *exception) {
        NSLog(@"[poster-render] state activation failed: %@", exception.reason);
    }
}

#pragma mark - CAML parsing

+ (nullable KGPosterNode *)parseCAMLAtURL:(NSURL *)url {
    NSData *data = [NSData dataWithContentsOfURL:url];
    if (!data.length) return nil;
    KGPosterCAMLParserDelegate *delegate = [KGPosterCAMLParserDelegate new];
    delegate.stack = [NSMutableArray array];
    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:data];
    parser.delegate = delegate;
    [parser parse];
    return delegate.root;
}

+ (nullable KGPosterNode *)findFirstLayer:(KGPosterNode *)node {
    if ([node.name isEqualToString:@"CALayer"]) return node;
    for (KGPosterNode *child in node.children) {
        KGPosterNode *found = [self findFirstLayer:child];
        if (found) return found;
    }
    return nil;
}

#pragma mark - attribute helpers

static CGSize ParseSize(NSString *value, CGSize fallback) {
    NSArray *parts = [value componentsSeparatedByString:@" "];
    if (parts.count >= 2) {
        NSString *w = parts[0], *h = parts[1];
        return CGSizeMake(w.doubleValue, h.doubleValue);
    }
    return fallback;
}

static CGPoint ParsePoint(NSString *value, CGPoint fallback) {
    NSArray *parts = [value componentsSeparatedByString:@" "];
    if (parts.count >= 2) {
        NSString *x = parts[0], *y = parts[1];
        return CGPointMake(x.doubleValue, y.doubleValue);
    }
    return fallback;
}

// Transforms arrive CSS-style: "scale(1.1)", "translate(x y)", "rotate(a)",
// possibly several functions separated by spaces. Empty string = identity.
static CATransform3D ParseTransform3D(NSString *value) {
    CGAffineTransform transform = CGAffineTransformIdentity;
    NSRegularExpression *regex = [NSRegularExpression regularExpressionWithPattern:
        @"(scale|translate|translation|rotate)\\(([^)]*)\\)" options:0 error:nil];
    for (NSTextCheckingResult *match in [regex matchesInString:value options:0
                                                   range:NSMakeRange(0, value.length)]) {
        NSString *fn = [[value substringWithRange:[match rangeAtIndex:1]] lowercaseString];
        NSArray *parts = [[value substringWithRange:[match rangeAtIndex:2]]
            componentsSeparatedByCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        parts = [parts filteredArrayUsingPredicate:
            [NSPredicate predicateWithFormat:@"SELF != ''"]];
        NSString *first = parts.count > 0 ? parts[0] : @"0";
        NSString *second = parts.count > 1 ? parts[1] : nil;
        CGFloat a = first.doubleValue;
        CGFloat b = second.doubleValue;
        if ([fn isEqualToString:@"scale"]) {
            transform = CGAffineTransformScale(transform, a, second.length ? b : a);
        } else if ([fn isEqualToString:@"translate"] || [fn isEqualToString:@"translation"]) {
            transform = CGAffineTransformTranslate(transform, a, second.length ? b : 0);
        } else if ([fn isEqualToString:@"rotate"]) {
            transform = CGAffineTransformRotate(transform, a * M_PI / 180.0);
        }
    }
    return CATransform3DMakeAffineTransform(transform);
}

#pragma mark - layer tree building

+ (void)applyNode:(KGPosterNode *)node toLayer:(CALayer *)layer bundleURL:(NSURL *)bundleURL {
    NSDictionary *attributes = node.attributes;
    NSString *bounds = attributes[@"bounds"];
    if (bounds.length) layer.bounds = (CGRect){CGPointZero, ParseSize(bounds, layer.bounds.size)};
    NSString *position = attributes[@"position"];
    if (position.length) layer.position = ParsePoint(position, layer.position);
    NSString *anchor = attributes[@"anchorPoint"];
    if (anchor.length) layer.anchorPoint = ParsePoint(anchor, layer.anchorPoint);
    NSString *transform = attributes[@"transform"];
    if (transform.length) layer.transform = ParseTransform3D(transform);
    NSString *opacity = attributes[@"opacity"];
    if (opacity.length) layer.opacity = opacity.doubleValue;
    NSString *cornerRadius = attributes[@"cornerRadius"];
    if (cornerRadius.length) {
        layer.cornerRadius = cornerRadius.doubleValue;
        layer.masksToBounds = YES;
    }
    NSString *masked = attributes[@"masksToBounds"];
    if (masked.length) layer.masksToBounds = masked.boolValue;
    NSString *hidden = attributes[@"hidden"];
    if (hidden.length) layer.hidden = hidden.boolValue;
    NSString *zPosition = attributes[@"zPosition"];
    if (zPosition.length) layer.zPosition = zPosition.doubleValue;
    NSString *name = attributes[@"name"];
    if (name.length) layer.name = name;
    NSString *background = attributes[@"backgroundColor"];
    if (background.length) {
        NSArray *parts = [background componentsSeparatedByString:@" "];
        if (parts.count >= 3) {
            NSString *r = parts[0], *g = parts[1], *b = parts[2], *a = parts.count > 3 ? parts[3] : @"1";
            layer.backgroundColor = [UIColor colorWithRed:r.doubleValue green:g.doubleValue
                                                    blue:b.doubleValue alpha:a.doubleValue].CGColor;
        }
    }

    // Property-carrying child elements.
    KGPosterNode *contents = [node firstChildNamed:@"contents"];
    NSString *src = contents.attributes[@"src"];
    if ([contents.attributes[@"type"] isEqualToString:@"CGImage"] && src.length) {
        NSString *imagePath = [[bundleURL URLByAppendingPathComponent:src] path];
        UIImage *image = [UIImage imageWithContentsOfFile:imagePath];
        if (image) layer.contents = (__bridge id)image.CGImage;
        else NSLog(@"[poster-render] missing asset %@", imagePath);
    }
    NSString *colorText = [node valueForChildNamed:@"backgroundColor"] ?: @"";
    if (colorText.length) {
        NSArray *parts = [colorText componentsSeparatedByString:@" "];
        if (parts.count >= 3) {
            NSString *r = parts[0], *g = parts[1], *b = parts[2], *a = parts.count > 3 ? parts[3] : @"1";
            layer.backgroundColor = [UIColor colorWithRed:r.doubleValue green:g.doubleValue
                                                    blue:b.doubleValue alpha:a.doubleValue].CGColor;
        }
    }
    NSString *borderWidth = [node valueForChildNamed:@"borderWidth"];
    if (borderWidth.length) layer.borderWidth = borderWidth.doubleValue;
}

+ (CALayer *)buildLayerFromNode:(KGPosterNode *)node bundleURL:(NSURL *)bundleURL {
    CALayer *layer = [CALayer layer];
    [self applyNode:node toLayer:layer bundleURL:bundleURL];
    for (KGPosterNode *child in node.children) {
        if ([child.name isEqualToString:@"CALayer"]) {
            [layer addSublayer:[self buildLayerFromNode:child bundleURL:bundleURL]];
            continue;
        }
        // Wrappers (sublayers, filters, states, ...) hold layer or property
        // children one level down; only layers become sublayers.
        for (KGPosterNode *inner in child.children) {
            if ([inner.name isEqualToString:@"CALayer"])
                [layer addSublayer:[self buildLayerFromNode:inner bundleURL:bundleURL]];
        }
    }
    return layer;
}

+ (nullable CALayer *)loadAnimationBundleNamed:(NSString *)name inContentsURL:(NSURL *)contentsURL {
    if (![name.pathExtension.lowercaseString isEqualToString:@"ca"]) return nil;
    if (name.isAbsolutePath || [name.pathComponents containsObject:@".."]) return nil;
    NSURL *bundleURL = [contentsURL URLByAppendingPathComponent:name];
    NSURL *camlURL = [bundleURL URLByAppendingPathComponent:@"main.caml"];
    Class parserClass = NSClassFromString(@"CAMLParser");
    if (!parserClass) return nil;
    @try {
        id parser = [[parserClass alloc] init];
        KGPosterNativeParserDelegate *delegate = [KGPosterNativeParserDelegate new];
        ((void(*)(id, SEL, id))objc_msgSend)(parser, NSSelectorFromString(@"setDelegate:"), delegate);
        ((void(*)(id, SEL, id))objc_msgSend)(parser, NSSelectorFromString(@"setBaseURL:"), bundleURL);
        BOOL ok = ((BOOL(*)(id, SEL, id))objc_msgSend)(parser,
            NSSelectorFromString(@"parseContentsOfURL:"), camlURL);
        id result = ((id(*)(id, SEL))objc_msgSend)(parser, NSSelectorFromString(@"result"));
        if (ok && [result isKindOfClass:CALayer.class]) {
            // Remember where this tree came from so state values can be resolved
            // from the CAML (target ids -> layer names) when committing.
            objc_setAssociatedObject(result, "KGPosterCAMLURLKey", camlURL,
                                     OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            return result;
        }
        return nil;
    } @catch (NSException *exception) {
        NSLog(@"[poster-render] native parser failed: %@", exception.reason);
        return nil;
    }
    /* Legacy static parser retained temporarily for comparison, not execution.
    NSData *data = [NSData dataWithContentsOfURL:camlURL];
    if (!data.length) {
        // Retry through the non-canonical path and record the real read error.
        NSURL *plainURL = [NSURL fileURLWithPath:
            [contentsURL.path stringByAppendingPathComponent:
                [name stringByAppendingPathComponent:@"main.caml"]]];
        NSError *readError = nil;
        data = [NSData dataWithContentsOfFile:plainURL.path options:0 error:&readError];
        NSLog(@"[poster-render] %@: main.caml retry bytes=%lu err=%@", name,
              (unsigned long)data.length, readError);
        if (!data.length) return nil;
    }
    KGPosterNode *root = [self parseCAMLAtURL:camlURL];
    if (!root) {
        NSLog(@"[poster-render] %@: caml parse produced no tree", name);
        return nil;
    }
    KGPosterNode *layerNode = [root.name isEqualToString:@"CALayer"] ? root
        : [self findFirstLayer:root];
    if (!layerNode) {
        NSLog(@"[poster-render] %@: no CALayer node (root=%@ children=%lu)", name,
              root.name, (unsigned long)root.children.count);
        return nil;
    }
    return [self buildLayerFromNode:layerNode bundleURL:bundleURL];
    */
}

+ (nullable CALayer *)screenLayerIn:(CALayer *)layer {
    if (!layer) return nil;
    if ([layer.name isEqualToString:@"Overall Scale"]) return layer;
    for (CALayer *child in layer.sublayers) {
        CALayer *found = [self screenLayerIn:child];
        if (found) return found;
    }
    return nil;
}

+ (nullable UIImage *)snapshotLayer:(CALayer *)layer canvas:(CGSize)canvas {
    CGSize contentSize = layer.bounds.size;
    if (contentSize.width < 1 || contentSize.height < 1) return nil;
    UIGraphicsImageRendererFormat *format = [[UIGraphicsImageRendererFormat alloc] init];
    format.opaque = YES;
    format.scale = 1.0;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
        initWithSize:canvas format:format];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        CGContextRef ctx = context.CGContext;
        CGContextSetFillColorWithColor(ctx, UIColor.blackColor.CGColor);
        CGContextFillRect(ctx, CGRectMake(0, 0, canvas.width, canvas.height));
        // Same mapping as the live wallpaper: authored points at 1:1, with the
        // document's screen frame centred on the display.
        CGPoint anchor = CGPointMake(CGRectGetMidX(layer.bounds), CGRectGetMidY(layer.bounds));
        CALayer *screen = [self screenLayerIn:layer];
        if (screen) {
            anchor = [screen convertPoint:
                CGPointMake(CGRectGetMidX(screen.bounds), CGRectGetMidY(screen.bounds)) toLayer:layer];
        }
        CGContextTranslateCTM(ctx, canvas.width / 2.0 - anchor.x, canvas.height / 2.0 - anchor.y);
        [layer renderInContext:ctx];
    }];
}

#pragma mark - public API

+ (nullable UIImage *)renderPosterInDescriptorAtURL:(NSURL *)descriptorURL
                                             canvas:(CGSize)canvas
                                        outFloating:(NSURL *_Nullable *_Nullable)outFloating
                                              error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    // IMPORTANT: keep the descriptor URL exactly as the caller provided it. The
    // app's container path is a per-launch sandbox remap; resolving symlinks
    // here rewrites it to the REAL container, which the sandbox cannot read
    // (ENOENT) even though the remapped view lists the files.
    NSString *root = descriptorURL.path;
    NSString *versionsPath = [root stringByAppendingPathComponent:@"versions"];
    // Dotfiles (.DS_Store from Finder browsing) sort first; skip them.
    NSArray *versions = [fm contentsOfDirectoryAtPath:versionsPath error:nil];
    NSString *version = nil;
    for (NSString *candidate in versions) {
        if (![candidate hasPrefix:@"."]) { version = candidate; break; }
    }
    if (!version.length) {
        if (error) *error = [NSError errorWithDomain:@"KGTendies" code:1
            userInfo:@{NSLocalizedDescriptionKey: @"versions フォルダが見つかりません"}];
        return nil;
    }
    NSURL *contentsURL = [[[NSURL fileURLWithPath:versionsPath]
        URLByAppendingPathComponent:version]
        URLByAppendingPathComponent:@"contents"];
    NSArray *wallpapers = [fm contentsOfDirectoryAtURL:contentsURL
                             includingPropertiesForKeys:@[NSURLIsDirectoryKey]
                                                 options:0 error:nil];
    NSURL *wallpaperURL = nil;
    for (NSURL *entry in wallpapers) {
        if ([entry.pathExtension.lowercaseString isEqualToString:@"wallpaper"]) {
            wallpaperURL = entry;
            break;
        }
    }
    if (!wallpaperURL) {
        if (error) *error = [NSError errorWithDomain:@"KGTendies" code:2
            userInfo:@{NSLocalizedDescriptionKey: @"wallpaper フォルダが見つかりません"}];
        return nil;
    }
    NSDictionary *wallpaper = [[NSDictionary alloc] initWithContentsOfURL:
        [wallpaperURL URLByAppendingPathComponent:@"Wallpaper.plist"]];
    NSDictionary *variants = wallpaper[@"assets"];
    if (![variants isKindOfClass:NSDictionary.class]) variants = @{};
    NSDictionary *variant = variants[@"lockAndHome"] ?:
        variants.allValues.firstObject ?: @{};
    NSDictionary *layout = variant[@"default"] ?: variant.allValues.firstObject ?: @{};
    NSString *backgroundName = layout[@"backgroundAnimationFileName"];
    if (![backgroundName length]) {
        if (error) *error = [NSError errorWithDomain:@"KGTendies" code:3
            userInfo:@{NSLocalizedDescriptionKey: @"backgroundレイヤーが定義されていません"}];
        return nil;
    }
    // The CAML tree references assets with src="assets/..." relative to the .ca
    // bundle, so every bundle must load with the same base the file lives in.
    NSURL *backgroundBundleURL = [wallpaperURL URLByAppendingPathComponent:backgroundName];
    NSURL *camlURL = [backgroundBundleURL URLByAppendingPathComponent:@"main.caml"];
    NSData *camlData = [NSData dataWithContentsOfURL:camlURL];
    if (!camlData.length) {
        if (error) *error = [NSError errorWithDomain:@"KGTendies" code:4
            userInfo:@{NSLocalizedDescriptionKey:
                [NSString stringWithFormat:@"main.camlが読めません (%@)", backgroundName]}];
        return nil;
    }
    CALayer *background = [self loadAnimationBundleNamed:backgroundName
                                           inContentsURL:wallpaperURL];
    if (!background) {
        // attributesOfItemAtPath gives false negatives in the sandboxed container
        // view; distinguish the stages so failures stay diagnosable.
        NSString *stage = camlData.length ? @"caml解析" : @"main.caml読み取り";
        if (error) *error = [NSError errorWithDomain:@"KGTendies" code:4
            userInfo:@{NSLocalizedDescriptionKey:
                [NSString stringWithFormat:@"backgroundの%@に失敗しました (%@)", stage, backgroundName]}];
        return nil;
    }
    CALayer *composite = [CALayer layer];
    composite.bounds = background.bounds;
    composite.backgroundColor = UIColor.blackColor.CGColor;
    [composite addSublayer:background];
    NSString *foregroundName = layout[@"foregroundAnimationFileName"];
    if (foregroundName.length) {
        CALayer *foreground = [self loadAnimationBundleNamed:foregroundName
                                              inContentsURL:wallpaperURL];
        if (foreground) [composite addSublayer:foreground];
    }
    if (outFloating) {
        NSString *floatingName = layout[@"floatingAnimationFileNameKey"];
        *outFloating = floatingName.length
            ? [wallpaperURL URLByAppendingPathComponent:floatingName] : nil;
    }
    return [self snapshotLayer:composite canvas:canvas];
}

@end

// NSXMLParser delegate that rebuilds the CAML node tree.
@implementation KGPosterCAMLParserDelegate
- (void)parser:(NSXMLParser *)parser didStartElement:(NSString *)elementName
    namespaceURI:(NSString *)namespaceURI qualifiedName:(NSString *)qualifiedName
    attributes:(NSDictionary<NSString *, NSString *> *)attributeDict {
    KGPosterNode *node = [KGPosterNode new];
    node.name = elementName;
    node.attributes = attributeDict ?: @{};
    if (self.stack.count) [self.stack.lastObject.children addObject:node];
    else if (!self.root) self.root = node;
    [self.stack addObject:node];
}
- (void)parser:(NSXMLParser *)parser foundCharacters:(NSString *)string {
    if (self.stack.count) [self.stack.lastObject appendTextNode:string];
}
- (void)parser:(NSXMLParser *)parser didEndElement:(NSString *)elementName
    namespaceURI:(NSString *)namespaceURI qualifiedName:(NSString *)qualifiedName {
    if (self.stack.count) [self.stack removeLastObject];
}
- (void)parser:(NSXMLParser *)parser parseErrorOccurred:(NSError *)parseError {
    NSLog(@"[poster-render] caml parse error %@", parseError);
}
@end
