#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// A parsed node of a PosterBoard CAML document. CAML (`main.caml` inside a
/// poster's `.ca` bundles) is an XML serialization of a Core Animation tree:
/// CALayer elements carry geometry/contents attributes, and the non-layer child
/// elements (contents, filters, states, ...) carry extras.
@interface KGPosterNode : NSObject
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSDictionary<NSString *, NSString *> *attributes;
@property (nonatomic, strong) NSMutableArray<KGPosterNode *> *children;
@property (nonatomic, strong) NSMutableString *text;
- (void)appendTextNode:(NSString *)text;
/// First child element with the given name.
- (nullable KGPosterNode *)firstChildNamed:(NSString *)name;
/// `value` attribute of the first child with the name, falling back to its text.
- (nullable NSString *)valueForChildNamed:(NSString *)name;
/// Depth-first search for the first CALayer element (the document root of a
/// caml file is `<caml>`, the layer tree hangs below it).
- (nullable KGPosterNode *)findFirstLayer;
@end

/// Parse a CAML document. Returns nil when the file is unreadable or produces
/// no tree.
FOUNDATION_EXPORT nullable KGPosterNode *KGPosterCAMLParseData(NSData *data);
FOUNDATION_EXPORT nullable KGPosterNode *KGPosterCAMLParseFile(NSString *path);

NS_ASSUME_NONNULL_END
