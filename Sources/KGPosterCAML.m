#import "KGPosterCAML.h"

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
- (nullable KGPosterNode *)findFirstLayer {
    if ([self.name isEqualToString:@"CALayer"]) return self;
    for (KGPosterNode *child in self.children) {
        KGPosterNode *found = [child findFirstLayer];
        if (found) return found;
    }
    return nil;
}
@end

@interface KGPosterCAMLParserDelegate : NSObject <NSXMLParserDelegate>
@property (nonatomic, strong, nullable) KGPosterNode *root;
@property (nonatomic, strong) NSMutableArray<KGPosterNode *> *stack;
@end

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
    NSLog(@"[poster-caml] parse error %@", parseError);
}
@end

nullable KGPosterNode *KGPosterCAMLParseData(NSData *data) {
    if (!data.length) return nil;
    KGPosterCAMLParserDelegate *delegate = [KGPosterCAMLParserDelegate new];
    delegate.stack = [NSMutableArray array];
    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:data];
    parser.delegate = delegate;
    [parser parse];
    return delegate.root;
}

nullable KGPosterNode *KGPosterCAMLParseFile(NSString *path) {
    return KGPosterCAMLParseData([NSData dataWithContentsOfFile:path]);
}
