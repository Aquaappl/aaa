#import "KGSupportLibrary.h"
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

static BOOL KGRange(NSUInteger offset, NSUInteger length, NSUInteger total) {
    return offset <= total && length <= total - offset;
}

NSSet<NSString *> *KGSupportLibraryClasses(NSData *data) {
    NSMutableSet *classes = [NSMutableSet set];
    if (data.length < sizeof(struct mach_header_64)) return classes;
    const uint8_t *bytes = data.bytes;
    struct mach_header_64 header;
    memcpy(&header, bytes, sizeof(header));
    if (header.magic != MH_MAGIC_64 || header.cputype != CPU_TYPE_ARM64 ||
        header.filetype != MH_DYLIB ||
        !KGRange(sizeof(header), header.sizeofcmds, data.length)) return classes;
    NSUInteger end = sizeof(header) + header.sizeofcmds, cursor = sizeof(header);
    struct symtab_command symbols = {0};
    BOOL found = NO;
    for (uint32_t i = 0; i < header.ncmds; i++) {
        if (!KGRange(cursor, sizeof(struct load_command), end)) return [NSSet set];
        struct load_command command;
        memcpy(&command, bytes + cursor, sizeof(command));
        if (command.cmdsize < sizeof(command) || !KGRange(cursor, command.cmdsize, end))
            return [NSSet set];
        if (command.cmd == LC_SYMTAB) {
            if (found || command.cmdsize < sizeof(symbols)) return [NSSet set];
            memcpy(&symbols, bytes + cursor, sizeof(symbols));
            found = YES;
        }
        cursor += command.cmdsize;
    }
    if (cursor != end || !found ||
        symbols.nsyms > data.length / sizeof(struct nlist_64) ||
        !KGRange(symbols.symoff, (NSUInteger)symbols.nsyms * sizeof(struct nlist_64), data.length) ||
        !KGRange(symbols.stroff, symbols.strsize, data.length)) return classes;
    const char *prefix = "_OBJC_CLASS_$_";
    size_t prefixLength = strlen(prefix);
    for (uint32_t i = 0; i < symbols.nsyms; i++) {
        struct nlist_64 symbol;
        memcpy(&symbol, bytes + symbols.symoff + (NSUInteger)i * sizeof(symbol), sizeof(symbol));
        if ((symbol.n_type & N_STAB) || !(symbol.n_type & N_EXT) ||
            (symbol.n_type & N_TYPE) != N_SECT || !symbol.n_sect ||
            symbol.n_un.n_strx >= symbols.strsize) continue;
        const char *name = (const char *)bytes + symbols.stroff + symbol.n_un.n_strx;
        size_t available = symbols.strsize - symbol.n_un.n_strx;
        const char *terminator = memchr(name, 0, available);
        if (!terminator || (size_t)(terminator - name) <= prefixLength ||
            strncmp(name, prefix, prefixLength)) continue;
        NSString *className = [[NSString alloc] initWithBytes:name + prefixLength
            length:(NSUInteger)(terminator - name) - prefixLength encoding:NSUTF8StringEncoding];
        if (className.length) [classes addObject:className];
    }
    return classes;
}

NSString *KGStagedPreferenceBundlePath(NSString *path, NSString *guestPath) {
    if (!guestPath.length) return nil;
    for (NSString *prefix in @[@"/Library/PreferenceBundles/", @"/var/jb/Library/PreferenceBundles/"]) {
        if (![path hasPrefix:prefix]) continue;
        NSString *relative = [path substringFromIndex:prefix.length];
        // NSBundle roots only; do not normalize traversal into a different bundle.
        if (!relative.length || [relative containsString:@"/"] ||
            ![relative.pathExtension isEqualToString:@"bundle"]) return nil;
        return [[guestPath stringByAppendingPathComponent:@"PreferenceBundles"]
            stringByAppendingPathComponent:relative];
    }
    return nil;
}

NSString *KGStagedPreferenceResourcePath(NSString *path, NSString *guestPath) {
    if (!guestPath.length) return nil;
    for (NSString *prefix in @[@"/Library/PreferenceBundles/", @"/var/jb/Library/PreferenceBundles/"]) {
        if (![path hasPrefix:prefix]) continue;
        NSString *relative = [path substringFromIndex:prefix.length];
        NSArray<NSString *> *parts = [relative componentsSeparatedByString:@"/"];
        if (![parts.firstObject.pathExtension isEqualToString:@"bundle"]) return nil;
        for (NSString *part in parts)
            if (!part.length || [part isEqual:@"."] || [part isEqual:@".."]) return nil;
        return [[guestPath stringByAppendingPathComponent:@"PreferenceBundles"]
            stringByAppendingPathComponent:relative];
    }
    return nil;
}
