#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach-o/fat.h>
#import "KGSupportLibrary.h"

static unsigned checks;
static void Check(BOOL condition, NSString *label) {
    checks++;
    if (!condition) { NSLog(@"FAIL: %@", label); exit(1); }
}
static NSMutableData *Fixture(void) {
    struct mach_header_64 header = { .magic = MH_MAGIC_64, .cputype = CPU_TYPE_ARM64,
        .filetype = MH_DYLIB, .ncmds = 1, .sizeofcmds = sizeof(struct symtab_command) };
    struct symtab_command command = { .cmd = LC_SYMTAB, .cmdsize = sizeof(command),
        .symoff = sizeof(header) + sizeof(command), .nsyms = 1,
        .stroff = sizeof(header) + sizeof(command) + sizeof(struct nlist_64),
        .strsize = sizeof("\0_OBJC_CLASS_$_ExampleSupport") };
    struct nlist_64 symbol = { .n_un.n_strx = 1, .n_type = N_EXT | N_SECT, .n_sect = 1 };
    NSMutableData *data = [NSMutableData dataWithBytes:&header length:sizeof(header)];
    [data appendBytes:&command length:sizeof(command)];
    [data appendBytes:&symbol length:sizeof(symbol)];
    [data appendBytes:"\0_OBJC_CLASS_$_ExampleSupport" length:command.strsize];
    return data;
}
int main(int argc, const char **argv) {
    @autoreleasepool {
        Check([KGSupportLibraryClasses(Fixture()) isEqual:[NSSet setWithObject:@"ExampleSupport"]], @"indexes defined class export");
        Check(KGSupportLibraryClasses(nil).count == 0, @"missing data");
        NSData *valid = Fixture();
        BOOL truncationsRejected = YES;
        for (NSUInteger n = 0; n < valid.length; n++)
            truncationsRejected &= KGSupportLibraryClasses([valid subdataWithRange:NSMakeRange(0, n)]).count == 0;
        Check(truncationsRejected, @"all truncated fixtures rejected");
        NSMutableData *data = Fixture();
        struct mach_header_64 *header = data.mutableBytes;
        header->filetype = MH_EXECUTE;
        Check(!KGSupportLibraryClasses(data).count, @"executables are not support libraries");
        data = Fixture(); header = data.mutableBytes; header->cputype = CPU_TYPE_X86_64;
        Check(!KGSupportLibraryClasses(data).count, @"unsupported architecture rejected");
        data = Fixture(); header = data.mutableBytes; header->magic = FAT_MAGIC;
        Check(!KGSupportLibraryClasses(data).count, @"fat image rejected without guessing slice offsets");
        data = Fixture();
        struct symtab_command *command = (void *)((uint8_t *)data.mutableBytes + sizeof(*header));
        command->cmdsize = 0;
        Check(!KGSupportLibraryClasses(data).count, @"invalid command rejected");
        data = Fixture(); command = (void *)((uint8_t *)data.mutableBytes + sizeof(*header));
        command->nsyms = UINT32_MAX;
        Check(!KGSupportLibraryClasses(data).count, @"symbol count overflow rejected");
        data = Fixture(); command = (void *)((uint8_t *)data.mutableBytes + sizeof(*header));
        command->stroff = UINT32_MAX;
        Check(!KGSupportLibraryClasses(data).count, @"out-of-bounds string table rejected");
        data = Fixture(); command = (void *)((uint8_t *)data.mutableBytes + sizeof(*header));
        struct nlist_64 *symbol = (void *)((uint8_t *)data.mutableBytes + command->symoff);
        symbol->n_type = N_EXT | N_UNDF;
        Check(!KGSupportLibraryClasses(data).count, @"undefined reference cannot claim provider ownership");
        data = Fixture(); command = (void *)((uint8_t *)data.mutableBytes + sizeof(*header));
        symbol = (void *)((uint8_t *)data.mutableBytes + command->symoff); symbol->n_un.n_strx = UINT32_MAX;
        Check(!KGSupportLibraryClasses(data).count, @"invalid symbol string offset rejected");
        data = Fixture(); ((uint8_t *)data.mutableBytes)[data.length - 1] = 'x';
        Check(!KGSupportLibraryClasses(data).count, @"unterminated symbol rejected");
        NSString *guest = @"/container/Guest.app";
        NSString *expected = @"/container/Guest.app/PreferenceBundles/Example.bundle";
        Check([KGStagedPreferenceBundlePath(@"/Library/PreferenceBundles/Example.bundle", guest) isEqual:expected], @"rootful bundle mapping");
        Check([KGStagedPreferenceBundlePath(@"/var/jb/Library/PreferenceBundles/Example.bundle", guest) isEqual:expected], @"rootless bundle mapping");
        Check(!KGStagedPreferenceBundlePath(@"/Library/PreferenceBundles/../Other.bundle", guest), @"traversal rejected");
        Check(!KGStagedPreferenceBundlePath(@"/Library/PreferenceBundles/Example.bundle/file", guest), @"resource paths not treated as bundle roots");
        Check(!KGStagedPreferenceBundlePath(@"/Library/Unrelated/Example.bundle", guest), @"unrelated paths preserved");
        Check(!KGStagedPreferenceBundlePath(@"/Library/PreferenceBundles/Example.bundle", @""), @"missing guest path rejected");
        Check([KGStagedPreferenceResourcePath(@"/var/jb/Library/PreferenceBundles/Example.bundle/placeholder.png", guest)
            isEqual:[expected stringByAppendingPathComponent:@"placeholder.png"]], @"rootless image resource mapping");
        Check([KGStagedPreferenceResourcePath(@"/Library/PreferenceBundles/Example.bundle/en.lproj/image.png", guest)
            isEqual:[expected stringByAppendingPathComponent:@"en.lproj/image.png"]], @"nested image resource mapping");
        Check(!KGStagedPreferenceResourcePath(@"/Library/PreferenceBundles/Example.bundle/../other.png", guest), @"resource traversal rejected");
        Check(!KGStagedPreferenceResourcePath(@"/Library/PreferenceBundles/Example.bundle//image.png", guest), @"empty resource components rejected");
        Check(!KGStagedPreferenceResourcePath(@"/Library/PreferenceBundles/Example.bundle/./image.png", guest), @"relative resource components rejected");
        Check(!KGStagedPreferenceResourcePath(@"/Library/Other/Example.bundle/image.png", guest), @"unrelated image path preserved");
        if (argc == 3) {
            NSData *image = [NSData dataWithContentsOfFile:@(argv[1])];
            Check([KGSupportLibraryClasses(image) containsObject:@(argv[2])], @"real support image exports requested class");
        }
        printf("PASS: guest support libraries (%u assertions)\n", checks);
    }
    return 0;
}
