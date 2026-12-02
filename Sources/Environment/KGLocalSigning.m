#import "KGLocalSigning.h"

NSString *KGLocalSigningPassword(void) {
    static NSString *password;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSDictionary *info = NSBundle.mainBundle.infoDictionary;
        id value = info[@"KAGURAP12Password"];
        if ([value isKindOfClass:NSString.class] && [value length]) password = value;
    });
    return password;
}
