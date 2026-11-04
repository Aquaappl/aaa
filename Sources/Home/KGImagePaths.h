#import <Foundation/Foundation.h>

typedef const char *(*KGImagePathMapper)(const char *path, char *buffer, size_t size, int forceCreate);
/// UIKit's image-file readers bypass libc/Foundation path hooks. The guest may
/// additionally resolve preference resources into its staged application copy.
void KGImagePathsStart(NSString * _Nullable guestPath, KGImagePathMapper mapper);
