//
//  main.m
//  TweakSettings
//
//  Created by Dana Buehre on 5/16/21.
//
//

#import <UIKit/UIKit.h>
#import <dlfcn.h>

#import "TSAppDelegate.h"
#import "rootless.h"


int main(int argc, char *argv[]) {

    NSString *appDelegateClassName;

    @autoreleasepool {

        // Setup code that might create autoreleased objects goes here.
        appDelegateClassName = NSStringFromClass([TSAppDelegate class]);

        // libraries.plist lists libraries to load before the UI builds. Absolute
        // paths are taken as-is (rootful jailbreak layout); relative entries are
        // resolved inside the app bundle, which is where a guest payload stages
        // them.
        NSArray *librariesToLoad = ARRAY_WITH_PLIST([NSBundle.mainBundle.bundlePath
            stringByAppendingPathComponent:@"libraries.plist"]);
        if (!librariesToLoad.count)
            librariesToLoad = ARRAY_WITH_PLIST(ROOT_PATH_NS(@"/Applications/TweakSettings.app/libraries.plist"));

        for (NSString *path in librariesToLoad) {
            // Absolute entries keep the rootless prefix (upstream layout);
            // relative entries already point inside the app bundle.
            dlopen([path isAbsolutePath] ? ROOT_PATH_NS_VAR(path).UTF8String : path.UTF8String, RTLD_NOW);
        }

    }

    return UIApplicationMain(argc, argv, appDelegateClassName, appDelegateClassName);

}
