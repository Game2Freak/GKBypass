
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static void GKLogDiagnostics(void) {
    @autoreleasepool {
        NSBundle *bundle = [NSBundle mainBundle];
        NSDictionary *info = [bundle infoDictionary];

        NSLog(@"[GKDiagnostics] ---- Diagnostic report ----");
        NSLog(@"[GKDiagnostics] Tweak is running.");
        NSLog(@"[GKDiagnostics] Bundle ID: %@",
              [bundle bundleIdentifier]);
        NSLog(@"[GKDiagnostics] Bundle path: %@",
              [bundle bundlePath]);
        NSLog(@"[GKDiagnostics] Executable: %@",
              [bundle executablePath]);
        NSLog(@"[GKDiagnostics] App version: %@",
              info[@"CFBundleShortVersionString"]);
        NSLog(@"[GKDiagnostics] Build: %@",
              info[@"CFBundleVersion"]);

        Class targetClass = objc_getClass("IOSSecurityChecksProvider");

        if (targetClass) {
            NSLog(@"[GKDiagnostics] IOSSecurityChecksProvider: FOUND");

            Method instanceMethod =
                class_getInstanceMethod(targetClass,
                                        sel_registerName("passesSecurityChecks"));

            Method classMethod =
                class_getClassMethod(targetClass,
                                     sel_registerName("passesSecurityChecks"));

            NSLog(@"[GKDiagnostics] Instance selector exists: %@",
                  instanceMethod ? @"YES" : @"NO");
            NSLog(@"[GKDiagnostics] Class selector exists: %@",
                  classMethod ? @"YES" : @"NO");

            const char *imageName = class_getImageName(targetClass);
            NSLog(@"[GKDiagnostics] Class image: %s",
                  imageName ? imageName : "unknown");
        } else {
            NSLog(@"[GKDiagnostics] IOSSecurityChecksProvider: NOT FOUND");
        }

        NSLog(@"[GKDiagnostics] ---- End report ----");
    }
}

%ctor {
    @autoreleasepool {
        NSLog(@"[GKDiagnostics] Constructor started.");

        GKLogDiagnostics();

        // Check again in case the app loads the relevant class later.
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                NSLog(@"[GKDiagnostics] Delayed check:");
                GKLogDiagnostics();
            }
        );
    }
}
