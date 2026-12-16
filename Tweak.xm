
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <dispatch/dispatch.h>

static void GKAdd(NSMutableString *report, NSString *text) {
    [report appendFormat:@"%@\n", text];
}

static NSString *GKYesNo(BOOL value) {
    return value ? @"YES" : @"NO";
}

static NSString *GKCreateDiagnosticReport(void) {
    NSMutableString *report = [NSMutableString string];

    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(report, @"GK DIAGNOSTIC REPORT");
    GKAdd(report, @"====================");
    GKAdd(report, @"");

    GKAdd(report, @"1. APP INFORMATION");
    GKAdd(report, @"------------------");

    GKAdd(report, [NSString stringWithFormat:
        @"Tweak status: RUNNING"]);

    GKAdd(report, [NSString stringWithFormat:
        @"Bundle ID: %@",
        bundle.bundleIdentifier ?: @"Unknown"]);

    GKAdd(report, [NSString stringWithFormat:
        @"App version: %@",
        info[@"CFBundleShortVersionString"] ?: @"Unknown"]);

    GKAdd(report, [NSString stringWithFormat:
        @"Build: %@",
        info[@"CFBundleVersion"] ?: @"Unknown"]);

    GKAdd(report, [NSString stringWithFormat:
        @"Bundle path: %@",
        bundle.bundlePath ?: @"Unknown"]);

    GKAdd(report, [NSString stringWithFormat:
        @"Executable: %@",
        bundle.executablePath ?: @"Unknown"]);

    GKAdd(report, @"");

    GKAdd(report, @"2. RECEIPT AVAILABILITY");
    GKAdd(report, @"-----------------------");

    NSURL *receiptURL = [bundle appStoreReceiptURL];

    BOOL receiptExists = NO;
    unsigned long long receiptSize = 0;

    if (receiptURL) {
        struct stat receiptStat;

        if (stat(receiptURL.fileSystemRepresentation,
                 &receiptStat) == 0 &&
            S_ISREG(receiptStat.st_mode)) {
            receiptExists = YES;
            receiptSize = (unsigned long long)receiptStat.st_size;
        }
    }

    GKAdd(report, [NSString stringWithFormat:
        @"Receipt URL available: %@",
        GKYesNo(receiptURL != nil)]);

    GKAdd(report, [NSString stringWithFormat:
        @"Receipt file exists: %@",
        GKYesNo(receiptExists)]);

    GKAdd(report, [NSString stringWithFormat:
        @"Receipt file size: %llu bytes",
        receiptSize]);

    GKAdd(report, @"");
    GKAdd(report, @"Note: File existence does not establish receipt validity.");
    GKAdd(report, @"");

    GKAdd(report, @"3. FRAMEWORK AVAILABILITY");
    GKAdd(report, @"-------------------------");

    NSArray *frameworks = @[
        @"StoreKit",
        @"DeviceCheck",
        @"AuthenticationServices",
        @"Security",
        @"WebKit",
        @"CryptoKit"
    ];

    for (NSString *framework in frameworks) {
        NSString *path = [NSString stringWithFormat:
            @"/System/Library/Frameworks/%@.framework",
            framework];

        BOOL exists =
            [[NSFileManager defaultManager] fileExistsAtPath:path];

        GKAdd(report, [NSString stringWithFormat:
            @"%@: %@",
            framework,
            GKYesNo(exists)]);
    }

    GKAdd(report, @"");

    GKAdd(report, @"4. FIREBASE AND AUTHENTICATION CLASSES");
    GKAdd(report, @"--------------------------------------");

    NSArray *classes = @[
        @"FIRApp",
        @"FIRAppCheck",
        @"FIRAppCheckToken",
        @"FIRDeviceCheckProvider",
        @"FIRAppAttestProvider",
        @"FIRAuth",
        @"FIRInstallations",
        @"ASAuthorizationController",
        @"SKReceiptRefreshRequest",
        @"IOSSecurityChecksProvider"
    ];

    for (NSString *className in classes) {
        Class cls = NSClassFromString(className);

        GKAdd(report, [NSString stringWithFormat:
            @"%@: %@",
            className,
            cls ? @"FOUND" : @"NOT FOUND"]);
    }

    GKAdd(report, @"");

    GKAdd(report, @"5. LOADED RELEVANT LIBRARIES");
    GKAdd(report, @"----------------------------");

    uint32_t imageCount = _dyld_image_count();
    NSUInteger matched = 0;

    for (uint32_t i = 0; i < imageCount; i++) {
        const char *imageName = _dyld_get_image_name(i);

        if (!imageName) {
            continue;
        }

        NSString *path =
            [NSString stringWithUTF8String:imageName];

        NSString *lower = path.lowercaseString;

        if ([lower containsString:@"firebase"] ||
            [lower containsString:@"appcheck"] ||
            [lower containsString:@"appattest"] ||
            [lower containsString:@"devicecheck"] ||
            [lower containsString:@"auth0"] ||
            [lower containsString:@"storekit"] ||
            [lower containsString:@"greeneking"] ||
            [lower containsString:@"security"]) {

            GKAdd(report, path);
            matched++;
        }
    }

    if (matched == 0) {
        GKAdd(report, @"No matching loaded libraries found.");
    }

    GKAdd(report, [NSString stringWithFormat:
        @"\nTotal loaded images: %u", imageCount]);

    GKAdd(report, @"");
    GKAdd(report, @"====================");
    GKAdd(report, @"END OF REPORT");

    return report;
}

static UIViewController *GKTopViewController(
    UIViewController *controller
) {
    if (controller.presentedViewController) {
        return GKTopViewController(
            controller.presentedViewController);
    }

    if ([controller isKindOfClass:
            [UINavigationController class]]) {
        return GKTopViewController(
            ((UINavigationController *)controller).visibleViewController);
    }

    if ([controller isKindOfClass:
            [UITabBarController class]]) {
        return GKTopViewController(
            ((UITabBarController *)controller).selectedViewController);
    }

    return controller;
}

static UIWindow *GKGetActiveWindow(void) {
    UIApplication *application =
        [UIApplication sharedApplication];

    for (UIScene *scene in application.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }

        if (scene.activationState !=
            UISceneActivationStateForegroundActive) {
            continue;
        }

        UIWindowScene *windowScene = (UIWindowScene *)scene;

        for (UIWindow *window in windowScene.windows) {
            if (window.isKeyWindow) {
                return window;
            }
        }
    }

    return nil;
}

static void GKShowDiagnostics(void) {
    @autoreleasepool {
        NSString *report = GKCreateDiagnosticReport();

        NSLog(@"[GKDiagnostics] %@", report);

        UIWindow *window = GKGetActiveWindow();

        UIViewController *root = window.rootViewController;

        if (!root) {
            NSLog(@"[GKDiagnostics] No active window.");
            return;
        }

        UIViewController *top = GKTopViewController(root);

        UIAlertController *alert =
            [UIAlertController
                alertControllerWithTitle:@"GK Diagnostics"
                message:report
                preferredStyle:UIAlertControllerStyleAlert];

        UIAlertAction *copy =
            [UIAlertAction
                actionWithTitle:@"Copy diagnostics"
                style:UIAlertActionStyleDefault
                handler:^(UIAlertAction *action) {

                    [UIPasteboard generalPasteboard].string = report;

                    UIAlertController *confirmation =
                        [UIAlertController
                            alertControllerWithTitle:@"Copied"
                            message:@"Diagnostic report copied. Paste it into ChatGPT."
                            preferredStyle:UIAlertControllerStyleAlert];

                    [confirmation addAction:
                        [UIAlertAction
                            actionWithTitle:@"OK"
                            style:UIAlertActionStyleDefault
                            handler:nil]];

                    [top presentViewController:confirmation
                                      animated:YES
                                    completion:nil];
                }];

        UIAlertAction *close =
            [UIAlertAction
                actionWithTitle:@"Close"
                style:UIAlertActionStyleCancel
                handler:nil];

        [alert addAction:copy];
        [alert addAction:close];

        [top presentViewController:alert
                          animated:YES
                        completion:nil];
    }
}

%ctor {
    @autoreleasepool {
        NSLog(@"[GKDiagnostics] Constructor started.");

        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW,
                          3 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKShowDiagnostics();
            }
        );
    }
}
