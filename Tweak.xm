
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <StoreKit/StoreKit.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <unistd.h>
#import <dispatch/dispatch.h>

static NSMutableArray *GKReceiptSnapshots;

static void GKAdd(NSMutableString *report, NSString *text) {
    [report appendFormat:@"%@\n", text ?: @"Unknown"];
}

static NSString *GKBool(BOOL value) {
    return value ? @"YES" : @"NO";
}

static NSString *GKClassStatus(NSString *name) {
    return NSClassFromString(name) ? @"FOUND" : @"NOT FOUND";
}

static NSString *GKAppState(void) {
    switch ([UIApplication sharedApplication].applicationState) {
        case UIApplicationStateActive:
            return @"ACTIVE";
        case UIApplicationStateInactive:
            return @"INACTIVE";
        case UIApplicationStateBackground:
            return @"BACKGROUND";
        default:
            return @"UNKNOWN";
    }
}

// Read receipt file metadata only. Never reads receipt contents.
static void GKCaptureReceiptSnapshot(NSString *label) {
    NSBundle *bundle = [NSBundle mainBundle];
    NSURL *receiptURL = bundle.appStoreReceiptURL;

    BOOL exists = NO;
    BOOL readable = NO;
    unsigned long long size = 0;
    BOOL regularFile = NO;

    if (receiptURL) {
        struct stat st;

        if (stat(receiptURL.fileSystemRepresentation, &st) == 0) {
            exists = YES;
            regularFile = S_ISREG(st.st_mode);

            if (regularFile) {
                size = (unsigned long long)st.st_size;
                readable = (access(receiptURL.fileSystemRepresentation, R_OK) == 0);
            }
        }
    }

    NSString *snapshot = [NSString stringWithFormat:
        @"[%@]\n"
        "App state: %@\n"
        "Receipt URL available: %@\n"
        "Receipt file exists: %@\n"
        "Regular file: %@\n"
        "Readable: %@\n"
        "File size: %llu bytes\n",
        label,
        GKAppState(),
        GKBool(receiptURL != nil),
        GKBool(exists),
        GKBool(regularFile),
        GKBool(readable),
        size
    ];

    [GKReceiptSnapshots addObject:snapshot];

    NSLog(@"[GKDiagnostics] Receipt snapshot: %@", snapshot);
}

static NSString *GKCreateReport(void) {
    NSMutableString *r = [NSMutableString string];
    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(r, @"GK DIAGNOSTIC REPORT - VERSION 4");
    GKAdd(r, @"=================================");
    GKAdd(r, @"");

    GKAdd(r, @"1. APP INFORMATION");
    GKAdd(r, @"------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"Bundle ID: %@", bundle.bundleIdentifier ?: @"Unknown"]);

    GKAdd(r, [NSString stringWithFormat:
        @"Version: %@", info[@"CFBundleShortVersionString"] ?: @"Unknown"]);

    GKAdd(r, [NSString stringWithFormat:
        @"Build: %@", info[@"CFBundleVersion"] ?: @"Unknown"]);

    GKAdd(r, [NSString stringWithFormat:
        @"Bundle path: %@", bundle.bundlePath ?: @"Unknown"]);

    GKAdd(r, @"");

    GKAdd(r, @"2. RECEIPT MONITORING");
    GKAdd(r, @"---------------------");
    GKAdd(r, @"Metadata only. Receipt contents were NOT read.");
    GKAdd(r, @"Receipt refresh was NOT requested.");
    GKAdd(r, @"");

    if (GKReceiptSnapshots.count > 0) {
        for (NSString *snapshot in GKReceiptSnapshots) {
            GKAdd(r, snapshot);
        }
    } else {
        GKAdd(r, @"No receipt snapshots were captured.");
    }

    GKAdd(r, @"3. FIREBASE CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *firebaseClasses = @[
        @"FIRApp",
        @"FIRAppCheck",
        @"FIRAppCheckToken",
        @"FIRAppCheckProvider",
        @"FIRAppCheckProviderFactory",
        @"FIRDeviceCheckProvider",
        @"FIRAppAttestProvider",
        @"FIRInstallations",
        @"FIRAuth"
    ];

    for (NSString *name in firebaseClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
    }

    GKAdd(r, @"");

    GKAdd(r, @"4. FIREBASE APP CHECK API AVAILABILITY");
    GKAdd(r, @"--------------------------------------");

    Class appCheckClass = NSClassFromString(@"FIRAppCheck");

    if (appCheckClass) {
        SEL sharedSelector = NSSelectorFromString(@"appCheck");

        GKAdd(r, [NSString stringWithFormat:
            @"appCheck selector: %@",
            [appCheckClass respondsToSelector:sharedSelector]
                ? @"AVAILABLE" : @"NOT AVAILABLE"]);

        SEL tokenSelector =
            NSSelectorFromString(@"tokenForcingRefresh:completion:");

        GKAdd(r, [NSString stringWithFormat:
            @"Token request selector: %@",
            [appCheckClass instancesRespondToSelector:tokenSelector]
                ? @"AVAILABLE" : @"NOT AVAILABLE"]);
    } else {
        GKAdd(r, @"FIRAppCheck class unavailable.");
    }

    GKAdd(r, @"No App Check token requested or modified.");
    GKAdd(r, @"");

    GKAdd(r, @"5. STOREKIT CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *storeClasses = @[
        @"SKPaymentQueue",
        @"SKReceiptRefreshRequest",
        @"SKProductsRequest",
        @"SKPaymentTransaction",
        @"SKStorefront",
        @"SKAppTransaction"
    ];

    for (NSString *name in storeClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
    }

    GKAdd(r, @"");

    GKAdd(r, @"6. SECURITY CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *securityClasses = @[
        @"DCDevice",
        @"DCAppAttestService",
        @"ASAuthorizationController",
        @"IOSSecurityChecksProvider"
    ];

    for (NSString *name in securityClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
    }

    GKAdd(r, @"");

    GKAdd(r, @"7. LOADED RELEVANT LIBRARIES");
    GKAdd(r, @"----------------------------");

    uint32_t count = _dyld_image_count();
    NSUInteger matches = 0;

    for (uint32_t i = 0; i < count; i++) {
        const char *raw = _dyld_get_image_name(i);
        if (!raw) continue;

        NSString *path = [NSString stringWithUTF8String:raw];
        NSString *lower = path.lowercaseString;

        if ([lower containsString:@"firebase"] ||
            [lower containsString:@"appcheck"] ||
            [lower containsString:@"appattest"] ||
            [lower containsString:@"devicecheck"] ||
            [lower containsString:@"auth0"] ||
            [lower containsString:@"storekit"]) {
            GKAdd(r, path);
            matches++;
        }
    }

    if (matches == 0) {
        GKAdd(r, @"No matching libraries found.");
    }

    GKAdd(r, [NSString stringWithFormat:
        @"Total loaded images: %u", count]);

    GKAdd(r, @"");
    GKAdd(r, @"=================================");
    GKAdd(r, @"END OF REPORT");

    return r;
}

static UIViewController *GKTop(UIViewController *vc) {
    if (vc.presentedViewController)
        return GKTop(vc.presentedViewController);

    if ([vc isKindOfClass:[UINavigationController class]])
        return GKTop(((UINavigationController *)vc).visibleViewController);

    if ([vc isKindOfClass:[UITabBarController class]])
        return GKTop(((UITabBarController *)vc).selectedViewController);

    return vc;
}

static UIWindow *GKWindow(void) {
    for (UIScene *scene in
         [UIApplication sharedApplication].connectedScenes) {

        if (![scene isKindOfClass:[UIWindowScene class]])
            continue;

        if (scene.activationState !=
            UISceneActivationStateForegroundActive)
            continue;

        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.isKeyWindow)
                return window;
        }
    }

    return nil;
}

static void GKShow(void) {
    NSString *report = GKCreateReport();

    NSLog(@"[GKDiagnostics] Final report: %@", report);

    UIWindow *window = GKWindow();
    if (!window.rootViewController) return;

    UIViewController *top = GKTop(window.rootViewController);

    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:@"GK Diagnostics v4"
            message:report
            preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:
        [UIAlertAction actionWithTitle:@"Copy diagnostics"
            style:UIAlertActionStyleDefault
            handler:^(UIAlertAction *action) {

                [UIPasteboard generalPasteboard].string = report;

                UIAlertController *done =
                    [UIAlertController alertControllerWithTitle:@"Copied"
                        message:@"Paste the report into ChatGPT."
                        preferredStyle:UIAlertControllerStyleAlert];

                [done addAction:
                    [UIAlertAction actionWithTitle:@"OK"
                        style:UIAlertActionStyleDefault
                        handler:nil]];

                [top presentViewController:done
                    animated:YES completion:nil];
            }]];

    [alert addAction:
        [UIAlertAction actionWithTitle:@"Close"
            style:UIAlertActionStyleCancel
            handler:nil]];

    [top presentViewController:alert animated:YES completion:nil];
}

%ctor {
    @autoreleasepool {
        GKReceiptSnapshots = [NSMutableArray array];

        NSLog(@"[GKDiagnostics] Version 4 loaded.");

        // Capture receipt state at several points during normal app use.
        NSArray *times = @[@3, @15, @30, @60];
        
        for (NSNumber *seconds in times) {
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW,
                    (int64_t)(seconds.doubleValue * NSEC_PER_SEC)),
                dispatch_get_main_queue(), ^{
                    GKCaptureReceiptSnapshot(
                        [NSString stringWithFormat:
                            @"%ld seconds after tweak load",
                            (long)seconds.integerValue]);
                });
        }

        // Show the collected report after the final snapshot.
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 63 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKShow();
            });
    }
}
