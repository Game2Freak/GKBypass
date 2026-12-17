
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <DeviceCheck/DeviceCheck.h>
#import <StoreKit/StoreKit.h>
#import <objc/runtime.h>
#import <sys/stat.h>
#import <unistd.h>
#import <dispatch/dispatch.h>

static NSMutableArray *GKNetworkEvents;
static NSMutableArray *GKSnapshots;

static IMP GKOriginalRequestTask = NULL;
static IMP GKOriginalURLTask = NULL;

static BOOL GKAppAttestSupported = NO;
static BOOL GKAppAttestChecked = NO;
static NSString *GKAppAttestStatus = @"Not checked";
static NSString *GKDeviceModel = @"Unknown";
static NSString *GKiOSVersion = @"Unknown";

static void GKAdd(NSMutableString *r, NSString *s) {
    [r appendFormat:@"%@\n", s ?: @"Unknown"];
}

static NSString *GKBool(BOOL value) {
    return value ? @"YES" : @"NO";
}

static NSString *GKTime(void) {
    NSDateFormatter *f = [[NSDateFormatter alloc] init];
    f.dateFormat = @"HH:mm:ss.SSS";
    return [f stringFromDate:[NSDate date]];
}

static NSString *GKAppState(void) {
    switch ([UIApplication sharedApplication].applicationState) {
        case UIApplicationStateActive: return @"ACTIVE";
        case UIApplicationStateInactive: return @"INACTIVE";
        case UIApplicationStateBackground: return @"BACKGROUND";
        default: return @"UNKNOWN";
    }
}

// --------------------------------------------------
// DEVICE INFORMATION
// --------------------------------------------------

static void GKCheckAppAttest(void) {
    @try {
        if (@available(iOS 14.0, *)) {
            DCAppAttestService *service =
                [DCAppAttestService sharedService];

            GKAppAttestSupported = service.isSupported;
            GKAppAttestChecked = YES;

            GKAppAttestStatus = GKAppAttestSupported
                ? @"SUPPORTED"
                : @"NOT SUPPORTED";
        } else {
            GKAppAttestStatus =
                @"iOS version does not support App Attest";
        }
    }
    @catch (NSException *exception) {
        GKAppAttestStatus = [NSString stringWithFormat:
            @"CHECK EXCEPTION: %@", exception.name ?: @"Unknown"];
    }

    NSLog(@"[GKDiagnostics] App Attest availability: %@",
          GKAppAttestStatus);
}

static void GKCollectDeviceInfo(void) {
    UIDevice *device = [UIDevice currentDevice];

    GKiOSVersion = device.systemVersion ?: @"Unknown";

    // This uses the public device model identifier where available.
    // No personal device identifiers are collected.
    GKDeviceModel = device.model ?: @"Unknown";
}

// --------------------------------------------------
// RECEIPT METADATA
// --------------------------------------------------

static void GKCaptureReceipt(NSString *label) {
    NSURL *url = [NSBundle mainBundle].appStoreReceiptURL;

    BOOL exists = NO;
    BOOL regular = NO;
    BOOL readable = NO;
    unsigned long long size = 0;

    if (url) {
        struct stat st;

        if (stat(url.fileSystemRepresentation, &st) == 0) {
            exists = YES;
            regular = S_ISREG(st.st_mode);

            if (regular) {
                size = (unsigned long long)st.st_size;
                readable = access(url.fileSystemRepresentation, R_OK) == 0;
            }
        }
    }

    NSString *entry = [NSString stringWithFormat:
        @"[%@] State: %@ | Receipt URL: %@ | Exists: %@ | "
         "Regular: %@ | Readable: %@ | Size: %llu bytes",
        label, GKAppState(), GKBool(url != nil),
        GKBool(exists), GKBool(regular), GKBool(readable), size];

    @synchronized (GKSnapshots) {
        [GKSnapshots addObject:entry];
    }

    NSLog(@"[GKDiagnostics] %@", entry);
}

// --------------------------------------------------
// SAFE FIREBASE OPERATION IDENTIFICATION
// --------------------------------------------------

static NSString *GKSafeOperation(NSURL *url) {
    if (![url.host.lowercaseString
          isEqualToString:@"firebaseappcheck.googleapis.com"]) {
        return @"Not an App Check endpoint";
    }

    NSString *last = url.lastPathComponent ?: @"";
    NSRange colon = [last rangeOfString:@":"
                                options:NSBackwardsSearch];

    if (colon.location == NSNotFound ||
        colon.location + 1 >= last.length) {
        return @"App Check operation unidentified";
    }

    NSString *operation =
        [last substringFromIndex:colon.location + 1];

    NSArray *allowed = @[
        @"exchangeDeviceCheckToken",
        @"exchangeAppAttestAttestation",
        @"exchangeAppAttestAssertion",
        @"generatePlayIntegrityChallenge"
    ];

    if ([allowed containsObject:operation]) {
        return operation;
    }

    return @"Other / unrecognised App Check operation";
}

// --------------------------------------------------
// NETWORK MONITORING
// --------------------------------------------------

static void GKRecordNetwork(
    NSURLRequest *request,
    NSURLResponse *response,
    NSError *error,
    NSString *source
) {
    NSURL *url = request.URL;

    NSString *host = url.host ?: @"Unknown";
    NSString *method = request.HTTPMethod ?: @"Unknown";
    NSString *operation = GKSafeOperation(url);

    NSString *status = @"No HTTP response";

    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        status = [NSString stringWithFormat:
            @"HTTP status: %ld",
            (long)((NSHTTPURLResponse *)response).statusCode];
    }

    NSString *errorText = @"No transport error";

    if (error) {
        errorText = [NSString stringWithFormat:
            @"Error domain: %@; code: %ld",
            error.domain ?: @"Unknown", (long)error.code];
    }

    NSString *event = [NSString stringWithFormat:
        @"[%@] %@ | Host: %@ | Method: %@ | "
         "Operation: %@ | %@ | %@",
        GKTime(), source, host, method, operation,
        status, errorText];

    @synchronized (GKNetworkEvents) {
        [GKNetworkEvents addObject:event];

        while (GKNetworkEvents.count > 80) {
            [GKNetworkEvents removeObjectAtIndex:0];
        }
    }

    NSLog(@"[GKDiagnostics] %@", event);
}

static NSURLSessionDataTask *GKRequestTask(
    id self,
    SEL cmd,
    NSURLRequest *request,
    void (^completion)(NSData *, NSURLResponse *, NSError *)
) {
    if (!GKOriginalRequestTask) return nil;

    void (^wrapped)(NSData *, NSURLResponse *, NSError *) =
    ^(NSData *data, NSURLResponse *response, NSError *error) {
        GKRecordNetwork(request, response, error, @"Request task");

        if (completion) completion(data, response, error);
    };

    typedef NSURLSessionDataTask *(*OriginalFunction)(
        id, SEL, NSURLRequest *,
        void (^)(NSData *, NSURLResponse *, NSError *)
    );

    return ((OriginalFunction)GKOriginalRequestTask)(
        self, cmd, request, wrapped);
}

static NSURLSessionDataTask *GKURLTask(
    id self,
    SEL cmd,
    NSURL *url,
    void (^completion)(NSData *, NSURLResponse *, NSError *)
) {
    if (!GKOriginalURLTask) return nil;

    NSURLRequest *request = [NSURLRequest requestWithURL:url];

    void (^wrapped)(NSData *, NSURLResponse *, NSError *) =
    ^(NSData *data, NSURLResponse *response, NSError *error) {
        GKRecordNetwork(request, response, error, @"URL task");

        if (completion) completion(data, response, error);
    };

    typedef NSURLSessionDataTask *(*OriginalFunction)(
        id, SEL, NSURL *,
        void (^)(NSData *, NSURLResponse *, NSError *)
    );

    return ((OriginalFunction)GKOriginalURLTask)(
        self, cmd, url, wrapped);
}

static void GKInstallNetworkHooks(void) {
    Class cls = [NSURLSession class];

    SEL requestSelector =
        @selector(dataTaskWithRequest:completionHandler:);

    SEL urlSelector =
        @selector(dataTaskWithURL:completionHandler:);

    Method requestMethod =
        class_getInstanceMethod(cls, requestSelector);

    Method urlMethod =
        class_getInstanceMethod(cls, urlSelector);

    if (requestMethod && !GKOriginalRequestTask) {
        GKOriginalRequestTask = method_setImplementation(
            requestMethod, (IMP)GKRequestTask);
    }

    if (urlMethod && !GKOriginalURLTask) {
        GKOriginalURLTask = method_setImplementation(
            urlMethod, (IMP)GKURLTask);
    }
}

// --------------------------------------------------
// REPORT
// --------------------------------------------------

static NSString *GKCreateReport(void) {
    NSMutableString *r = [NSMutableString string];

    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(r, @"GK DIAGNOSTIC REPORT - VERSION 10");
    GKAdd(r, @"==================================");
    GKAdd(r, [NSString stringWithFormat:@"Report time: %@", GKTime()]);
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

    GKAdd(r, [NSString stringWithFormat:
        @"App state: %@", GKAppState()]);

    GKAdd(r, @"");

    GKAdd(r, @"2. DEVICE INFORMATION");
    GKAdd(r, @"---------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"Device model: %@", GKDeviceModel]);

    GKAdd(r, [NSString stringWithFormat:
        @"iOS version: %@", GKiOSVersion]);

    GKAdd(r, @"");

    GKAdd(r, @"3. APPLE APP ATTEST AVAILABILITY");
    GKAdd(r, @"--------------------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"Availability checked: %@",
        GKBool(GKAppAttestChecked)]);

    GKAdd(r, [NSString stringWithFormat:
        @"DCAppAttestService.isSupported: %@",
        GKAppAttestStatus]);

    GKAdd(r, @"No attestation was generated.");
    GKAdd(r, @"No keys or tokens were requested.");

    GKAdd(r, @"");

    GKAdd(r, @"4. RECEIPT METADATA");
    GKAdd(r, @"-------------------");

    GKAdd(r, @"Receipt contents were not read.");
    GKAdd(r, @"Receipt refresh was not requested.");

    @synchronized (GKSnapshots) {
        for (NSString *entry in GKSnapshots) {
            GKAdd(r, entry);
        }
    }

    GKAdd(r, @"");

    GKAdd(r, @"5. FIREBASE CLASS AVAILABILITY");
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
            @"%@: %@",
            name,
            NSClassFromString(name) ? @"FOUND" : @"NOT FOUND"]);
    }

    GKAdd(r, @"");

    GKAdd(r, @"6. NETWORK EVENTS");
    GKAdd(r, @"-----------------");

    GKAdd(r, @"Only host, method, allow-listed operation, HTTP status and limited error metadata recorded.");
    GKAdd(r, @"No credentials, tokens, cookies, headers or bodies collected.");

    @synchronized (GKNetworkEvents) {
        if (GKNetworkEvents.count == 0) {
            GKAdd(r, @"No network completion events captured.");
        } else {
            for (NSString *event in GKNetworkEvents) {
                GKAdd(r, event);
            }
        }
    }

    GKAdd(r, @"");

    GKAdd(r, @"7. NETWORK HOOK STATUS");
    GKAdd(r, @"----------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"Request-task hook: %@",
        GKOriginalRequestTask ? @"INSTALLED" : @"NOT INSTALLED"]);

    GKAdd(r, [NSString stringWithFormat:
        @"URL-task hook: %@",
        GKOriginalURLTask ? @"INSTALLED" : @"NOT INSTALLED"]);

    GKAdd(r, @"");
    GKAdd(r, @"==================================");
    GKAdd(r, @"END OF REPORT");

    return r;
}

// --------------------------------------------------
// DISPLAY REPORT
// --------------------------------------------------

static UIViewController *GKTop(UIViewController *vc) {
    if (vc.presentedViewController) {
        return GKTop(vc.presentedViewController);
    }

    if ([vc isKindOfClass:[UINavigationController class]]) {
        return GKTop(((UINavigationController *)vc).visibleViewController);
    }

    if ([vc isKindOfClass:[UITabBarController class]]) {
        return GKTop(((UITabBarController *)vc).selectedViewController);
    }

    return vc;
}

static UIWindow *GKActiveWindow(void) {
    for (UIScene *scene in
         [UIApplication sharedApplication].connectedScenes) {

        if (![scene isKindOfClass:[UIWindowScene class]]) continue;

        if (scene.activationState !=
            UISceneActivationStateForegroundActive) continue;

        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.isKeyWindow) return window;
        }
    }

    return nil;
}

static void GKShowReport(void) {
    NSString *report = GKCreateReport();

    NSLog(@"[GKDiagnostics] %@", report);

    UIWindow *window = GKActiveWindow();

    if (!window.rootViewController) {
        NSLog(@"[GKDiagnostics] No active window.");
        return;
    }

    UIViewController *top = GKTop(window.rootViewController);

    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:@"GK Diagnostics v10"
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

// --------------------------------------------------
// CONSTRUCTOR
// --------------------------------------------------

%ctor {
    @autoreleasepool {
        GKNetworkEvents = [NSMutableArray array];
        GKSnapshots = [NSMutableArray array];

        NSLog(@"[GKDiagnostics] Version 10 loaded at %@", GKTime());

        GKCollectDeviceInfo();
        GKCheckAppAttest();
        GKInstallNetworkHooks();

        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKCaptureReceipt(@"5 seconds after tweak load");
            });

        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKCaptureReceipt(@"20 seconds after tweak load");
            });

        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 35 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKShowReport();
            });
    }
}
