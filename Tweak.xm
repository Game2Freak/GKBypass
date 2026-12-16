
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <StoreKit/StoreKit.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <unistd.h>
#import <dispatch/dispatch.h>

static NSMutableArray *GKReceiptSnapshots;
static NSMutableArray *GKNetworkEvents;
static NSMutableArray *GKAppCheckEvents;

static IMP GKOriginalRequestTask = NULL;
static IMP GKOriginalURLTask = NULL;
static IMP GKOriginalAppCheckToken = NULL;

static BOOL GKAppCheckHookInstalled = NO;
static NSUInteger GKAppCheckRequestCount = 0;

static void GKAdd(NSMutableString *r, NSString *s) {
    [r appendFormat:@"%@\n", s ?: @"Unknown"];
}

static NSString *GKBool(BOOL v) {
    return v ? @"YES" : @"NO";
}

static NSString *GKClassStatus(NSString *name) {
    return NSClassFromString(name) ? @"FOUND" : @"NOT FOUND";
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
// SAFE URL OPERATION SANITISER
// Only recognises known Firebase App Check path shapes.
// Never returns project IDs, app IDs, query strings,
// fragments, or arbitrary URL path components.
// --------------------------------------------------

static NSString *GKSafeOperation(NSURL *url) {
    if (!url) return @"<path unavailable>";

    NSString *host = url.host.lowercaseString ?: @"";

    if (![host isEqualToString:@"firebaseappcheck.googleapis.com"]) {
        return @"<not an App Check endpoint>";
    }

    NSArray *parts = url.path.pathComponents;

    // Expected shape:
    // /v1/projects/PROJECT_ID/apps/APP_ID:operationName

    if (parts.count >= 6 &&
        [parts[1] isEqualToString:@"v1"] &&
        [parts[2] isEqualToString:@"projects"] &&
        [parts[4] isEqualToString:@"apps"]) {

        NSString *last = parts[5];
        NSRange colon = [last rangeOfString:@":"];

        if (colon.location != NSNotFound &&
            colon.location + 1 < last.length) {

            NSString *operation =
                [last substringFromIndex:colon.location + 1];

            NSCharacterSet *allowed =
                [NSCharacterSet characterSetWithCharactersInString:
                    @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"];

            if ([operation rangeOfCharacterFromSet:
                    allowed.invertedSet].location == NSNotFound) {

                return [NSString stringWithFormat:
                    @"/v1/projects/<redacted>/apps/<redacted>:%@",
                    operation
                ];
            }
        }

        return @"/v1/projects/<redacted>/apps/<redacted>:<operation redacted>";
    }

    return @"<Firebase path redacted>";
}

// --------------------------------------------------
// RECEIPT DIAGNOSTICS
// Metadata only. Receipt contents are never read.
// --------------------------------------------------

static void GKCaptureReceiptSnapshot(NSString *label) {
    NSURL *url = [NSBundle mainBundle].appStoreReceiptURL;

    BOOL exists = NO;
    BOOL readable = NO;
    BOOL regular = NO;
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

    NSString *snapshot = [NSString stringWithFormat:
        @"[%@]\nApp state: %@\nReceipt URL available: %@\n"
         "Receipt file exists: %@\nRegular file: %@\n"
         "Readable: %@\nFile size: %llu bytes\n",
        label, GKAppState(), GKBool(url != nil),
        GKBool(exists), GKBool(regular), GKBool(readable), size
    ];

    @synchronized (GKReceiptSnapshots) {
        [GKReceiptSnapshots addObject:snapshot];
    }

    NSLog(@"[GKDiagnostics] %@", snapshot);
}

// --------------------------------------------------
// NETWORK DIAGNOSTICS
// Records hostname, method, sanitised operation,
// HTTP status and transport error metadata only.
// --------------------------------------------------

static void GKRecordNetworkEvent(
    NSURLRequest *request,
    NSURLResponse *response,
    NSError *error,
    NSString *source
) {
    NSURL *url = request.URL;
    NSString *host = url.host ?: @"Unknown";
    NSString *method = request.HTTPMethod ?: @"Unknown";
    NSString *operation = GKSafeOperation(url);

    NSString *outcome = @"No HTTP response";

    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        outcome = [NSString stringWithFormat:
            @"HTTP status: %ld", (long)http.statusCode];
    }

    NSString *errorInfo = @"No transport error";

    if (error) {
        errorInfo = [NSString stringWithFormat:
            @"Error domain: %@; code: %ld",
            error.domain ?: @"Unknown", (long)error.code];
    }

    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss";

    NSString *event = [NSString stringWithFormat:
        @"[%@] %@\nHost: %@\nMethod: %@\nAPI operation: %@\n%@\n%@",
        [formatter stringFromDate:[NSDate date]],
        source, host, method, operation, outcome, errorInfo
    ];

    @synchronized (GKNetworkEvents) {
        [GKNetworkEvents addObject:event];

        while (GKNetworkEvents.count > 60) {
            [GKNetworkEvents removeObjectAtIndex:0];
        }
    }

    NSLog(@"[GKDiagnostics] Network event: %@", event);
}

static NSURLSessionDataTask *GKRequestTask(
    id self,
    SEL cmd,
    NSURLRequest *request,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)
) {
    if (!GKOriginalRequestTask) return nil;

    void (^wrapped)(NSData *, NSURLResponse *, NSError *) =
    ^(NSData *data, NSURLResponse *response, NSError *error) {
        GKRecordNetworkEvent(
            request, response, error, @"NSURLSession request task");

        if (completionHandler) completionHandler(data, response, error);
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
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)
) {
    if (!GKOriginalURLTask) return nil;

    NSURLRequest *request = [NSURLRequest requestWithURL:url];

    void (^wrapped)(NSData *, NSURLResponse *, NSError *) =
    ^(NSData *data, NSURLResponse *response, NSError *error) {
        GKRecordNetworkEvent(
            request, response, error, @"NSURLSession URL task");

        if (completionHandler) completionHandler(data, response, error);
    };

    typedef NSURLSessionDataTask *(*OriginalFunction)(
        id, SEL, NSURL *,
        void (^)(NSData *, NSURLResponse *, NSError *)
    );

    return ((OriginalFunction)GKOriginalURLTask)(
        self, cmd, url, wrapped);
}

static void GKInstallNetworkMonitoring(void) {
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
        NSLog(@"[GKDiagnostics] Request-task hook installed.");
    }

    if (urlMethod && !GKOriginalURLTask) {
        GKOriginalURLTask = method_setImplementation(
            urlMethod, (IMP)GKURLTask);
        NSLog(@"[GKDiagnostics] URL-task hook installed.");
    }
}

// --------------------------------------------------
// FIREBASE APP CHECK CALLBACK DIAGNOSTICS
// Records callback metadata only; never reads tokens.
// --------------------------------------------------

typedef void (^GKAppCheckCompletion)(id token, NSError *error);

static void GKRecordAppCheckEvent(id token, NSError *error) {
    NSString *errorInfo = @"No error";

    if (error) {
        errorInfo = [NSString stringWithFormat:
            @"Error domain: %@; code: %ld",
            error.domain ?: @"Unknown", (long)error.code];
    }

    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss";

    NSString *event = [NSString stringWithFormat:
        @"[%@]\nToken object returned: %@\n%@",
        [formatter stringFromDate:[NSDate date]],
        token ? @"YES" : @"NO",
        errorInfo
    ];

    @synchronized (GKAppCheckEvents) {
        [GKAppCheckEvents addObject:event];

        while (GKAppCheckEvents.count > 30) {
            [GKAppCheckEvents removeObjectAtIndex:0];
        }
    }

    NSLog(@"[GKDiagnostics] App Check result: %@", event);
}

static void GKAppCheckTokenRequest(
    id self,
    SEL cmd,
    BOOL forcingRefresh,
    GKAppCheckCompletion completion
) {
    if (!GKOriginalAppCheckToken) return;

    @synchronized (GKAppCheckEvents) {
        GKAppCheckRequestCount++;
    }

    NSLog(@"[GKDiagnostics] App Check token request observed.");

    GKAppCheckCompletion wrapped = nil;

    if (completion) {
        wrapped = ^(id token, NSError *error) {
            GKRecordAppCheckEvent(token, error);
            completion(token, error);
        };
    }

    typedef void (*OriginalFunction)(
        id, SEL, BOOL, GKAppCheckCompletion);

    ((OriginalFunction)GKOriginalAppCheckToken)(
        self, cmd, forcingRefresh, wrapped);
}

static void GKInstallAppCheckHook(void) {
    if (GKAppCheckHookInstalled) return;

    Class cls = NSClassFromString(@"FIRAppCheck");
    if (!cls) return;

    SEL selector =
        NSSelectorFromString(@"tokenForcingRefresh:completion:");

    Method method = class_getInstanceMethod(cls, selector);
    if (!method) return;

    GKOriginalAppCheckToken = method_setImplementation(
        method, (IMP)GKAppCheckTokenRequest);

    GKAppCheckHookInstalled = (GKOriginalAppCheckToken != NULL);
}

// --------------------------------------------------
// REPORT GENERATION
// --------------------------------------------------

static NSString *GKCreateReport(void) {
    NSMutableString *r = [NSMutableString string];
    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(r, @"GK DIAGNOSTIC REPORT - VERSION 7");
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
    GKAdd(r, @"Metadata only. Receipt contents NOT read.");
    GKAdd(r, @"Receipt refresh NOT requested.");
    GKAdd(r, @"");

    @synchronized (GKReceiptSnapshots) {
        for (NSString *s in GKReceiptSnapshots) GKAdd(r, s);
    }

    GKAdd(r, @"3. NETWORK DIAGNOSTICS");
    GKAdd(r, @"----------------------");
    GKAdd(r, @"Hostname, method, sanitised API operation and response metadata only.");
    GKAdd(r, @"No credentials, tokens, cookies, headers or body data collected.");
    GKAdd(r, @"URLs, query strings and dynamic project/app identifiers are not recorded.");
    GKAdd(r, @"Requests and responses are not modified.");
    GKAdd(r, @"");

    @synchronized (GKNetworkEvents) {
        if (GKNetworkEvents.count == 0) {
            GKAdd(r, @"No network completion events captured.");
        } else {
            for (NSString *event in GKNetworkEvents) {
                GKAdd(r, event);
                GKAdd(r, @"");
            }
        }
    }

    GKAdd(r, @"4. FIREBASE APP CHECK TOKEN DIAGNOSTICS");
    GKAdd(r, @"--------------------------------------");
    GKAdd(r, [NSString stringWithFormat:
        @"App Check class: %@", GKClassStatus(@"FIRAppCheck")]);
    GKAdd(r, [NSString stringWithFormat:
        @"Token request hook: %@",
        GKAppCheckHookInstalled ? @"INSTALLED" : @"NOT INSTALLED"]);

    @synchronized (GKAppCheckEvents) {
        GKAdd(r, [NSString stringWithFormat:
            @"Token requests observed: %lu",
            (unsigned long)GKAppCheckRequestCount]);

        if (GKAppCheckEvents.count == 0) {
            GKAdd(r, @"No token-request callbacks captured.");
        } else {
            for (NSString *event in GKAppCheckEvents) {
                GKAdd(r, event);
                GKAdd(r, @"");
            }
        }
    }

    GKAdd(r, @"Token contents were NOT accessed or recorded.");
    GKAdd(r, @"App Check results were not modified.");
    GKAdd(r, @"");

    GKAdd(r, @"5. NETWORK MONITOR STATUS");
    GKAdd(r, @"-------------------------");
    GKAdd(r, [NSString stringWithFormat:
        @"Request task hook: %@",
        GKOriginalRequestTask ? @"INSTALLED" : @"NOT INSTALLED"]);
    GKAdd(r, [NSString stringWithFormat:
        @"URL task hook: %@",
        GKOriginalURLTask ? @"INSTALLED" : @"NOT INSTALLED"]);
    GKAdd(r, @"Other networking APIs may not appear.");
    GKAdd(r, @"");

    GKAdd(r, @"6. FIREBASE CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *firebaseClasses = @[
        @"FIRApp", @"FIRAppCheck", @"FIRAppCheckToken",
        @"FIRAppCheckProvider", @"FIRAppCheckProviderFactory",
        @"FIRDeviceCheckProvider", @"FIRAppAttestProvider",
        @"FIRInstallations", @"FIRAuth"
    ];

    for (NSString *name in firebaseClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
    }

    GKAdd(r, @"");
    GKAdd(r, @"7. STOREKIT CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *storeClasses = @[
        @"SKPaymentQueue", @"SKReceiptRefreshRequest",
        @"SKProductsRequest", @"SKPaymentTransaction",
        @"SKStorefront", @"SKAppTransaction"
    ];

    for (NSString *name in storeClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
    }

    GKAdd(r, @"");
    GKAdd(r, @"8. SECURITY CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *securityClasses = @[
        @"DCDevice", @"DCAppAttestService",
        @"ASAuthorizationController", @"IOSSecurityChecksProvider"
    ];

    for (NSString *name in securityClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
    }

    GKAdd(r, @"");
    GKAdd(r, @"9. LOADED RELEVANT LIBRARIES");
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

    if (matches == 0) GKAdd(r, @"No matching libraries found.");

    GKAdd(r, [NSString stringWithFormat:
        @"Total loaded images: %u", count]);
    GKAdd(r, @"");
    GKAdd(r, @"=================================");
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

static UIWindow *GKWindow(void) {
    for (UIScene *scene in
         [UIApplication sharedApplication].connectedScenes) {

        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        if (scene.activationState != UISceneActivationStateForegroundActive)
            continue;

        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.isKeyWindow) return window;
        }
    }

    return nil;
}

static void GKShow(void) {
    NSString *report = GKCreateReport();
    NSLog(@"[GKDiagnostics] Final report: %@", report);

    UIWindow *window = GKWindow();

    if (!window.rootViewController) {
        NSLog(@"[GKDiagnostics] No active window.");
        return;
    }

    UIViewController *top = GKTop(window.rootViewController);

    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:@"GK Diagnostics v7"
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

                [top presentViewController:done animated:YES completion:nil];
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
        GKReceiptSnapshots = [NSMutableArray array];
        GKNetworkEvents = [NSMutableArray array];
        GKAppCheckEvents = [NSMutableArray array];

        NSLog(@"[GKDiagnostics] Version 7 loaded.");

        GKInstallNetworkMonitoring();
        GKInstallAppCheckHook();

        // Retry App Check hook in case Firebase loads later.
        for (int i = 1; i <= 30; i++) {
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW,
                    (int64_t)(i * NSEC_PER_SEC)),
                dispatch_get_main_queue(), ^{
                    GKInstallAppCheckHook();
                });
        }

        // Receipt metadata snapshots.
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

        // Show report after two minutes.
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKShow();
            });
    }
}
