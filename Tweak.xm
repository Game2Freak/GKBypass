
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <StoreKit/StoreKit.h>
#import <mach-o/dyld.h>
#import <sys/stat.h>
#import <unistd.h>
#import <dispatch/dispatch.h>

static NSMutableArray *GKNetworkEvents;
static NSMutableArray *GKReceiptSnapshots;

static IMP GKOriginalRequestTask = NULL;
static IMP GKOriginalURLTask = NULL;

static void GKAdd(NSMutableString *r, NSString *s) {
    [r appendFormat:@"%@\n", s ?: @"Unknown"];
}

static NSString *GKBool(BOOL value) {
    return value ? @"YES" : @"NO";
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

static NSString *GKTime(void) {
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss.SSS";
    return [formatter stringFromDate:[NSDate date]];
}

// --------------------------------------------------
// FIREBASE URL OPERATION
// Only records an allow-listed operation name.
// Never records project IDs, app IDs, query strings,
// tokens, headers or request bodies.
// --------------------------------------------------

static NSString *GKSafeOperation(NSURL *url) {
    if (![url.host.lowercaseString
          isEqualToString:@"firebaseappcheck.googleapis.com"]) {
        return @"Not an App Check endpoint";
    }

    NSString *last = url.lastPathComponent ?: @"";
    NSRange colon = [last rangeOfString:@":" options:NSBackwardsSearch];

    if (colon.location == NSNotFound ||
        colon.location + 1 >= last.length) {
        return @"App Check operation unidentified";
    }

    NSString *operation = [last substringFromIndex:colon.location + 1];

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
// RECEIPT METADATA ONLY
// Does not read receipt contents or request a refresh.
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
        @"[%@] App state: %@ | Receipt URL: %@ | Exists: %@ | "
         "Regular: %@ | Readable: %@ | Size: %llu bytes",
        label, GKAppState(), GKBool(url != nil),
        GKBool(exists), GKBool(regular), GKBool(readable), size
    ];

    @synchronized (GKReceiptSnapshots) {
        [GKReceiptSnapshots addObject:entry];
    }

    NSLog(@"[GKDiagnostics] %@", entry);
}

// --------------------------------------------------
// NETWORK EVENT RECORDING
// Records host, method, App Check operation,
// HTTP status and transport error metadata only.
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
        @"[%@] %@\nHost: %@\nMethod: %@\nApp Check operation: %@\n%@\n%@",
        GKTime(), source, host, method, operation, status, errorText
    ];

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
// READ-ONLY SECURITY RUNTIME INSPECTION
// Enumerates matching class and method names.
// Does not invoke or modify security methods.
// --------------------------------------------------

static NSString *GKInspectSecurityRuntime(void) {
    NSMutableString *result = [NSMutableString string];

    int count = objc_getClassList(NULL, 0);

    if (count <= 0) {
        return @"Could not enumerate Objective-C classes.";
    }

    Class *classes = (__unsafe_unretained Class *)
        calloc((size_t)count, sizeof(Class));

    if (!classes) return @"Could not allocate class list.";

    count = objc_getClassList(classes, count);

    NSUInteger matches = 0;

    for (int i = 0; i < count; i++) {
        Class cls = classes[i];
        if (!cls) continue;

        NSString *className =
            NSStringFromClass(cls);

        NSString *lower =
            className.lowercaseString;

        BOOL relevant =
            [lower containsString:@"securitychecksprovider"] ||
            [lower containsString:@"securitycheck"] ||
            [lower containsString:@"gkssecurity"] ||
            [lower containsString:@"iossecurity"];

        if (!relevant) continue;

        matches++;

        GKAdd(result, [NSString stringWithFormat:
            @"Class: %@", className]);

        unsigned int methodCount = 0;
        Method *methods = class_copyMethodList(cls, &methodCount);

        for (unsigned int j = 0; j < methodCount; j++) {
            SEL selector = method_getName(methods[j]);
            NSString *selectorName =
                NSStringFromSelector(selector);

            NSString *selectorLower =
                selectorName.lowercaseString;

            if ([selectorLower containsString:@"security"] ||
                [selectorLower containsString:@"check"] ||
                [selectorLower containsString:@"pass"]) {
                GKAdd(result, [NSString stringWithFormat:
                    @"  Method: %@", selectorName]);
            }
        }

        free(methods);
        GKAdd(result, @"");
    }

    free(classes);

    if (matches == 0) {
        return @"No matching Objective-C security classes found. "
               "This does not rule out Swift-only or native implementations.";
    }

    return result;
}

// --------------------------------------------------
// REPORT
// --------------------------------------------------

static NSString *GKCreateReport(void) {
    NSMutableString *r = [NSMutableString string];
    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(r, @"GK DIAGNOSTIC REPORT - VERSION 8");
    GKAdd(r, @"=================================");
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

    GKAdd(r, @"2. RECEIPT METADATA");
    GKAdd(r, @"-------------------");
    GKAdd(r, @"Receipt contents were not read.");
    GKAdd(r, @"Receipt refresh was not requested.");

    @synchronized (GKReceiptSnapshots) {
        for (NSString *entry in GKReceiptSnapshots) {
            GKAdd(r, entry);
        }
    }

    GKAdd(r, @"");
    GKAdd(r, @"3. NETWORK EVENTS");
    GKAdd(r, @"-----------------");
    GKAdd(r, @"Only hostname, method, status and limited error metadata recorded.");
    GKAdd(r, @"No credentials, tokens, cookies, headers or bodies collected.");
    GKAdd(r, @"Requests and responses are not intentionally modified.");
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

    GKAdd(r, @"4. SECURITY RUNTIME INSPECTION");
    GKAdd(r, @"------------------------------");
    GKAdd(r, @"Read-only class and selector enumeration.");
    GKAdd(r, @"No security methods were called, hooked or modified.");
    GKAdd(r, GKInspectSecurityRuntime());
    GKAdd(r, @"");

    GKAdd(r, @"5. FIREBASE CLASS AVAILABILITY");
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
    GKAdd(r, @"6. STOREKIT AND DEVICECHECK");
    GKAdd(r, @"---------------------------");

    NSArray *otherClasses = @[
        @"SKPaymentQueue", @"SKReceiptRefreshRequest",
        @"SKAppTransaction", @"DCDevice",
        @"DCAppAttestService", @"ASAuthorizationController"
    ];

    for (NSString *name in otherClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@", name, GKClassStatus(name)]);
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
    GKAdd(r, @"Other networking APIs may not be captured.");

    GKAdd(r, @"");
    GKAdd(r, @"=================================");
    GKAdd(r, @"END OF REPORT");

    return r;
}

// --------------------------------------------------
// REPORT DISPLAY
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

        if (scene.activationState != UISceneActivationStateForegroundActive)
            continue;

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
        NSLog(@"[GKDiagnostics] No active window for report.");
        return;
    }

    UIViewController *top = GKTop(window.rootViewController);

    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:@"GK Diagnostics v8"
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
        GKNetworkEvents = [NSMutableArray array];
        GKReceiptSnapshots = [NSMutableArray array];

        NSLog(@"[GKDiagnostics] Version 8 loaded at %@", GKTime());

        GKInstallNetworkHooks();

        // Capture receipt metadata shortly after launch.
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

        // Give time for one login attempt and its response.
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 35 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKShowReport();
            });
    }
}
