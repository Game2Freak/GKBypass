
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
static NSMutableArray *GKSecurityEvents;

static IMP GKOriginalRequestTask = NULL;
static IMP GKOriginalURLTask = NULL;
static IMP GKOriginalSecurityCheck = NULL;

static BOOL GKSecurityHookInstalled = NO;
static NSString *GKSecuritySignature = @"Not inspected";
static NSString *GKSecurityReturnType = @"Unknown";
static NSUInteger GKSecurityArgumentCount = 0;

static void GKAdd(NSMutableString *r, NSString *s) {
    [r appendFormat:@"%@\n", s ?: @"Unknown"];
}

static NSString *GKBool(BOOL value) {
    return value ? @"YES" : @"NO";
}

static NSString *GKClassStatus(NSString *name) {
    return NSClassFromString(name) ? @"FOUND" : @"NOT FOUND";
}

static NSString *GKTime(void) {
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss.SSS";
    return [formatter stringFromDate:[NSDate date]];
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
// FIREBASE APP CHECK OPERATION
// Only allow-listed operation names are recorded.
// No IDs, query strings, tokens, headers or bodies.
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
// Does not read receipt contents or request refresh.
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
        GKBool(exists), GKBool(regular), GKBool(readable), size
    ];

    @synchronized (GKReceiptSnapshots) {
        [GKReceiptSnapshots addObject:entry];
    }

    NSLog(@"[GKDiagnostics] %@", entry);
}

// --------------------------------------------------
// NETWORK EVENT RECORDING
// Host, method, allow-listed operation, status and
// transport error metadata only.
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
        @"[%@] %@ | Host: %@ | Method: %@ | Operation: %@ | %@ | %@",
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
// SECURITY METHOD OBSERVATION
//
// Target:
// companionApp.IOSSecurityChecksProvider
// passesSecurityChecks
//
// The observer calls the original method and returns
// its original result unchanged.
//
// It only installs for a zero-argument BOOL method.
// Any other signature is reported, not hooked.
// --------------------------------------------------

static void GKRecordSecurityCall(BOOL result) {
    NSString *event = [NSString stringWithFormat:
        @"[%@] passesSecurityChecks CALLED | Genuine return value: %@",
        GKTime(), GKBool(result)];

    @synchronized (GKSecurityEvents) {
        [GKSecurityEvents addObject:event];
    }

    NSLog(@"[GKDiagnostics] %@", event);
}

static BOOL GKObservedSecurityCheck(id self, SEL cmd) {
    typedef BOOL (*OriginalFunction)(id, SEL);

    OriginalFunction original =
        (OriginalFunction)GKOriginalSecurityCheck;

    BOOL genuineResult = original(self, cmd);

    GKRecordSecurityCall(genuineResult);

    // Return the original result without changing it.
    return genuineResult;
}

static signed char GKObservedSecurityCheckChar(id self, SEL cmd) {
    typedef signed char (*OriginalFunction)(id, SEL);

    OriginalFunction original =
        (OriginalFunction)GKOriginalSecurityCheck;

    signed char genuineResult = original(self, cmd);

    GKRecordSecurityCall(genuineResult != 0);

    // Return the original result without changing it.
    return genuineResult;
}

static void GKInspectSecurityMethod(void) {
    NSString *className =
        @"companionApp.IOSSecurityChecksProvider";

    NSString *selectorName = @"passesSecurityChecks";

    Class cls = NSClassFromString(className);

    if (!cls) {
        GKSecuritySignature = @"Target class not found";
        NSLog(@"[GKDiagnostics] %@", GKSecuritySignature);
        return;
    }

    SEL selector = NSSelectorFromString(selectorName);
    Method method = class_getInstanceMethod(cls, selector);

    if (!method) {
        GKSecuritySignature =
            @"Target instance method not found";

        NSLog(@"[GKDiagnostics] %@", GKSecuritySignature);
        return;
    }

    GKSecurityArgumentCount =
        method_getNumberOfArguments(method);

    char *returnType = method_copyReturnType(method);

    NSString *returnEncoding =
        returnType ? [NSString stringWithUTF8String:returnType] : @"Unknown";

    if (returnType) free(returnType);

    GKSecurityReturnType = returnEncoding;

    const char *encoding = method_getTypeEncoding(method);

    GKSecuritySignature = [NSString stringWithFormat:
        @"Class: %@ | Selector: %@ | Encoding: %s | "
         "Return type: %@ | Argument count: %lu",
        className,
        selectorName,
        encoding ?: "Unknown",
        returnEncoding,
        (unsigned long)GKSecurityArgumentCount
    ];

    NSLog(@"[GKDiagnostics] Security method: %@", GKSecuritySignature);

    // Objective-C instance methods have self and _cmd:
    // exactly two arguments when no explicit arguments exist.
    if (GKSecurityArgumentCount != 2) {
        NSLog(@"[GKDiagnostics] Not hooking: method has explicit arguments.");
        return;
    }

    // Only accept the standard Objective-C Boolean encodings.
    if (![returnEncoding isEqualToString:@"B"] &&
        ![returnEncoding isEqualToString:@"c"]) {
        NSLog(@"[GKDiagnostics] Not hooking: return type is not a recognised BOOL encoding.");
        return;
    }

    IMP original = method_getImplementation(method);

    if (!original) {
        NSLog(@"[GKDiagnostics] Not hooking: original implementation unavailable.");
        return;
    }

    GKOriginalSecurityCheck = original;

    IMP observer = [returnEncoding isEqualToString:@"B"]
        ? (IMP)GKObservedSecurityCheck
        : (IMP)GKObservedSecurityCheckChar;

    method_setImplementation(method, observer);

    GKSecurityHookInstalled = YES;

    NSLog(@"[GKDiagnostics] Read-only security observer installed.");
}

// --------------------------------------------------
// REPORT
// --------------------------------------------------

static NSString *GKCreateReport(void) {
    NSMutableString *r = [NSMutableString string];
    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(r, @"GK DIAGNOSTIC REPORT - VERSION 9");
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
    GKAdd(r, @"3. SECURITY METHOD");
    GKAdd(r, @"------------------");
    GKAdd(r, GKSecuritySignature);
    GKAdd(r, [NSString stringWithFormat:
        @"Argument count: %lu",
        (unsigned long)GKSecurityArgumentCount]);
    GKAdd(r, [NSString stringWithFormat:
        @"Observer installed: %@",
        GKBool(GKSecurityHookInstalled)]);
    GKAdd(r, @"Original implementation and return value are preserved.");

    @synchronized (GKSecurityEvents) {
        if (GKSecurityEvents.count == 0) {
            GKAdd(r, @"Method calls observed: ZERO");
            GKAdd(r, @"This means no calls were captured during the observation period.");
        } else {
            GKAdd(r, [NSString stringWithFormat:
                @"Method calls observed: %lu",
                (unsigned long)GKSecurityEvents.count]);

            for (NSString *event in GKSecurityEvents) {
                GKAdd(r, event);
            }
        }
    }

    GKAdd(r, @"");
    GKAdd(r, @"4. NETWORK EVENTS");
    GKAdd(r, @"-----------------");
    GKAdd(r, @"Only host, method, allow-listed operation, status and limited error metadata recorded.");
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
        [UIAlertController alertControllerWithTitle:@"GK Diagnostics v9"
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
        GKSecurityEvents = [NSMutableArray array];

        NSLog(@"[GKDiagnostics] Version 9 loaded at %@", GKTime());

        GKInstallNetworkHooks();

        // Inspect the security method shortly after launch.
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKInspectSecurityMethod();
            });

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

        // Allows time to attempt login and observe the result.
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 35 * NSEC_PER_SEC),
            dispatch_get_main_queue(), ^{
                GKShowReport();
            });
    }
}
