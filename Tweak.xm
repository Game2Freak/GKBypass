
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

// --------------------------------------------------
// RECEIPT DIAGNOSTICS
// Metadata only. Receipt contents are never read.
// --------------------------------------------------

static void GKCaptureReceiptSnapshot(NSString *label) {
    NSURL *receiptURL = [NSBundle mainBundle].appStoreReceiptURL;

    BOOL exists = NO;
    BOOL readable = NO;
    BOOL regularFile = NO;
    unsigned long long size = 0;

    if (receiptURL) {
        struct stat st;

        if (stat(receiptURL.fileSystemRepresentation, &st) == 0) {
            exists = YES;
            regularFile = S_ISREG(st.st_mode);

            if (regularFile) {
                size = (unsigned long long)st.st_size;
                readable = access(
                    receiptURL.fileSystemRepresentation,
                    R_OK
                ) == 0;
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

    @synchronized (GKReceiptSnapshots) {
        [GKReceiptSnapshots addObject:snapshot];
    }

    NSLog(@"[GKDiagnostics] Receipt snapshot: %@", snapshot);
}

// --------------------------------------------------
// NETWORK DIAGNOSTICS
// Hostname, HTTP status and transport error only.
// --------------------------------------------------

static void GKRecordNetworkEvent(
    NSURLRequest *request,
    NSURLResponse *response,
    NSError *error,
    NSString *source
) {
    NSString *host = request.URL.host ?: @"Unknown";
    NSString *outcome = @"No HTTP response";

    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;

        outcome = [NSString stringWithFormat:
            @"HTTP status: %ld",
            (long)http.statusCode
        ];
    }

    NSString *errorInfo = @"No transport error";

    if (error) {
        errorInfo = [NSString stringWithFormat:
            @"Error domain: %@; code: %ld",
            error.domain ?: @"Unknown",
            (long)error.code
        ];
    }

    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss";

    NSString *event = [NSString stringWithFormat:
        @"[%@] %@\nHost: %@\n%@\n%@",
        [formatter stringFromDate:[NSDate date]],
        source,
        host,
        outcome,
        errorInfo
    ];

    @synchronized (GKNetworkEvents) {
        [GKNetworkEvents addObject:event];

        while (GKNetworkEvents.count > 40) {
            [GKNetworkEvents removeObjectAtIndex:0];
        }
    }

    NSLog(@"[GKDiagnostics] Network event: %@", event);
}

// NSURLSession dataTaskWithRequest:completionHandler:

static NSURLSessionDataTask *GKRequestTask(
    id self,
    SEL cmd,
    NSURLRequest *request,
    void (^completionHandler)(
        NSData *,
        NSURLResponse *,
        NSError *
    )
) {
    if (!GKOriginalRequestTask) return nil;

    void (^wrapped)(
        NSData *,
        NSURLResponse *,
        NSError *
    ) = ^(
        NSData *data,
        NSURLResponse *response,
        NSError *error
    ) {
        GKRecordNetworkEvent(
            request,
            response,
            error,
            @"NSURLSession request task"
        );

        if (completionHandler) {
            completionHandler(data, response, error);
        }
    };

    typedef NSURLSessionDataTask *(*OriginalFunction)(
        id,
        SEL,
        NSURLRequest *,
        void (^)(NSData *, NSURLResponse *, NSError *)
    );

    return ((OriginalFunction)GKOriginalRequestTask)(
        self,
        cmd,
        request,
        wrapped
    );
}

// NSURLSession dataTaskWithURL:completionHandler:

static NSURLSessionDataTask *GKURLTask(
    id self,
    SEL cmd,
    NSURL *url,
    void (^completionHandler)(
        NSData *,
        NSURLResponse *,
        NSError *
    )
) {
    if (!GKOriginalURLTask) return nil;

    NSURLRequest *request =
        [NSURLRequest requestWithURL:url];

    void (^wrapped)(
        NSData *,
        NSURLResponse *,
        NSError *
    ) = ^(
        NSData *data,
        NSURLResponse *response,
        NSError *error
    ) {
        GKRecordNetworkEvent(
            request,
            response,
            error,
            @"NSURLSession URL task"
        );

        if (completionHandler) {
            completionHandler(data, response, error);
        }
    };

    typedef NSURLSessionDataTask *(*OriginalFunction)(
        id,
        SEL,
        NSURL *,
        void (^)(NSData *, NSURLResponse *, NSError *)
    );

    return ((OriginalFunction)GKOriginalURLTask)(
        self,
        cmd,
        url,
        wrapped
    );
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
            requestMethod,
            (IMP)GKRequestTask
        );

        NSLog(@"[GKDiagnostics] Request-task hook installed.");
    }

    if (urlMethod && !GKOriginalURLTask) {
        GKOriginalURLTask = method_setImplementation(
            urlMethod,
            (IMP)GKURLTask
        );

        NSLog(@"[GKDiagnostics] URL-task hook installed.");
    }
}

// --------------------------------------------------
// FIREBASE APP CHECK DIAGNOSTICS
// Records callback success/error metadata only.
// Never accesses token contents.
// --------------------------------------------------

typedef void (^GKAppCheckCompletion)(
    id token,
    NSError *error
);

static void GKRecordAppCheckEvent(
    id token,
    NSError *error
) {
    NSString *result = token ? @"YES" : @"NO";
    NSString *errorInfo = @"No error";

    if (error) {
        errorInfo = [NSString stringWithFormat:
            @"Error domain: %@; code: %ld",
            error.domain ?: @"Unknown",
            (long)error.code
        ];
    }

    NSDateFormatter *formatter =
        [[NSDateFormatter alloc] init];

    formatter.dateFormat = @"HH:mm:ss";

    NSString *event = [NSString stringWithFormat:
        @"[%@]\n"
        "Token object returned: %@\n"
        "%@",
        [formatter stringFromDate:[NSDate date]],
        result,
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

    NSLog(
        @"[GKDiagnostics] App Check token request observed. Refresh: %@",
        forcingRefresh ? @"YES" : @"NO"
    );

    GKAppCheckCompletion wrapped = nil;

    if (completion) {
        wrapped = ^(id token, NSError *error) {
            GKRecordAppCheckEvent(token, error);

            // Pass original callback result unchanged.
            completion(token, error);
        };
    }

    typedef void (*OriginalFunction)(
        id,
        SEL,
        BOOL,
        GKAppCheckCompletion
    );

    ((OriginalFunction)GKOriginalAppCheckToken)(
        self,
        cmd,
        forcingRefresh,
        wrapped
    );
}

static void GKInstallAppCheckHook(void) {
    if (GKAppCheckHookInstalled) return;

    Class cls = NSClassFromString(@"FIRAppCheck");

    if (!cls) return;

    SEL selector =
        NSSelectorFromString(
            @"tokenForcingRefresh:completion:"
        );

    Method method =
        class_getInstanceMethod(cls, selector);

    if (!method) return;

    GKOriginalAppCheckToken = method_setImplementation(
        method,
        (IMP)GKAppCheckTokenRequest
    );

    GKAppCheckHookInstalled =
        (GKOriginalAppCheckToken != NULL);

    NSLog(
        @"[GKDiagnostics] App Check hook: %@",
        GKAppCheckHookInstalled ? @"INSTALLED" : @"FAILED"
    );
}

// --------------------------------------------------
// REPORT GENERATION
// --------------------------------------------------

static NSString *GKCreateReport(void) {
    NSMutableString *r = [NSMutableString string];

    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary;

    GKAdd(r, @"GK DIAGNOSTIC REPORT - VERSION 6");
    GKAdd(r, @"=================================");
    GKAdd(r, @"");

    // APP INFORMATION

    GKAdd(r, @"1. APP INFORMATION");
    GKAdd(r, @"------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"Bundle ID: %@",
        bundle.bundleIdentifier ?: @"Unknown"
    ]);

    GKAdd(r, [NSString stringWithFormat:
        @"Version: %@",
        info[@"CFBundleShortVersionString"] ?: @"Unknown"
    ]);

    GKAdd(r, [NSString stringWithFormat:
        @"Build: %@",
        info[@"CFBundleVersion"] ?: @"Unknown"
    ]);

    GKAdd(r, [NSString stringWithFormat:
        @"Bundle path: %@",
        bundle.bundlePath ?: @"Unknown"
    ]);

    GKAdd(r, @"");

    // RECEIPT INFORMATION

    GKAdd(r, @"2. RECEIPT MONITORING");
    GKAdd(r, @"---------------------");
    GKAdd(r, @"Metadata only. Receipt contents NOT read.");
    GKAdd(r, @"Receipt refresh NOT requested.");
    GKAdd(r, @"");

    @synchronized (GKReceiptSnapshots) {
        for (NSString *snapshot in GKReceiptSnapshots) {
            GKAdd(r, snapshot);
        }
    }

    GKAdd(r, @"");

    // NETWORK INFORMATION

    GKAdd(r, @"3. NETWORK DIAGNOSTICS");
    GKAdd(r, @"----------------------");

    GKAdd(r, @"Hostname and response metadata only.");
    GKAdd(r, @"No credentials, tokens, cookies, headers or body data collected.");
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

    // APP CHECK INFORMATION

    GKAdd(r, @"4. FIREBASE APP CHECK TOKEN DIAGNOSTICS");
    GKAdd(r, @"--------------------------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"App Check class: %@",
        GKClassStatus(@"FIRAppCheck")
    ]);

    GKAdd(r, [NSString stringWithFormat:
        @"Token request hook: %@",
        GKAppCheckHookInstalled ? @"INSTALLED" : @"NOT INSTALLED"
    ]);

    @synchronized (GKAppCheckEvents) {
        GKAdd(r, [NSString stringWithFormat:
            @"Token requests observed: %lu",
            (unsigned long)GKAppCheckRequestCount
        ]);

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

    // NETWORK HOOK STATUS

    GKAdd(r, @"5. NETWORK MONITOR STATUS");
    GKAdd(r, @"-------------------------");

    GKAdd(r, [NSString stringWithFormat:
        @"Request task hook: %@",
        GKOriginalRequestTask ? @"INSTALLED" : @"NOT INSTALLED"
    ]);

    GKAdd(r, [NSString stringWithFormat:
        @"URL task hook: %@",
        GKOriginalURLTask ? @"INSTALLED" : @"NOT INSTALLED"
    ]);

    GKAdd(r, @"Delegate-based and other networking may not appear.");
    GKAdd(r, @"");

    // FIREBASE CLASSES

    GKAdd(r, @"6. FIREBASE CLASS AVAILABILITY");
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
            GKClassStatus(name)
        ]);
    }

    GKAdd(r, @"");

    // STOREKIT

    GKAdd(r, @"7. STOREKIT CLASS AVAILABILITY");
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
            @"%@: %@",
            name,
            GKClassStatus(name)
        ]);
    }

    GKAdd(r, @"");

    // SECURITY CLASSES

    GKAdd(r, @"8. SECURITY CLASS AVAILABILITY");
    GKAdd(r, @"------------------------------");

    NSArray *securityClasses = @[
        @"DCDevice",
        @"DCAppAttestService",
        @"ASAuthorizationController",
        @"IOSSecurityChecksProvider"
    ];

    for (NSString *name in securityClasses) {
        GKAdd(r, [NSString stringWithFormat:
            @"%@: %@",
            name,
            GKClassStatus(name)
        ]);
    }

    GKAdd(r, @"");

    // LOADED LIBRARIES

    GKAdd(r, @"9. LOADED RELEVANT LIBRARIES");
    GKAdd(r, @"----------------------------");

    uint32_t count = _dyld_image_count();
    NSUInteger matches = 0;

    for (uint32_t i = 0; i < count; i++) {
        const char *raw = _dyld_get_image_name(i);

        if (!raw) continue;

        NSString *path =
            [NSString stringWithUTF8String:raw];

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
        @"Total loaded images: %u",
        count
    ]);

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
        return GKTop(
            ((UINavigationController *)vc).visibleViewController
        );
    }

    if ([vc isKindOfClass:[UITabBarController class]]) {
        return GKTop(
            ((UITabBarController *)vc).selectedViewController
        );
    }

    return vc;
}

static UIWindow *GKWindow(void) {
    for (UIScene *scene in
         [UIApplication sharedApplication].connectedScenes) {

        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }

        if (scene.activationState !=
            UISceneActivationStateForegroundActive) {
            continue;
        }

        for (UIWindow *window in
             ((UIWindowScene *)scene).windows) {

            if (window.isKeyWindow) {
                return window;
            }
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

    UIViewController *top =
        GKTop(window.rootViewController);

    UIAlertController *alert =
        [UIAlertController
            alertControllerWithTitle:@"GK Diagnostics v6"
            message:report
            preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:
        [UIAlertAction
            actionWithTitle:@"Copy diagnostics"
            style:UIAlertActionStyleDefault
            handler:^(UIAlertAction *action) {

                [UIPasteboard generalPasteboard].string = report;

                UIAlertController *done =
                    [UIAlertController
                        alertControllerWithTitle:@"Copied"
                        message:@"Paste the report into ChatGPT."
                        preferredStyle:UIAlertControllerStyleAlert];

                [done addAction:
                    [UIAlertAction
                        actionWithTitle:@"OK"
                        style:UIAlertActionStyleDefault
                        handler:nil]];

                [top presentViewController:done
                    animated:YES
                    completion:nil];
            }]];

    [alert addAction:
        [UIAlertAction
            actionWithTitle:@"Close"
            style:UIAlertActionStyleCancel
            handler:nil]];

    [top presentViewController:alert
        animated:YES
        completion:nil];
}

// --------------------------------------------------
// CONSTRUCTOR
// --------------------------------------------------

%ctor {
    @autoreleasepool {

        GKReceiptSnapshots = [NSMutableArray array];
        GKNetworkEvents = [NSMutableArray array];
        GKAppCheckEvents = [NSMutableArray array];

        NSLog(@"[GKDiagnostics] Version 6 loaded.");

        // Install network monitoring.
        GKInstallNetworkMonitoring();

        // Attempt App Check hook immediately.
        GKInstallAppCheckHook();

        // Retry in case Firebase loads later.
        for (int i = 1; i <= 30; i++) {

            dispatch_after(
                dispatch_time(
                    DISPATCH_TIME_NOW,
                    (int64_t)(i * NSEC_PER_SEC)
                ),
                dispatch_get_main_queue(),
                ^{
                    GKInstallAppCheckHook();
                }
            );
        }

        // Receipt snapshots.
        NSArray *times = @[@3, @15, @30, @60];

        for (NSNumber *seconds in times) {

            dispatch_after(
                dispatch_time(
                    DISPATCH_TIME_NOW,
                    (int64_t)(
                        seconds.doubleValue * NSEC_PER_SEC
                    )
                ),
                dispatch_get_main_queue(),
                ^{

                    GKCaptureReceiptSnapshot(
                        [NSString stringWithFormat:
                            @"%ld seconds after tweak load",
                            (long)seconds.integerValue
                        ]
                    );
                }
            );
        }

        // Display report after 120 seconds.
        dispatch_after(
            dispatch_time(
                DISPATCH_TIME_NOW,
                120 * NSEC_PER_SEC
            ),
            dispatch_get_main_queue(),
            ^{
                GKShow();
            }
        );
    }
}
