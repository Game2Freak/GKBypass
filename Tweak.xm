
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *GKReport;
static NSObject *GKLock;
static BOOL GKAlertVisible = NO;
static NSString *GKLastPresentation = nil;

static void GKLog(NSString *message)
{
    @synchronized (GKLock) {

        NSDateFormatter *formatter =
            [[NSDateFormatter alloc] init];

        formatter.dateFormat = @"HH:mm:ss.SSS";

        NSString *timestamp =
            [formatter stringFromDate:[NSDate date]];

        NSString *line =
            [NSString stringWithFormat:
                @"%@  %@\n", timestamp, message];

        [GKReport appendString:line];

        NSLog(@"[GKAuthDiag V4] %@", message);
    }
}

static NSString *GKReportText(void)
{
    @synchronized (GKLock) {

        return [NSString stringWithFormat:
            @"GK AUTH DIAGNOSTIC V4\n"
             "=====================\n\n%@",
             GKReport ?: @""];
    }
}

static NSString *GKYesNo(BOOL value)
{
    return value ? @"YES" : @"NO";
}

static UIViewController *GKTopController(
    UIViewController *controller)
{
    if (!controller) return nil;

    if (controller.presentedViewController) {

        return GKTopController(
            controller.presentedViewController);
    }

    if ([controller isKindOfClass:
        [UINavigationController class]]) {

        UIViewController *visible =
            ((UINavigationController *)controller)
                .visibleViewController;

        if (visible) {
            return GKTopController(visible);
        }
    }

    if ([controller isKindOfClass:
        [UITabBarController class]]) {

        UIViewController *selected =
            ((UITabBarController *)controller)
                .selectedViewController;

        if (selected) {
            return GKTopController(selected);
        }
    }

    return controller;
}

static UIWindow *GKFindWindow(void)
{
    UIApplication *app =
        UIApplication.sharedApplication;

    for (UIScene *scene in app.connectedScenes) {

        if (![scene isKindOfClass:
            [UIWindowScene class]]) continue;

        if (scene.activationState !=
            UISceneActivationStateForegroundActive)
            continue;

        UIWindowScene *windowScene =
            (UIWindowScene *)scene;

        for (UIWindow *window in windowScene.windows) {

            if (window.isKeyWindow) {
                return window;
            }
        }
    }

    return nil;
}

static void GKShowReport(void)
{
    dispatch_async(dispatch_get_main_queue(), ^{

        if (GKAlertVisible) return;

        UIWindow *window = GKFindWindow();

        if (!window.rootViewController) return;

        UIViewController *presenter =
            GKTopController(window.rootViewController);

        if (!presenter) return;

        if ([presenter isKindOfClass:
            [UIAlertController class]]) return;

        GKAlertVisible = YES;

        UIAlertController *alert =
            [UIAlertController
                alertControllerWithTitle:
                    @"GK Auth Diagnostic V4"
                message:GKReportText()
                preferredStyle:
                    UIAlertControllerStyleAlert];

        [alert addAction:
            [UIAlertAction
                actionWithTitle:@"Copy report"
                style:UIAlertActionStyleDefault
                handler:^(UIAlertAction *action) {

                    UIPasteboard.generalPasteboard.string =
                        GKReportText();

                    GKAlertVisible = NO;
                }]];

        [alert addAction:
            [UIAlertAction
                actionWithTitle:@"Close"
                style:UIAlertActionStyleCancel
                handler:^(UIAlertAction *action) {

                    GKAlertVisible = NO;
                }]];

        [presenter
            presentViewController:alert
            animated:YES
            completion:nil];
    });
}

static void GKLogAppInformation(void)
{
    GKLog(@"");
    GKLog(@"1. APPLICATION INFORMATION");
    GKLog(@"--------------------------");

    NSBundle *bundle = NSBundle.mainBundle;

    GKLog([NSString stringWithFormat:
        @"Process name: %@",
        NSProcessInfo.processInfo.processName]);

    GKLog([NSString stringWithFormat:
        @"Bundle identifier: %@",
        bundle.bundleIdentifier ?: @"UNKNOWN"]);

    GKLog([NSString stringWithFormat:
        @"App version: %@",
        bundle.infoDictionary[
            @"CFBundleShortVersionString"] ?: @"UNKNOWN"]);

    GKLog([NSString stringWithFormat:
        @"Build number: %@",
        bundle.infoDictionary[
            @"CFBundleVersion"] ?: @"UNKNOWN"]);

    GKLog([NSString stringWithFormat:
        @"iOS version: %@",
        UIDevice.currentDevice.systemVersion]);

    GKLog([NSString stringWithFormat:
        @"Executable: %@",
        bundle.executablePath ?: @"UNKNOWN"]);

    GKLog([NSString stringWithFormat:
        @"Bundle path: %@",
        bundle.bundlePath ?: @"UNKNOWN"]);
}

static void GKLogRegisteredSchemes(void)
{
    GKLog(@"");
    GKLog(@"2. REGISTERED URL SCHEMES");
    GKLog(@"-------------------------");

    NSArray *types =
        NSBundle.mainBundle.infoDictionary[
            @"CFBundleURLTypes"];

    NSUInteger count = 0;

    for (NSDictionary *type in types) {

        NSArray *schemes =
            type[@"CFBundleURLSchemes"];

        for (NSString *scheme in schemes) {

            GKLog([NSString stringWithFormat:
                @"Registered scheme: %@", scheme]);

            count++;
        }
    }

    GKLog([NSString stringWithFormat:
        @"Total registered schemes: %lu",
        (unsigned long)count]);
}

static void GKLogReceiptMetadata(void)
{
    GKLog(@"");
    GKLog(@"3. RECEIPT METADATA");
    GKLog(@"-------------------");

    NSURL *receipt =
        NSBundle.mainBundle.appStoreReceiptURL;

    GKLog([NSString stringWithFormat:
        @"Receipt URL available: %@",
        GKYesNo(receipt != nil)]);

    if (!receipt.path.length) {

        GKLog(@"Receipt path unavailable");
        return;
    }

    NSFileManager *manager =
        NSFileManager.defaultManager;

    BOOL directory = NO;

    BOOL exists =
        [manager fileExistsAtPath:receipt.path
                     isDirectory:&directory];

    BOOL readable =
        [manager isReadableFileAtPath:receipt.path];

    NSDictionary *attributes =
        [manager attributesOfItemAtPath:receipt.path
                                 error:NULL];

    unsigned long long size =
        [attributes[NSFileSize] unsignedLongLongValue];

    GKLog([NSString stringWithFormat:
        @"Receipt file exists: %@",
        GKYesNo(exists)]);

    GKLog([NSString stringWithFormat:
        @"Readable: %@",
        GKYesNo(readable)]);

    GKLog([NSString stringWithFormat:
        @"Regular file: %@",
        GKYesNo([attributes[NSFileType]
            isEqualToString:NSFileTypeRegular])]);

    GKLog([NSString stringWithFormat:
        @"File size: %llu bytes", size]);

    GKLog(@"Receipt contents NOT read");
    GKLog(@"Receipt refresh NOT requested");
}

static void GKLogClassAvailability(void)
{
    GKLog(@"");
    GKLog(@"4. RUNTIME CLASS AVAILABILITY");
    GKLog(@"-----------------------------");

    NSArray *classes = @[
        @"ASWebAuthenticationSession",
        @"ASWebAuthenticationSessionCallback",
        @"WKWebView",
        @"SFSafariViewController",
        @"FIRApp",
        @"FIRAppCheck",
        @"FIRAppCheckToken",
        @"FIRDeviceCheckProvider",
        @"FIRAppAttestProvider",
        @"FIRInstallations",
        @"FIRAuth",
        @"DCAppAttestService"
    ];

    for (NSString *name in classes) {

        Class cls = NSClassFromString(name);

        GKLog([NSString stringWithFormat:
            @"%@: %@",
            name,
            cls ? @"FOUND" : @"NOT FOUND"]);
    }
}

static void GKLogAppState(void)
{
    UIApplicationState state =
        UIApplication.sharedApplication
            .applicationState;

    NSString *name = @"UNKNOWN";

    switch (state) {

        case UIApplicationStateActive:
            name = @"ACTIVE";
            break;

        case UIApplicationStateInactive:
            name = @"INACTIVE";
            break;

        case UIApplicationStateBackground:
            name = @"BACKGROUND";
            break;
    }

    GKLog([NSString stringWithFormat:
        @"Application state: %@", name]);
}

static NSString *GKSceneState(
    UISceneActivationState state)
{
    switch (state) {

        case UISceneActivationStateForegroundActive:
            return @"FOREGROUND ACTIVE";

        case UISceneActivationStateForegroundInactive:
            return @"FOREGROUND INACTIVE";

        case UISceneActivationStateBackground:
            return @"BACKGROUND";

        case UISceneActivationStateUnattached:
            return @"UNATTACHED";

        default:
            return @"UNKNOWN";
    }
}

static NSString *GKControllerName(
    UIViewController *controller)
{
    if (!controller) return @"NONE";

    return NSStringFromClass([controller class]);
}

static void GKLogPresentation(BOOL force)
{
    UIApplication *app =
        UIApplication.sharedApplication;

    NSMutableString *snapshot =
        [[NSMutableString alloc] init];

    [snapshot appendFormat:
        @"Connected scenes: %lu\n",
        (unsigned long)app.connectedScenes.count];

    NSUInteger sceneIndex = 0;

    for (UIScene *scene in app.connectedScenes) {

        sceneIndex++;

        [snapshot appendFormat:
            @"Scene %lu state: %@\n",
            (unsigned long)sceneIndex,
            GKSceneState(scene.activationState)];

        if (![scene isKindOfClass:
            [UIWindowScene class]]) continue;

        UIWindowScene *windowScene =
            (UIWindowScene *)scene;

        [snapshot appendFormat:
            @"Scene windows: %lu\n",
            (unsigned long)windowScene.windows.count];

        NSUInteger windowIndex = 0;

        for (UIWindow *window in windowScene.windows) {

            windowIndex++;

            UIViewController *root =
                window.rootViewController;

            UIViewController *top =
                GKTopController(root);

            [snapshot appendFormat:
                @"Window %lu:\n",
                (unsigned long)windowIndex];

            [snapshot appendFormat:
                @"  Key window: %@\n",
                GKYesNo(window.isKeyWindow)];

            [snapshot appendFormat:
                @"  Hidden: %@\n",
                GKYesNo(window.hidden)];

            [snapshot appendFormat:
                @"  Alpha: %.2f\n",
                window.alpha];

            [snapshot appendFormat:
                @"  Window level: %.2f\n",
                window.windowLevel];

            [snapshot appendFormat:
                @"  Root controller: %@\n",
                GKControllerName(root)];

            [snapshot appendFormat:
                @"  Top controller: %@\n",
                GKControllerName(top)];

            [snapshot appendFormat:
                @"  Root view loaded: %@\n",
                GKYesNo(root.isViewLoaded)];

            [snapshot appendFormat:
                @"  Top view loaded: %@\n",
                GKYesNo(top.isViewLoaded)];

            [snapshot appendFormat:
                @"  Top view attached: %@\n",
                GKYesNo(
                    top.isViewLoaded &&
                    top.viewIfLoaded.window != nil)];

            [snapshot appendFormat:
                @"  Root presenting: %@\n",
                GKControllerName(
                    root.presentedViewController)];

            [snapshot appendFormat:
                @"  Top being presented: %@\n",
                GKYesNo(top.isBeingPresented)];

            [snapshot appendFormat:
                @"  Top being dismissed: %@\n",
                GKYesNo(top.isBeingDismissed)];
        }
    }

    UIWindow *keyWindow = GKFindWindow();

    [snapshot appendFormat:
        @"Active key window available: %@\n",
        GKYesNo(keyWindow != nil)];

    if (!force &&
        [GKLastPresentation isEqualToString:snapshot]) {

        return;
    }

    GKLastPresentation = [snapshot copy];

    GKLog(@"");
    GKLog(@"6. PRESENTATION ENVIRONMENT");
    GKLog(@"---------------------------");

    GKLog(snapshot);
}

static void GKLogAuthenticationAPI(void)
{
    GKLog(@"");
    GKLog(@"7. AUTHENTICATION API AVAILABILITY");
    GKLog(@"----------------------------------");

    Class cls =
        NSClassFromString(
            @"ASWebAuthenticationSession");

    NSArray *selectors = @[

        @"initWithURL:callbackURLScheme:completionHandler:",

        @"initWithURL:callback:completionHandler:",

        @"start",

        @"cancel",

        @"presentationContextProvider",

        @"setPresentationContextProvider:",

        @"prefersEphemeralWebBrowserSession"
    ];

    for (NSString *name in selectors) {

        SEL selector =
            NSSelectorFromString(name);

        BOOL available =
            cls &&
            [cls instancesRespondToSelector:selector];

        GKLog([NSString stringWithFormat:
            @"%@: %@",
            name,
            available ? @"AVAILABLE" : @"UNAVAILABLE"]);
    }

    GKLog(@"API availability checked only");
    GKLog(@"No authentication methods invoked");
    GKLog(@"No authentication methods modified");
    GKLog(@"No credentials or tokens collected");
}

static void GKMonitorLifecycle(void)
{
    NSArray *notifications = @[

        UIApplicationDidBecomeActiveNotification,

        UIApplicationWillResignActiveNotification,

        UIApplicationDidEnterBackgroundNotification,

        UIApplicationWillEnterForegroundNotification,

        UISceneDidActivateNotification,

        UISceneWillDeactivateNotification,

        UIWindowDidBecomeKeyNotification,

        UIWindowDidResignKeyNotification,

        UIWindowDidBecomeVisibleNotification,

        UIWindowDidBecomeHiddenNotification
    ];

    for (NSString *name in notifications) {

        [[NSNotificationCenter defaultCenter]
            addObserverForName:name
            object:nil
            queue:NSOperationQueue.mainQueue
            usingBlock:^(NSNotification *notification) {

                GKLog([NSString stringWithFormat:
                    @"Lifecycle event: %@",
                    notification.name]);

                GKLogAppState();

                GKLogPresentation(NO);
            }];
    }

    GKLog(@"Lifecycle monitoring enabled");
    GKLog(@"Scene monitoring enabled");
    GKLog(@"Window monitoring enabled");
}

static void GKSchedulePresentationChecks(void)
{
    GKLog(@"Presentation sampling enabled");
    GKLog(@"Sampling every 0.5 seconds for 15 seconds");
    GKLog(@"Unchanged snapshots omitted");

    for (NSUInteger i = 1; i <= 30; i++) {

        double delay = i * 0.5;

        dispatch_after(
            dispatch_time(
                DISPATCH_TIME_NOW,
                (int64_t)(delay * NSEC_PER_SEC)),
            dispatch_get_main_queue(), ^{

                GKLogPresentation(NO);

                if (i == 30) {

                    GKLog(
                        @"15-second presentation sampling complete");
                }
            });
    }
}

static void GKScheduleReports(void)
{
    NSArray *intervals = @[
        @5, @15, @30, @60
    ];

    for (NSNumber *interval in intervals) {

        dispatch_after(
            dispatch_time(
                DISPATCH_TIME_NOW,
                (int64_t)(
                    interval.doubleValue *
                    NSEC_PER_SEC)),
            dispatch_get_main_queue(), ^{

                GKLog(@"");

                GKLog([NSString stringWithFormat:
                    @"--- %@ SECOND CHECKPOINT ---",
                    interval]);

                GKLogAppState();

                GKLogReceiptMetadata();

                GKLogPresentation(YES);

                if (interval.integerValue == 60) {

                    GKLogClassAvailability();

                    GKLogAuthenticationAPI();

                    GKLog(@"");
                    GKLog(@"60-second monitoring complete");

                    GKShowReport();
                }
            });
    }
}

%ctor
{
    @autoreleasepool {

        GKLock = [[NSObject alloc] init];

        GKReport =
            [[NSMutableString alloc] init];

        GKLog(@"GKAuthDiag V4 LOADED");
        GKLog(@"Tweak status: RUNNING");
        GKLog(@"Cumulative diagnostic mode");
        GKLog(@"Passive presentation monitoring");

        dispatch_async(
            dispatch_get_main_queue(), ^{

                GKLogAppInformation();

                GKLogRegisteredSchemes();

                GKLogReceiptMetadata();

                GKLogClassAvailability();

                GKLog(@"");
                GKLog(@"5. LIFECYCLE MONITORING");
                GKLog(@"-----------------------");

                GKMonitorLifecycle();

                GKLogAppState();

                GKLogPresentation(YES);

                GKLogAuthenticationAPI();

                GKSchedulePresentationChecks();

                GKScheduleReports();
            });
    }
}
