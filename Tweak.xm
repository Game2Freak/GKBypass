
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *GKAuthLog;
static BOOL GKAuthStarted = NO;

static void GKLog(NSString *message) {
    @synchronized (GKAuthLog) {
        if (!GKAuthLog) {
            GKAuthLog = [NSMutableString string];
            [GKAuthLog appendString:@"GK AUTH DIAGNOSTIC V1\n"];
            [GKAuthLog appendString:@"=====================\n\n"];
        }

        NSDateFormatter *formatter = [NSDateFormatter new];
        formatter.dateFormat = @"HH:mm:ss.SSS";

        [GKAuthLog appendFormat:@"%@  %@\n",
            [formatter stringFromDate:[NSDate date]],
            message];

        NSLog(@"[GKAuthDiag] %@", message);
    }
}

static NSString *GKReport(void) {
    @synchronized (GKAuthLog) {
        return [GKAuthLog copy] ?: @"No diagnostic information available.";
    }
}

static UIViewController *GKTopController(UIViewController *vc) {
    if (vc.presentedViewController) {
        return GKTopController(vc.presentedViewController);
    }

    if ([vc isKindOfClass:[UINavigationController class]]) {
        return GKTopController(
            ((UINavigationController *)vc).visibleViewController);
    }

    if ([vc isKindOfClass:[UITabBarController class]]) {
        return GKTopController(
            ((UITabBarController *)vc).selectedViewController);
    }

    return vc;
}

static void GKShowReport(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIApplication *app = UIApplication.sharedApplication;
        UIWindow *window = nil;

        if (@available(iOS 13.0, *)) {
            for (UIScene *scene in app.connectedScenes) {
                if (![scene isKindOfClass:[UIWindowScene class]]) {
                    continue;
                }

                for (UIWindow *candidate in
                     ((UIWindowScene *)scene).windows) {
                    if (candidate.isKeyWindow) {
                        window = candidate;
                        break;
                    }
                }

                if (window) break;
            }
        }

        if (!window) {
            for (UIWindow *candidate in app.windows) {
                if (candidate.isKeyWindow) {
                    window = candidate;
                    break;
                }
            }
        }

        UIViewController *root = window.rootViewController;
        if (!root) return;

        UIViewController *top = GKTopController(root);
        if (!top || top.presentedViewController) return;

        NSString *report = GKReport();

        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:@"GK Auth Diagnostic"
                                                message:report
                                         preferredStyle:UIAlertControllerStyleAlert];

        [alert addAction:
            [UIAlertAction actionWithTitle:@"Close"
                                     style:UIAlertActionStyleCancel
                                   handler:nil]];

        [alert addAction:
            [UIAlertAction actionWithTitle:@"Copy Report"
                                     style:UIAlertActionStyleDefault
                                   handler:^(UIAlertAction *action) {
            UIPasteboard.generalPasteboard.string = report;
        }]];

        [top presentViewController:alert animated:YES completion:nil];
    });
}

%hook ASWebAuthenticationSession

- (instancetype)initWithURL:(NSURL *)URL
          callbackURLScheme:(NSString *)callbackURLScheme
          completionHandler:(void (^)(NSURL *, NSError *))completionHandler {

    GKAuthStarted = NO;

    GKLog(@"ASWebAuthenticationSession INITIALISED");

    GKLog([NSString stringWithFormat:
        @"Authentication host: %@",
        URL.host ?: @"UNKNOWN"]);

    GKLog([NSString stringWithFormat:
        @"Authentication scheme: %@",
        URL.scheme ?: @"UNKNOWN"]);

    GKLog([NSString stringWithFormat:
        @"Expected callback scheme: %@",
        callbackURLScheme ?: @"UNKNOWN"]);

    void (^wrappedCompletion)(NSURL *, NSError *) =
        ^(NSURL *callbackURL, NSError *error) {

        GKLog(@"AUTHENTICATION CALLBACK RECEIVED");

        if (callbackURL) {
            GKLog([NSString stringWithFormat:
                @"Callback received: YES"]);

            GKLog([NSString stringWithFormat:
                @"Callback scheme: %@",
                callbackURL.scheme ?: @"UNKNOWN"]);

            GKLog([NSString stringWithFormat:
                @"Callback host: %@",
                callbackURL.host ?: @"UNKNOWN"]);
        } else {
            GKLog(@"Callback URL: NOT PROVIDED");
        }

        if (error) {
            GKLog([NSString stringWithFormat:
                @"Authentication error domain: %@",
                error.domain ?: @"UNKNOWN"]);

            GKLog([NSString stringWithFormat:
                @"Authentication error code: %ld",
                (long)error.code]);
        } else {
            GKLog(@"Authentication error: NONE");
        }

        GKShowReport();

        if (completionHandler) {
            completionHandler(callbackURL, error);
        }
    };

    return %orig(URL, callbackURLScheme, wrappedCompletion);
}

- (BOOL)start {
    GKLog(@"ASWebAuthenticationSession START CALLED");

    BOOL result = %orig;

    GKAuthStarted = result;

    GKLog([NSString stringWithFormat:
        @"Authentication session start returned: %@",
        result ? @"YES" : @"NO"]);

    return result;
}

- (void)cancel {
    GKLog(@"ASWebAuthenticationSession CANCEL CALLED");
    %orig;
}

%end

%ctor {
    @autoreleasepool {
        GKLog(@"GKAuthDiag V1 LOADED");
        GKLog(@"Process name: companionApp");

        GKLog([NSString stringWithFormat:
            @"Bundle identifier: %@",
            NSBundle.mainBundle.bundleIdentifier ?: @"UNKNOWN"]);

        GKLog(@"Waiting for authentication activity...");

        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 12 * NSEC_PER_SEC),
            dispatch_get_main_queue(),
            ^{
                if (!GKAuthStarted) {
                    GKLog(@"No successful authentication session start observed yet.");
                }

                GKShowReport();
            }
        );
    }
}
