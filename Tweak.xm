
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <objc/runtime.h>

static NSMutableString *GKReport;
static BOOL GKReportShown = NO;

static void GKLog(NSString *message)
{
    @synchronized (GKReport) {
        if (!GKReport) {
            GKReport = [NSMutableString new];
        }

        NSDateFormatter *formatter = [NSDateFormatter new];
        formatter.dateFormat = @"HH:mm:ss.SSS";

        NSString *timestamp = [formatter stringFromDate:[NSDate date]];
        NSString *line = [NSString stringWithFormat:@"%@  %@\n", timestamp, message];

        [GKReport appendString:line];
        NSLog(@"[GKAuthDiag V2] %@", message);
    }
}

static NSString *GKReportText(void)
{
    @synchronized (GKReport) {
        return [NSString stringWithFormat:
                @"GK AUTH DIAGNOSTIC V2\n=====================\n\n%@",
                GKReport ?: @""];
    }
}

static UIViewController *GKTopViewController(UIViewController *controller)
{
    while (controller.presentedViewController) {
        controller = controller.presentedViewController;
    }

    if ([controller isKindOfClass:[UINavigationController class]]) {
        return GKTopViewController(
            ((UINavigationController *)controller).visibleViewController
        );
    }

    if ([controller isKindOfClass:[UITabBarController class]]) {
        return GKTopViewController(
            ((UITabBarController *)controller).selectedViewController
        );
    }

    return controller;
}

static void GKShowReport(void)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        if (GKReportShown) return;

        UIApplication *app = UIApplication.sharedApplication;
        UIWindow *window = nil;

        for (UIWindow *candidate in app.windows) {
            if (candidate.isKeyWindow) {
                window = candidate;
                break;
            }
        }

        if (!window.rootViewController) return;

        UIViewController *presenter =
            GKTopViewController(window.rootViewController);

        if (presenter.presentedViewController) return;

        GKReportShown = YES;

        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:@"GK Auth Diagnostic V2"
                                                message:GKReportText()
                                         preferredStyle:UIAlertControllerStyleAlert];

        [alert addAction:
         [UIAlertAction actionWithTitle:@"Copy report"
                                  style:UIAlertActionStyleDefault
                                handler:^(UIAlertAction *action) {
            UIPasteboard.generalPasteboard.string = GKReportText();
        }]];

        [alert addAction:
         [UIAlertAction actionWithTitle:@"Close"
                                  style:UIAlertActionStyleCancel
                                handler:nil]];

        [presenter presentViewController:alert animated:YES completion:nil];
    });
}

%hook ASWebAuthenticationSession

- (instancetype)initWithURL:(NSURL *)URL
          callbackURLScheme:(NSString *)callbackURLScheme
          completionHandler:(void (^)(NSURL *, NSError *))completionHandler
{
    GKLog(@"ASWebAuthenticationSession INITIALISED");

    if (URL.host) {
        GKLog([NSString stringWithFormat:@"Authentication host: %@", URL.host]);
    }

    if (callbackURLScheme.length) {
        GKLog([NSString stringWithFormat:
               @"Expected callback scheme: %@", callbackURLScheme]);
    }

    void (^wrappedCompletion)(NSURL *, NSError *) =
    ^(NSURL *callbackURL, NSError *error) {

        GKLog(@"AUTHENTICATION COMPLETION CALLBACK FIRED");

        if (callbackURL) {
            GKLog(@"Callback URL received: YES");

            if (callbackURL.scheme) {
                GKLog([NSString stringWithFormat:
                       @"Callback scheme: %@", callbackURL.scheme]);
            }

            if (callbackURL.host) {
                GKLog([NSString stringWithFormat:
                       @"Callback host: %@", callbackURL.host]);
            }
        } else {
            GKLog(@"Callback URL received: NO");
        }

        if (error) {
            GKLog(@"Authentication returned an error");

            GKLog([NSString stringWithFormat:
                   @"Error domain: %@", error.domain ?: @"(none)"]);

            GKLog([NSString stringWithFormat:
                   @"Error code: %ld", (long)error.code]);
        } else {
            GKLog(@"Authentication error: NONE");
        }

        if (completionHandler) {
            completionHandler(callbackURL, error);
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)(1 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            GKShowReport();
        });
    };

    return %orig(URL, callbackURLScheme, wrappedCompletion);
}

- (BOOL)start
{
    GKLog(@"ASWebAuthenticationSession START CALLED");

    BOOL result = %orig;

    GKLog([NSString stringWithFormat:
           @"Authentication session start returned: %@",
           result ? @"YES" : @"NO"]);

    return result;
}

- (void)cancel
{
    GKLog(@"ASWebAuthenticationSession CANCEL CALLED");
    %orig;
}

%end

%ctor
{
    @autoreleasepool {
        GKLog(@"GKAuthDiag V2 LOADED");

        GKLog([NSString stringWithFormat:
               @"Process name: %@", NSProcessInfo.processInfo.processName]);

        GKLog([NSString stringWithFormat:
               @"Bundle identifier: %@",
               NSBundle.mainBundle.bundleIdentifier ?: @"(unknown)"]);

        GKLog(@"Monitoring ASWebAuthenticationSession completion...");

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            GKShowReport();
        });
    }
}
