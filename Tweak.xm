

#import <UIKit/UIKit.h>

#import <Foundation/Foundation.h>

#import <objc/runtime.h>

#import <dispatch/dispatch.h>

static NSString *GKCreateDiagnosticReport(void) {

    NSMutableString *report = [NSMutableString string];

    NSBundle *bundle = [NSBundle mainBundle];

    NSDictionary *info = [bundle infoDictionary];

    [report appendString:@"GK BYPASS - DIAGNOSTIC REPORT\n"];

    [report appendString:@"============================\n\n"];

    [report appendString:@"Tweak status: RUNNING\n\n"];

    [report appendFormat:@"Bundle ID: %@\n",

        bundle.bundleIdentifier ?: @"Unknown"];

    [report appendFormat:@"Bundle path: %@\n",

        bundle.bundlePath ?: @"Unknown"];

    [report appendFormat:@"Executable: %@\n",

        bundle.executablePath ?: @"Unknown"];

    [report appendFormat:@"App version: %@\n",

        info[@"CFBundleShortVersionString"] ?: @"Unknown"];

    [report appendFormat:@"Build number: %@\n\n",

        info[@"CFBundleVersion"] ?: @"Unknown"];

    Class targetClass = objc_getClass("IOSSecurityChecksProvider");

    [report appendString:@"SECURITY CLASS CHECK\n"];

    [report appendString:@"--------------------\n"];

    if (targetClass) {

        [report appendString:

            @"IOSSecurityChecksProvider: FOUND\n"];

        SEL selector =

            sel_registerName("passesSecurityChecks");

        Method instanceMethod =

            class_getInstanceMethod(targetClass, selector);

        Method classMethod =

            class_getClassMethod(targetClass, selector);

        [report appendFormat:@"Instance selector exists: %@\n",

            instanceMethod ? @"YES" : @"NO"];

        [report appendFormat:@"Class selector exists: %@\n",

            classMethod ? @"YES" : @"NO"];

        const char *imageName = class_getImageName(targetClass);

        [report appendFormat:@"Class image: %@\n",

            imageName

                ? [NSString stringWithUTF8String:imageName]

                : @"Unknown"];

    } else {

        [report appendString:

            @"IOSSecurityChecksProvider: NOT FOUND\n"];

    }

    [report appendString:@"\n============================\n"];

    [report appendString:@"END OF DIAGNOSTIC REPORT\n"];

    return report;

}

static UIViewController *GKTopViewController(

    UIViewController *controller

) {

    if (controller.presentedViewController) {

        return GKTopViewController(

            controller.presentedViewController

        );

    }

    if ([controller isKindOfClass:

            [UINavigationController class]]) {

        return GKTopViewController(

            ((UINavigationController *)controller).visibleViewController

        );

    }

    if ([controller isKindOfClass:

            [UITabBarController class]]) {

        return GKTopViewController(

            ((UITabBarController *)controller).selectedViewController

        );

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

        UIViewController *root =

            window.rootViewController;

        if (!root) {

            NSLog(@"[GKDiagnostics] No active view controller found.");

            return;

        }

        UIViewController *top =

            GKTopViewController(root);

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

                            message:@"Diagnostic report copied. Paste it into your ChatGPT conversation."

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
