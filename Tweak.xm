
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>

static NSString *GKValueDescription(id value) {
    if (!value || value == [NSNull null]) {
        return @"NOT PRESENT";
    }

    if ([value isKindOfClass:[NSString class]]) {
        return value;
    }

    if ([value respondsToSelector:@selector(boolValue)] &&
        CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID()) {
        return [value boolValue] ? @"YES" : @"NO";
    }

    return [value description];
}

static NSString *GKReadEntitlement(
    void *task,
    void *copyValueFunction,
    NSString *key
) {
    if (!task || !copyValueFunction) {
        return @"UNAVAILABLE";
    }

    typedef CFTypeRef (*CopyValueFunction)(
        CFTypeRef,
        CFStringRef,
        CFErrorRef *
    );

    CopyValueFunction function =
        (CopyValueFunction)copyValueFunction;

    CFErrorRef error = NULL;

    CFTypeRef value = function(
        (CFTypeRef)task,
        (__bridge CFStringRef)key,
        &error
    );

    NSString *result = @"NOT PRESENT";

    if (value) {
        id object = CFBridgingRelease(value);
        result = GKValueDescription(object);
    }

    if (error) {
        CFRelease(error);
    }

    return result;
}

static UIViewController *GKTopViewController(
    UIViewController *controller
) {
    if (controller.presentedViewController) {
        return GKTopViewController(controller.presentedViewController);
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

static void GKShowReport(NSString *report) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIApplication *application = [UIApplication sharedApplication];

        UIWindow *keyWindow = nil;

        if (@available(iOS 13.0, *)) {
            for (UIScene *scene in application.connectedScenes) {
                if (![scene isKindOfClass:[UIWindowScene class]]) {
                    continue;
                }

                UIWindowScene *windowScene = (UIWindowScene *)scene;

                for (UIWindow *window in windowScene.windows) {
                    if (window.isKeyWindow) {
                        keyWindow = window;
                        break;
                    }
                }

                if (keyWindow) {
                    break;
                }
            }
        }

        if (!keyWindow) {
            for (UIWindow *window in application.windows) {
                if (window.isKeyWindow) {
                    keyWindow = window;
                    break;
                }
            }
        }

        UIViewController *root = keyWindow.rootViewController;

        if (!root) {
            NSLog(@"[GKBypass V11] %@", report);
            return;
        }

        UIViewController *top = GKTopViewController(root);

        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:@"GK Diagnostic V11"
                                                message:report
                                         preferredStyle:UIAlertControllerStyleAlert];

        [alert addAction:
            [UIAlertAction actionWithTitle:@"Close"
                                     style:UIAlertActionStyleDefault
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

static NSString *GKBuildReport(void) {
    NSMutableString *report = [NSMutableString string];

    [report appendString:@"GK DIAGNOSTIC REPORT - VERSION 11\n"];
    [report appendString:@"=================================\n\n"];

    [report appendString:@"1. PROCESS INFORMATION\n"];
    [report appendString:@"-----------------------\n"];

    [report appendFormat:@"Process name: %@\n",
        NSProcessInfo.processInfo.processName];

    [report appendFormat:@"Process bundle ID: %@\n",
        NSBundle.mainBundle.bundleIdentifier ?: @"UNKNOWN"];

    [report appendFormat:@"Main bundle path: %@\n",
        NSBundle.mainBundle.bundlePath ?: @"UNKNOWN"];

    [report appendFormat:@"Executable: %@\n",
        NSBundle.mainBundle.executablePath ?: @"UNKNOWN"];

    [report appendFormat:@"iOS version: %@\n\n",
        UIDevice.currentDevice.systemVersion];

    [report appendString:@"2. PROCESS ENTITLEMENTS\n"];
    [report appendString:@"-----------------------\n"];

    void *securityHandle = dlopen(
        "/System/Library/Frameworks/Security.framework/Security",
        RTLD_NOW
    );

    if (!securityHandle) {
        [report appendString:@"Security framework: LOAD FAILED\n"];
        [report appendFormat:@"Loader error: %s\n\n", dlerror() ?: "unknown"];
        return report;
    }

    [report appendString:@"Security framework: LOADED\n"];

    void *createTask = dlsym(
        securityHandle,
        "SecTaskCreateFromSelf"
    );

    void *copyValue = dlsym(
        securityHandle,
        "SecTaskCopyValueForEntitlement"
    );

    [report appendFormat:@"SecTaskCreateFromSelf: %@\n",
        createTask ? @"FOUND" : @"NOT FOUND"];

    [report appendFormat:@"SecTaskCopyValueForEntitlement: %@\n\n",
        copyValue ? @"FOUND" : @"NOT FOUND"];

    if (!createTask || !copyValue) {
        [report appendString:@"Unable to inspect process entitlements.\n"];
        return report;
    }

    typedef CFTypeRef (*CreateTaskFunction)(CFAllocatorRef);

    CreateTaskFunction createFunction =
        (CreateTaskFunction)createTask;

    CFTypeRef task = createFunction(kCFAllocatorDefault);

    if (!task) {
        [report appendString:@"SecTaskCreateFromSelf: FAILED\n"];
        return report;
    }

    [report appendString:@"SecTaskCreateFromSelf: SUCCESS\n\n"];

    NSArray *keys = @[
        @"application-identifier",
        @"com.apple.developer.team-identifier",
        @"com.apple.developer.devicecheck.appattest-environment",
        @"get-task-allow"
    ];

    for (NSString *key in keys) {
        NSString *value = GKReadEntitlement(
            (void *)task,
            copyValue,
            key
        );

        [report appendFormat:@"%@:\n%@\n\n", key, value];
    }

    CFRelease(task);

    [report appendString:@"3. INTERPRETATION NOTES\n"];
    [report appendString:@"-----------------------\n"];
    [report appendString:@"These are entitlements exposed by the running process.\n"];
    [report appendString:@"They are not extracted from the IPA's embedded signature.\n"];
    [report appendString:@"NOT PRESENT means the entitlement was not returned.\n"];
    [report appendString:@"UNAVAILABLE means the inspection function was unavailable.\n"];

    return report;
}

%ctor {
    @autoreleasepool {
        NSLog(@"[GKBypass V11] Diagnostic tweak loaded");

        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC),
            dispatch_get_main_queue(),
            ^{
                NSString *report = GKBuildReport();

                NSLog(@"[GKBypass V11]\n%@", report);

                GKShowReport(report);
            }
        );
    }
}
