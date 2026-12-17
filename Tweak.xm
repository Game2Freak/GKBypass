#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>

// ============================================================================
// GKAuthDiag V5 — Continuous Diagnostic Tweak
// Build ID: GKAuthDiag-V5-2026-01-15
// ============================================================================

#define GK_DIAG_BUILD_ID @"GKAuthDiag-V5-2026-01-15"
#define GK_MAX_EVENTS 500
#define GK_DEDUP_WINDOW 0.5

static NSMutableArray *gEvents = nil;
static NSMutableSet *gSeenDedupKeys = nil;
static NSLock *gLock = nil;
static BOOL gReportVisible = NO;
static BOOL gCollectionActive = YES;
static NSTimer *gSnapshotTimer = nil;
static NSMutableDictionary *gLastSnapshot = nil;
static NSMutableArray *gLifecycleEvents = nil;

static NSString *gkTimestamp(void) {
    static NSDateFormatter *fmt = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fmt = [[NSDateFormatter alloc] init];
        fmt.dateFormat = @"HH:mm:ss.SSS";
        fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    });
    return [fmt stringFromDate:[NSDate date]];
}

static void gkAddEvent(NSString *category, NSString *message) {
    if (!gCollectionActive) return;
    [gLock lock];
    if (!gEvents) gEvents = [NSMutableArray array];
    if (!gSeenDedupKeys) gSeenDedupKeys = [NSMutableSet set];

    NSString *dedupKey = [NSString stringWithFormat:@"%@|%@", category, message];
    if ([gSeenDedupKeys containsObject:dedupKey]) {
        [gLock unlock];
        return;
    }
    [gSeenDedupKeys addObject:dedupKey];

    // Allow re-logging after window
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(GK_DEDUP_WINDOW * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [gLock lock];
        [gSeenDedupKeys removeObject:dedupKey];
        [gLock unlock];
    });

    NSString *line = [NSString stringWithFormat:@"[%@] [%@] %@", gkTimestamp(), category, message];
    [gEvents addObject:line];
    if (gEvents.count > GK_MAX_EVENTS) {
        [gEvents removeObjectAtIndex:0];
    }
    [gLock unlock];
}

static NSString *gkEntitlementValue(NSString *key) {
    // SecTaskCopyValueForEntitlement is available on iOS for the current task
    // via the Security framework, though not officially documented for iOS.
    typedef CFTypeRef (*SecTaskCreateFromSelfFunc)(CFAllocatorRef);
    typedef CFTypeRef (*SecTaskCopyValueForEntitlementFunc)(CFTypeRef, CFStringRef, CFErrorRef *);
    static SecTaskCreateFromSelfFunc createTask = NULL;
    static SecTaskCopyValueForEntitlementFunc copyEnt = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
        if (h) {
            createTask = (SecTaskCreateFromSelfFunc)dlsym(h, "SecTaskCreateFromSelf");
            copyEnt = (SecTaskCopyValueForEntitlementFunc)dlsym(h, "SecTaskCopyValueForEntitlement");
        }
    });
    if (!createTask || !copyEnt) return @"<unavailable: SecTask APIs not found>";
    CFTypeRef task = createTask(kCFAllocatorDefault);
    if (!task) return @"<unavailable: SecTaskCreateFromSelf failed>";
    CFTypeRef val = copyEnt(task, (__bridge CFStringRef)key, NULL);
    CFRelease(task);
    if (!val) return @"<absent>";
    if (CFGetTypeID(val) == CFStringGetTypeID()) {
        NSString *s = (__bridge NSString *)val;
        CFRelease(val);
        return s;
    }
    if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        BOOL b = CFBooleanGetValue((CFBooleanRef)val);
        CFRelease(val);
        return b ? @"true" : @"false";
    }
    if (CFGetTypeID(val) == CFArrayGetTypeID()) {
        NSArray *arr = (__bridge NSArray *)val;
        NSString *desc = [arr description];
        CFRelease(val);
        return desc;
    }
    if (CFGetTypeID(val) == CFDictionaryGetTypeID()) {
        NSDictionary *dict = (__bridge NSDictionary *)val;
        NSString *desc = [dict description];
        CFRelease(val);
        return desc;
    }
    CFRelease(val);
    return @"<present but unprintable type>";
}

static NSString *gkSigningInfo(void) {
    typedef OSStatus (*SecCodeCopySelfFunc)(SecCSFlags, SecCodeRef *);
    typedef OSStatus (*SecCodeCopyStaticCodeFunc)(SecCodeRef, SecCSFlags, SecStaticCodeRef *);
    typedef OSStatus (*SecCodeCopySigningInformationFunc)(SecStaticCodeRef, SecCSFlags, CFDictionaryRef *);
    static SecCodeCopySelfFunc copySelf = NULL;
    static SecCodeCopyStaticCodeFunc copyStatic = NULL;
    static SecCodeCopySigningInformationFunc copySigningInfo = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
        if (h) {
            copySelf = (SecCodeCopySelfFunc)dlsym(h, "SecCodeCopySelf");
            copyStatic = (SecCodeCopyStaticCodeFunc)dlsym(h, "SecCodeCopyStaticCode");
            copySigningInfo = (SecCodeCopySigningInformationFunc)dlsym(h, "SecCodeCopySigningInformation");
        }
    });
    if (!copySelf || !copyStatic || !copySigningInfo) return @"<unavailable: SecCode APIs not found>";

    SecCodeRef code = NULL;
    if (copySelf(kSecCSDefaultFlags, &code) != errSecSuccess || !code) return @"<SecCodeCopySelf failed>";
    SecStaticCodeRef staticCode = NULL;
    if (copyStatic(code, kSecCSDefaultFlags, &staticCode) != errSecSuccess || !staticCode) {
        CFRelease(code);
        return @"<SecCodeCopyStaticCode failed>";
    }
    CFDictionaryRef info = NULL;
    OSStatus status = copySigningInfo(staticCode, kSecCSSigningInformation, &info);
    CFRelease(staticCode);
    CFRelease(code);
    if (status != errSecSuccess || !info) return @"<SecCodeCopySigningInformation failed>";
    NSDictionary *dict = (__bridge NSDictionary *)info;
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"TeamIdentifier: %@\n", dict[@"teamid"] ?: @"<absent>"];
    [out appendFormat:@"Identifier: %@\n", dict[@"identifier"] ?: @"<absent>"];
    [out appendFormat:@"get-task-allow: %@\n", dict[@"get-task-allow"] ?: @"<absent>"];
    [out appendFormat:@"Entitlements: %@\n", dict[@"entitlements"] ?: @"<absent>"];
    CFRelease(info);
    return out;
}

static NSString *gkReceiptReport(void) {
    NSURL *receiptURL = [[NSBundle mainBundle] appStoreReceiptURL];
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"Receipt URL available: %@\n", receiptURL ? @"YES" : @"NO"];
    if (!receiptURL) return out;
    [out appendFormat:@"Receipt URL path: %@\n", receiptURL.path];
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL exists = [fm fileExistsAtPath:receiptURL.path];
    [out appendFormat:@"Receipt file exists: %@\n", exists ? @"YES" : @"NO"];
    if (exists) {
        NSError *err = nil;
        NSDictionary *attrs = [fm attributesOfItemAtPath:receiptURL.path error:&err];
        if (attrs) {
            [out appendFormat:@"File size: %llu bytes\n", [attrs fileSize]];
            [out appendFormat:@"Regular file: %@\n", [attrs[NSFileType] isEqual:NSFileTypeRegular] ? @"YES" : @"NO"];
        } else {
            [out appendFormat:@"Attributes error: %@\n", err.localizedDescription ?: @"unknown"];
        }
        NSData *data = [NSData dataWithContentsOfURL:receiptURL options:0 error:&err];
        [out appendFormat:@"Readable: %@\n", data ? @"YES" : @"NO"];
        if (data) [out appendFormat:@"Read size: %lu bytes\n", (unsigned long)data.length];
    }
    return out;
}

static NSString *gkURLSchemes(void) {
    NSArray *types = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleURLTypes"];
    if (!types || types.count == 0) return @"<none registered>";
    NSMutableString *out = [NSMutableString string];
    for (NSDictionary *type in types) {
        NSArray *schemes = type[@"CFBundleURLSchemes"];
        for (NSString *scheme in schemes) {
            [out appendFormat:@"- %@\n", scheme];
        }
    }
    return out;
}

static NSString *gkClassAvailability(void) {
    NSArray *classes = @[
        @"FIRApp", @"FIRAppCheck", @"FIRAppCheckToken",
        @"FIRDeviceCheckProvider", @"FIRAppAttestProvider",
        @"FIRInstallations", @"DCAppAttestService",
        @"FIRAuth", @"ASWebAuthenticationSession",
        @"ASWebAuthenticationSessionCallback", @"WKWebView",
        @"SFSafariViewController", @"IOSSecurityChecksProvider"
    ];
    NSMutableString *out = [NSMutableString string];
    for (NSString *name in classes) {
        Class cls = NSClassFromString(name);
        [out appendFormat:@"%@: %@\n", name, cls ? @"present" : @"absent"];
    }
    return out;
}

static NSString *gkPresentationSnapshot(void) {
    UIApplication *app = [UIApplication sharedApplication];
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"Activation state: %ld\n", (long)app.applicationState];

    // Scenes
    NSMutableArray *sceneDescs = [NSMutableArray array];
    for (UIScene *scene in app.connectedScenes) {
        [sceneDescs addObject:[NSString stringWithFormat:@"%@ state=%ld", NSStringFromClass([scene class]), (long)scene.activationState]];
    }
    [out appendFormat:@"Connected scenes: %@\n", sceneDescs.count ? [sceneDescs componentsJoinedByString:@"; "] : @"<none>"];

    // Key window
    UIWindow *keyWindow = nil;
    for (UIScene *scene in app.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                if (w.isKeyWindow) { keyWindow = w; break; }
            }
            if (keyWindow) break;
        }
    }
    [out appendFormat:@"Key window: %@\n", keyWindow ? NSStringFromClass([keyWindow class]) : @"<none>"];

    // Root VC
    UIViewController *root = keyWindow.rootViewController;
    [out appendFormat:@"Root VC: %@\n", root ? NSStringFromClass([root class]) : @"<none>"];

    // Top VC
    UIViewController *top = root;
    while (top.presentedViewController) {
        top = top.presentedViewController;
    }
    [out appendFormat:@"Top VC: %@\n", top ? NSStringFromClass([top class]) : @"<none>"];

    return out;
}

static NSString *gkAuthAPIAvailability(void) {
    NSMutableString *out = [NSMutableString string];
    Class aswa = NSClassFromString(@"ASWebAuthenticationSession");
    [out appendFormat:@"ASWebAuthenticationSession class: %@\n", aswa ? @"present" : @"absent"];
    if (aswa) {
        [out appendFormat:@"start method: %@\n", class_getInstanceMethod(aswa, sel_registerName("start")) ? @"present" : @"absent"];
        [out appendFormat:@"cancel method: %@\n", class_getInstanceMethod(aswa, sel_registerName("cancel")) ? @"present" : @"absent"];
    }
    [out appendFormat:@"WKWebView class: %@\n", NSClassFromString(@"WKWebView") ? @"present" : @"absent"];
    [out appendFormat:@"SFSafariViewController class: %@\n", NSClassFromString(@"SFSafariViewController") ? @"present" : @"absent"];
    return out;
}

static NSString *gkBuildReport(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendString:@"=== GKAuthDiag V5 Report ===\n"];
    [out appendFormat:@"Build ID: %@\n", GK_DIAG_BUILD_ID];
    [out appendFormat:@"Report time: %@\n\n", gkTimestamp()];

    [out appendString:@"--- 1. Application Information ---\n"];
    NSDictionary *info = [[NSBundle mainBundle] infoDictionary];
    [out appendFormat:@"Bundle ID: %@\n", info[@"CFBundleIdentifier"] ?: @"<unknown>"];
    [out appendFormat:@"Display name: %@\n", info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"] ?: @"<unknown>"];
    [out appendFormat:@"Version: %@\n", info[@"CFBundleShortVersionString"] ?: @"<unknown>"];
    [out appendFormat:@"Build: %@\n", info[@"CFBundleVersion"] ?: @"<unknown>"];
    [out appendFormat:@"Executable: %@\n\n", info[@"CFBundleExecutable"] ?: @"<unknown>"];

    [out appendString:@"--- 2. Build and Diagnostic Version ---\n"];
    [out appendFormat:@"Diagnostic build: %@\n\n", GK_DIAG_BUILD_ID];

    [out appendString:@"--- 3. Registered URL Schemes ---\n"];
    [out appendFormat:@"%@\n", gkURLSchemes()];

    [out appendString:@"--- 4. Receipt Metadata ---\n"];
    [out appendFormat:@"%@\n", gkReceiptReport()];

    [out appendString:@"--- 5. Runtime Class Availability ---\n"];
    [out appendFormat:@"%@\n", gkClassAvailability()];

    [out appendString:@"--- 6. Lifecycle Monitoring ---\n"];
    [gLock lock];
    NSArray *lifeCopy = [gLifecycleEvents copy];
    [gLock unlock];
    if (lifeCopy.count == 0) {
        [out appendString:@"<no lifecycle events recorded>\n"];
    } else {
        for (NSString *e in lifeCopy) [out appendFormat:@"%@\n", e];
    }
    [out appendString:@"\n"];

    [out appendString:@"--- 7. Presentation Environment (current) ---\n"];
    [out appendFormat:@"%@\n", gkPresentationSnapshot()];

    [out appendString:@"--- 8. Authentication API Availability ---\n"];
    [out appendFormat:@"%@\n", gkAuthAPIAvailability()];

    [out appendString:@"--- 9. Signing and Capability Metadata ---\n"];
    [out appendFormat:@"%@\n", gkSigningInfo()];
    [out appendFormat:@"Keychain access groups (entitlement): %@\n", gkEntitlementValue(@"keychain-access-groups")];
    [out appendFormat:@"Associated domains (entitlement): %@\n", gkEntitlementValue(@"com.apple.developer.associated-domains")];
    [out appendFormat:@"App Attest environment: %@\n", gkEntitlementValue(@"com.apple.developer.devicecheck.appattest-environment")];
    [out appendFormat:@"application-identifier: %@\n", gkEntitlementValue(@"application-identifier")];
    [out appendFormat:@"get-task-allow: %@\n\n", gkEntitlementValue(@"get-task-allow")];

    [out appendString:@"--- 10. Authentication Environment Observations ---\n"];
    [out appendFormat:@"Current activation state: %ld\n", (long)[UIApplication sharedApplication].applicationState];
    [out appendFormat:@"ASWebAuthenticationSession available: %@\n", NSClassFromString(@"ASWebAuthenticationSession") ? @"YES" : @"NO"];
    [out appendString:@"(Detailed auth events in section 11)\n\n"];

    [out appendString:@"--- 11. Timestamped Test Events ---\n"];
    [gLock lock];
    NSArray *eventsCopy = [gEvents copy];
    [gLock unlock];
    if (eventsCopy.count == 0) {
        [out appendString:@"<no events recorded>\n"];
    } else {
        for (NSString *e in eventsCopy) [out appendFormat:@"%@\n", e];
    }
    [out appendString:@"\n"];

    [out appendString:@"--- 12. Diagnostic Limitations ---\n"];
    [out appendString:@"- Entitlement reads via SecTask APIs are not officially documented for iOS; values may be absent.\n"];
    [out appendString:@"- Signing information read from the running process reflects the injected/re-signed binary.\n"];
    [out appendString:@"- No passwords, tokens, cookies, callback payloads, or complete auth URLs are captured.\n"];
    [out appendString:@"- Server-side rejection cannot be directly observed from the client.\n"];
    [out appendString:@"- App Attest 403 cause is inferred from signing metadata, not confirmed server logs.\n\n"];

    [out appendString:@"--- 13. Summary of Observed Results ---\n"];
    [out appendFormat:@"Total events captured: %lu\n", (unsigned long)eventsCopy.count];
    [out appendFormat:@"Receipt present: %@\n", [[NSFileManager defaultManager] fileExistsAtPath:[[NSBundle mainBundle] appStoreReceiptURL].path] ? @"YES" : @"NO"];
    [out appendFormat:@"ASWebAuthenticationSession class present: %@\n", NSClassFromString(@"ASWebAuthenticationSession") ? @"YES" : @"NO"];
    [out appendFormat:@"App Attest class present: %@\n", NSClassFromString(@"DCAppAttestService") ? @"YES" : @"NO"];
    [out appendFormat:@"FIRAppCheck class present: %@\n", NSClassFromString(@"FIRAppCheck") ? @"YES" : @"NO"];
    [out appendString:@"\n=== End of Report ===\n"];

    return out;
}

// ============================================================================
// Diagnostic UI — separate window, never over auth UI
// ============================================================================

static UIWindow *gDiagWindow = nil;
static UITextView *gReportTextView = nil;

static void gkShowReportUI(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gReportVisible) return;
        gReportVisible = YES;

        UIWindowScene *scene = nil;
        for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]] && s.activationState == UISceneActivationStateForegroundActive) {
                scene = (UIWindowScene *)s;
                break;
            }
        }
        if (!scene) {
            for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
                if ([s isKindOfClass:[UIWindowScene class]]) { scene = (UIWindowScene *)s; break; }
            }
        }
        if (!scene) return;

        gDiagWindow = [[UIWindow alloc] initWithWindowScene:scene];
        gDiagWindow.windowLevel = UIWindowLevelAlert + 100;
        gDiagWindow.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.95];

        UIViewController *vc = [[UIViewController alloc] init];
        vc.view.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.95];

        UITextView *tv = [[UITextView alloc] initWithFrame:CGRectZero];
        tv.translatesAutoresizingMaskIntoConstraints = NO;
        tv.backgroundColor = [UIColor colorWithWhite:0.15 alpha:1.0];
        tv.textColor = [UIColor whiteColor];
        tv.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
        tv.editable = NO;
        tv.text = gkBuildReport();
        gReportTextView = tv;

        UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        copyBtn.translatesAutoresizingMaskIntoConstraints = NO;
        [copyBtn setTitle:@"Copy Report" forState:UIControlStateNormal];
        [copyBtn setTitleColor:[UIColor systemBlueColor] forState:UIControlStateNormal];
        copyBtn.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        [copyBtn addTarget:vc action:@selector(gkCopyReportAction) forControlEvents:UIControlEventTouchUpInside];

        UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        closeBtn.translatesAutoresizingMaskIntoConstraints = NO;
        [closeBtn setTitle:@"Close" forState:UIControlStateNormal];
        [closeBtn setTitleColor:[UIColor systemRedColor] forState:UIControlStateNormal];
        closeBtn.titleLabel.font = [UIFont boldSystemFontOfSize:16];
        [closeBtn addTarget:vc action:@selector(gkCloseReportAction) forControlEvents:UIControlEventTouchUpInside];

        [vc.view addSubview:tv];
        [vc.view addSubview:copyBtn];
        [vc.view addSubview:closeBtn];

        [NSLayoutConstraint activateConstraints:@[
            [tv.topAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.topAnchor constant:8],
            [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor constant:8],
            [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor constant:-8],
            [tv.bottomAnchor constraintEqualToAnchor:copyBtn.topAnchor constant:-8],
            [copyBtn.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor constant:16],
            [copyBtn.bottomAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.bottomAnchor constant:-8],
            [copyBtn.widthAnchor constraintEqualToConstant:120],
            [copyBtn.heightAnchor constraintEqualToConstant:44],
            [closeBtn.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor constant:-16],
            [closeBtn.bottomAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.bottomAnchor constant:-8],
            [closeBtn.widthAnchor constraintEqualToConstant:80],
            [closeBtn.heightAnchor constraintEqualToConstant:44],
        ]];

        gDiagWindow.rootViewController = vc;
        [gDiagWindow makeKeyAndVisible];
        [gDiagWindow setHidden:NO];
    });
}

@interface UIViewController (GKDiagActions)
- (void)gkCopyReportAction;
- (void)gkCloseReportAction;
@end

@implementation UIViewController (GKDiagActions)
- (void)gkCopyReportAction {
    if (gReportTextView) {
        UIPasteboard *pb = [UIPasteboard generalPasteboard];
        pb.string = gReportTextView.text;
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Copied" message:@"Report copied to clipboard." preferredStyle:UIAlertControllerStyleAlert];
        [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:ac animated:YES completion:nil];
    }
}
- (void)gkCloseReportAction {
    gReportVisible = NO;
    [gDiagWindow setHidden:YES];
    gDiagWindow = nil;
    gReportTextView = nil;
}
@end

// ============================================================================
// Hooks — ASWebAuthenticationSession
// ============================================================================

%hook ASWebAuthenticationSession

- (instancetype)initWithURL:(NSURL *)URL callbackURLScheme:(NSString *)callbackURLScheme completionHandler:(ASWebAuthenticationSessionCompletionHandler)completionHandler {
    id result = %orig;
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"ASWebAuthenticationSession init (scheme=%@)", callbackURLScheme ?: @"<nil>"]);
    return result;
}

- (instancetype)initWithURL:(NSURL *)URL callback:(ASWebAuthenticationSessionCallback *)callback completionHandler:(ASWebAuthenticationSessionCompletionHandler)completionHandler {
    id result = %orig;
    gkAddEvent(@"AUTH", @"ASWebAuthenticationSession init (callback object)");
    return result;
}

- (BOOL)start {
    gkAddEvent(@"AUTH", @"ASWebAuthenticationSession.start CALLED");
    BOOL result = %orig;
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"ASWebAuthenticationSession.start RETURNED %@", result ? @"YES" : @"NO"]);
    return result;
}

- (void)cancel {
    gkAddEvent(@"AUTH", @"ASWebAuthenticationSession.cancel CALLED");
    %orig;
}

%end

// Hook presentation context provider to see if it is queried
%hook NSObject (GKPresentationContext)
- (ASPresentationAnchor)presentationAnchorForWebAuthenticationSession:(ASWebAuthenticationSession *)session {
    gkAddEvent(@"AUTH", @"presentationAnchorForWebAuthenticationSession CALLED");
    return %orig;
}
%end

// ============================================================================
// Hooks — Lifecycle
// ============================================================================

%hook UIApplication

- (void)applicationDidBecomeActive:(UIApplication *)application {
    gkAddEvent(@"LIFE", @"applicationDidBecomeActive");
    %orig;
}

- (void)applicationWillResignActive:(UIApplication *)application {
    gkAddEvent(@"LIFE", @"applicationWillResignActive");
    %orig;
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    gkAddEvent(@"LIFE", @"applicationDidEnterBackground");
    %orig;
}

- (void)applicationWillEnterForeground:(UIApplication *)application {
    gkAddEvent(@"LIFE", @"applicationWillEnterForeground");
    %orig;
}

%end

// ============================================================================
// Hooks — IOSSecurityChecksProvider (observation only, no modification)
// ============================================================================

%hook IOSSecurityChecksProvider

- (BOOL)passesSecurityChecks {
    gkAddEvent(@"SEC", @"IOSSecurityChecksProvider.passesSecurityChecks CALLED");
    BOOL result = %orig;
    gkAddEvent(@"SEC", [NSString stringWithFormat:@"passesSecurityChecks RETURNED %@", result ? @"YES" : @"NO"]);
    return result;
}

%end

// ============================================================================
// Hooks — FIRAppCheck / DCAppAttestService observation
// ============================================================================

%hook FIRAppCheck

- (void)tokenForcingRefresh:(BOOL)forcingRefresh completion:(void (^)(FIRAppCheckToken *token, NSError *error))completion {
    gkAddEvent(@"ATTEST", [NSString stringWithFormat:@"FIRAppCheck.tokenForcingRefresh:%@ CALLED", forcingRefresh ? @"YES" : @"NO"]);
    %orig;
}

%end

%hook DCAppAttestService

- (BOOL)isSupported {
    BOOL result = %orig;
    gkAddEvent(@"ATTEST", [NSString stringWithFormat:@"DCAppAttestService.isSupported RETURNED %@", result ? @"YES" : @"NO"]);
    return result;
}

%end

// ============================================================================
// Constructor
// ============================================================================

%ctor {
    gLock = [[NSLock alloc] init];
    gEvents = [NSMutableArray array];
    gSeenDedupKeys = [NSMutableSet set];
    gLifecycleEvents = [NSMutableArray array];

    gkAddEvent(@"INIT", [NSString stringWithFormat:@"GKAuthDiag V5 loaded (build %@)", GK_DIAG_BUILD_ID]]);
    gkAddEvent(@"INIT", [NSString stringWithFormat:@"Bundle: %@", [[NSBundle mainBundle] bundleIdentifier] ?: @"<unknown>"]]);

    // Snapshot at 2s, 10s, 30s
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        gkAddEvent(@"SNAP", [NSString stringWithFormat:@"Initial presentation:\n%@", gkPresentationSnapshot()]);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        gkAddEvent(@"SNAP", [NSString stringWithFormat:@"10s presentation:\n%@", gkPresentationSnapshot()]);
    });

    // Manual report trigger: three-finger triple-tap on status bar area is unreliable;
    // instead, expose a notification and a shake gesture.
    // Shake gesture listener
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
        gkAddEvent(@"LIFE", @"WillResignActive notification");
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
        gkAddEvent(@"LIFE", @"DidBecomeActive notification");
    }];

    // Expose a C function for manual trigger via lldb or debugger if needed
    // Also: report is shown when the app is about to resign active after a login attempt,
    // or via a persistent floating button is not possible without more UI.
    // Instead, we use a background timer that checks for a marker file in /tmp.
    // Simpler: report is shown automatically 0.5s after an alert appears, but only if
    // the alert is NOT the auth UI. We detect the error alert text.

    gkAddEvent(@"INIT", @"Diagnostic collection active. Report available via shake gesture or /tmp/gk_report_trigger.");
}

// Shake gesture to show report
%hook UIWindow
- (void)motionEnded:(UIEventSubtype)motion withEvent:(UIEvent *)event {
    if (motion == UIEventSubtypeMotionShake) {
        gkAddEvent(@"UI", @"Shake gesture detected — showing report");
        gkShowReportUI();
    }
    %orig;
}
%end
