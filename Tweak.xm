#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <objc/runtime.h>
#import <objc/message.h>

// ============================================================================
// GKAuthDiag V5.4.2
// Build ID: GKAuthDiag-V5.4.2-2026-01-21
// ============================================================================

#define GK_DIAG_BUILD_ID @"GKAuthDiag-V5.4.2-2026-01-21"
#define GK_MAX_EVENTS 1500
#define GK_SAMPLE_INTERVAL 0.15
#define GK_DIAG_WINDOW_TAG 0x474B4449
#define GK_MAX_SAFE_DESC_LEN 200

static NSMutableArray *gEvents = nil;
static NSMutableArray *gLifecycleEvents = nil;
static NSLock *gLock = nil;
static BOOL gCollectionActive = YES;
static NSTimer *gSamplingTimer = nil;
static NSString *gLastSnapshotHash = nil;
static NSUInteger gDiscardedEventCount = 0;
static NSUInteger gDiscardedLifecycleCount = 0;

static UIWindow *gOverlayWindow = nil;
static UIButton *gOverlayButton = nil;
static BOOL gOverlayCreated = NO;

static NSInteger gCurrentAttemptID = 0;

// Security check state — attempt-scoped
static BOOL gSecurityCheckObserved = NO;
static NSString *gSecurityCheckResult = @"NOT OBSERVED";
static NSInteger gSecurityCheckAttemptID = -1;
static BOOL gSecurityCheckBeforeLogin = NO;
static BOOL gSecurityCheckDuringLogin = NO;

// Auth completion state (tri-state)
typedef NS_ENUM(NSInteger, GKAuthCompletionState) {
    GKAuthCompletionNotCaptured = 0,
    GKAuthCompletionNoError = 1,
    GKAuthCompletionError = 2
};
static GKAuthCompletionState gAuthCompletionState = GKAuthCompletionNotCaptured;
static NSString *gLastAuthErrorDomain = nil;
static NSInteger gLastAuthErrorCode = 0;
static NSString *gLastAuthErrorDesc = nil;           // filtered localizedDescription
static NSString *gLastAuthErrorDescStatus = nil;     // CAPTURED / REDACTED / UNAVAILABLE / ABSENT
static NSString *gLastAuthErrorUserInfoKeys = nil;   // comma-separated key names only
static NSString *gLastAuthErrorUserInfoStatus = nil; // CAPTURED / UNAVAILABLE / ABSENT
static NSString *gLastAuthUnderlyingStatus = nil;    // PRESENT / ABSENT / UNAVAILABLE / NOT_NSError
static NSString *gLastAuthUnderlyingDomain = nil;
static NSInteger gLastAuthUnderlyingCode = 0;
static NSString *gLastAuthCompletionMainThread = nil; // YES / NO / UNAVAILABLE
static BOOL gLastStartHadProvider = NO;
static BOOL gLastStartEphemeral = NO;
static NSInteger gAuthCompletionAttemptID = -1;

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
    NSString *line = [NSString stringWithFormat:@"[%@] [%@] %@", gkTimestamp(), category, message];
    [gEvents addObject:line];
    if (gEvents.count > GK_MAX_EVENTS) {
        [gEvents removeObjectAtIndex:0];
        gDiscardedEventCount++;
    }
    [gLock unlock];
}

static void gkAddLifecycleEvent(NSString *message) {
    [gLock lock];
    if (!gLifecycleEvents) gLifecycleEvents = [NSMutableArray array];
    NSString *line = [NSString stringWithFormat:@"[%@] %@", gkTimestamp(), message];
    [gLifecycleEvents addObject:line];
    if (gLifecycleEvents.count > 200) {
        [gLifecycleEvents removeObjectAtIndex:0];
        gDiscardedLifecycleCount++;
    }
    [gLock unlock];
}

// ---------------------------------------------------------------------------
// Conservative description filter — rejects anything that may be sensitive
// ---------------------------------------------------------------------------

static NSString *gkFilterDescription(NSString *desc, NSString **outStatus) {
    if (!desc) {
        if (outStatus) *outStatus = @"ABSENT (nil description)";
        return nil;
    }
    if (desc.length == 0) {
        if (outStatus) *outStatus = @"ABSENT (empty description)";
        return nil;
    }
    NSString *lower = [desc lowercaseString];
    NSArray *forbidden = @[@"http", @"://", @"token", @"bearer", @"cookie",
                           @"session", @"password", @"secret", @"authorization",
                           @"credential", @"apikey", @"api_key"];
    for (NSString *bad in forbidden) {
        if ([lower rangeOfString:bad].location != NSNotFound) {
            if (outStatus) *outStatus = [NSString stringWithFormat:@"REDACTED (contains '%@')", bad];
            return nil;
        }
    }
    if (desc.length > GK_MAX_SAFE_DESC_LEN) {
        if (outStatus) *outStatus = [NSString stringWithFormat:@"REDACTED (length %lu exceeds limit %d)",
                                      (unsigned long)desc.length, GK_MAX_SAFE_DESC_LEN];
        return nil;
    }
    if (outStatus) *outStatus = @"CAPTURED";
    return desc;
}

// ---------------------------------------------------------------------------
// Error metadata extraction — keys only, no values
// ---------------------------------------------------------------------------

static void gkExtractErrorMetadata(NSError *error) {
    // Description
    NSString *descStatus = nil;
    NSString *desc = gkFilterDescription(error.localizedDescription, &descStatus);
    gLastAuthErrorDesc = desc;
    gLastAuthErrorDescStatus = descStatus ?: @"UNAVAILABLE";

    // userInfo keys only
    NSDictionary *ui = error.userInfo;
    if (!ui) {
        gLastAuthErrorUserInfoKeys = nil;
        gLastAuthErrorUserInfoStatus = @"UNAVAILABLE (userInfo is nil)";
    } else if (ui.count == 0) {
        gLastAuthErrorUserInfoKeys = nil;
        gLastAuthErrorUserInfoStatus = @"ABSENT (no keys)";
    } else {
        NSArray *keys = [[ui allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSMutableArray *keyNames = [NSMutableArray array];
        for (id k in keys) {
            if ([k isKindOfClass:[NSString class]]) {
                [keyNames addObject:(NSString *)k];
            } else {
                [keyNames addObject:[NSString stringWithFormat:@"<non-string key: %@>", NSStringFromClass([k class])]];
            }
        }
        gLastAuthErrorUserInfoKeys = [keyNames componentsJoinedByString:@", "];
        gLastAuthErrorUserInfoStatus = @"CAPTURED (key names only)";
    }

    // Underlying error
    id underlying = ui ? ui[NSUnderlyingErrorKey] : nil;
    if (!ui) {
        gLastAuthUnderlyingStatus = @"UNAVAILABLE (userInfo is nil)";
        gLastAuthUnderlyingDomain = nil;
        gLastAuthUnderlyingCode = 0;
    } else if (!underlying) {
        gLastAuthUnderlyingStatus = @"ABSENT (no NSUnderlyingErrorKey)";
        gLastAuthUnderlyingDomain = nil;
        gLastAuthUnderlyingCode = 0;
    } else if ([underlying isKindOfClass:[NSError class]]) {
        NSError *u = (NSError *)underlying;
        gLastAuthUnderlyingStatus = @"PRESENT";
        gLastAuthUnderlyingDomain = u.domain;
        gLastAuthUnderlyingCode = u.code;
    } else {
        gLastAuthUnderlyingStatus = [NSString stringWithFormat:@"PRESENT but not NSError (class: %@)",
                                     NSStringFromClass([underlying class])];
        gLastAuthUnderlyingDomain = nil;
        gLastAuthUnderlyingCode = 0;
    }
}

// ---------------------------------------------------------------------------
// Provisioning profile inspection (profile-declared only)
// ---------------------------------------------------------------------------

static NSString *gkProvisioningProfileReport(void) {
    NSMutableString *out = [NSMutableString string];
    NSString *profilePath = [[NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"];
    if (!profilePath) {
        profilePath = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"embedded.mobileprovision"];
    }
    if (!profilePath || ![[NSFileManager defaultManager] fileExistsAtPath:profilePath]) {
        [out appendString:@"Embedded provisioning profile: ABSENT\n"];
        [out appendString:@"Effective runtime entitlements: UNKNOWN (profile absent)\n"];
        return out;
    }
    [out appendString:@"Embedded provisioning profile: PRESENT\n"];
    NSData *data = [NSData dataWithContentsOfFile:profilePath];
    if (!data || data.length == 0) {
        [out appendString:@"Profile readable: UNREADABLE (empty)\n"];
        [out appendString:@"Effective runtime entitlements: UNKNOWN (profile unreadable)\n"];
        return out;
    }
    [out appendFormat:@"Profile size: %lu bytes\n", (unsigned long)data.length];

    NSRange plistStart = [data rangeOfData:[@"<plist" dataUsingEncoding:NSUTF8StringEncoding]
                                   options:0
                                     range:NSMakeRange(0, data.length)];
    NSRange plistEnd = [data rangeOfData:[@"</plist>" dataUsingEncoding:NSUTF8StringEncoding]
                                 options:NSDataSearchBackwards
                                   range:NSMakeRange(0, data.length)];
    if (plistStart.location == NSNotFound || plistEnd.location == NSNotFound ||
        plistEnd.location < plistStart.location) {
        [out appendString:@"Profile plist boundaries: COULD NOT LOCATE\n"];
        [out appendString:@"Effective runtime entitlements: UNKNOWN (parsing failed)\n"];
        return out;
    }
    NSUInteger payloadLen = plistEnd.location + plistEnd.length - plistStart.location;
    if (plistStart.location + payloadLen > data.length) {
        [out appendString:@"Profile plist boundaries: INVALID (out of range)\n"];
        [out appendString:@"Effective runtime entitlements: UNKNOWN (parsing failed)\n"];
        return out;
    }
    NSData *payload = [data subdataWithRange:NSMakeRange(plistStart.location, payloadLen)];
    NSError *err = nil;
    id plist = [NSPropertyListSerialization propertyListWithData:payload
                                                         options:NSPropertyListImmutable
                                                          format:NULL
                                                           error:&err];
    if (!plist || ![plist isKindOfClass:[NSDictionary class]]) {
        [out appendFormat:@"Profile plist parse: FAILED (%@)\n", err.localizedDescription ?: @"unknown"];
        [out appendString:@"Effective runtime entitlements: UNKNOWN (parsing failed)\n"];
        return out;
    }
    NSDictionary *dict = (NSDictionary *)plist;
    NSDictionary *entitlements = dict[@"Entitlements"];
    [out appendFormat:@"[PROFILE-DECLARED] TeamIdentifier: %@\n", dict[@"TeamIdentifier"] ?: @"<absent>"];
    [out appendFormat:@"[PROFILE-DECLARED] UUID: %@\n", dict[@"UUID"] ?: @"<absent>"];
    if ([entitlements isKindOfClass:[NSDictionary class]]) {
        [out appendFormat:@"[PROFILE-DECLARED] application-identifier: %@\n",
         entitlements[@"application-identifier"] ?: @"<absent>"];
        [out appendFormat:@"[PROFILE-DECLARED] keychain-access-groups: %@\n",
         entitlements[@"keychain-access-groups"] ?: @"<absent>"];
        [out appendFormat:@"[PROFILE-DECLARED] associated-domains: %@\n",
         entitlements[@"com.apple.developer.associated-domains"] ?: @"<absent>"];
        [out appendFormat:@"[PROFILE-DECLARED] appattest-environment: %@\n",
         entitlements[@"com.apple.developer.devicecheck.appattest-environment"] ?: @"<absent>"];
        [out appendFormat:@"[PROFILE-DECLARED] get-task-allow: %@\n",
         entitlements[@"get-task-allow"] ?: @"<absent>"];
    } else {
        [out appendString:@"[PROFILE-DECLARED] Entitlements dictionary: <absent>\n"];
    }
    [out appendString:@"Effective runtime entitlements: UNKNOWN (not inspectable via supported iOS APIs)\n"];
    return out;
}

// ---------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------

static NSString *gkReceiptReport(void) {
    NSURL *receiptURL = [[NSBundle mainBundle] appStoreReceiptURL];
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"Receipt URL available: %@\n", receiptURL ? @"YES" : @"NO"];
    if (!receiptURL) {
        [out appendString:@"Receipt file exists: NO (URL unavailable)\n"];
        [out appendString:@"Receipt file size: 0 bytes\n"];
        [out appendString:@"Receipt regular file: NO\n"];
        [out appendString:@"Receipt readable: NO\n"];
        return out;
    }
    NSString *path = receiptURL.path;
    if (!path || path.length == 0) {
        [out appendString:@"Receipt URL path: <empty>\n"];
        [out appendString:@"Receipt file exists: NO (path unavailable)\n"];
        [out appendString:@"Receipt file size: 0 bytes\n"];
        [out appendString:@"Receipt regular file: NO\n"];
        [out appendString:@"Receipt readable: NO\n"];
        return out;
    }
    [out appendFormat:@"Receipt URL path: %@\n", path];
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL exists = [fm fileExistsAtPath:path];
    [out appendFormat:@"Receipt file exists: %@\n", exists ? @"YES" : @"NO"];
    if (exists) {
        NSError *err = nil;
        NSDictionary *attrs = [fm attributesOfItemAtPath:path error:&err];
        if (attrs) {
            [out appendFormat:@"Receipt file size: %llu bytes\n", [attrs fileSize]];
            [out appendFormat:@"Receipt regular file: %@\n",
             [attrs[NSFileType] isEqual:NSFileTypeRegular] ? @"YES" : @"NO"];
        } else {
            [out appendFormat:@"Receipt attributes error: %@\n", err.localizedDescription ?: @"unknown"];
            [out appendString:@"Receipt file size: <unavailable>\n"];
            [out appendString:@"Receipt regular file: <unavailable>\n"];
        }
        [out appendFormat:@"Receipt readable: %@\n",
         [fm isReadableFileAtPath:path] ? @"YES" : @"NO"];
    } else {
        [out appendString:@"Receipt file size: 0 bytes\n"];
        [out appendString:@"Receipt regular file: NO\n"];
        [out appendString:@"Receipt readable: NO\n"];
    }
    return out;
}

static NSString *gkURLSchemes(void) {
    NSArray *types = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleURLTypes"];
    if (!types || types.count == 0) return @"<none registered>";
    NSMutableString *out = [NSMutableString string];
    for (NSDictionary *type in types) {
        NSArray *schemes = type[@"CFBundleURLSchemes"];
        for (NSString *scheme in schemes) [out appendFormat:@"- %@\n", scheme];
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
        [out appendFormat:@"%@: %@\n", name, NSClassFromString(name) ? @"present" : @"absent"];
    }
    return out;
}

static NSString *gkPresentationSnapshot(void) {
    UIApplication *app = [UIApplication sharedApplication];
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"Activation state: %ld\n", (long)app.applicationState];

    NSMutableArray *sceneDescs = [NSMutableArray array];
    for (UIScene *scene in app.connectedScenes) {
        [sceneDescs addObject:[NSString stringWithFormat:@"%@ state=%ld",
                               NSStringFromClass([scene class]), (long)scene.activationState]];
    }
    [out appendFormat:@"Connected scenes: %@\n",
     sceneDescs.count ? [sceneDescs componentsJoinedByString:@"; "] : @"<none>"];

    UIWindow *foregroundKeyWindow = nil;
    NSMutableArray *windowDescs = [NSMutableArray array];
    for (UIScene *scene in app.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                NSString *owner = (w.tag == GK_DIAG_WINDOW_TAG) ? @"[DIAGNOSTIC-OWNED]" : @"[APP]";
                [windowDescs addObject:[NSString stringWithFormat:
                    @"%@ %@ level=%.0f alpha=%.2f hidden=%d key=%d",
                    owner, NSStringFromClass([w class]), w.windowLevel, w.alpha,
                    w.isHidden, w.isKeyWindow]];
                if (w.isKeyWindow && scene.activationState == UISceneActivationStateForegroundActive) {
                    foregroundKeyWindow = w;
                }
            }
        }
    }
    [out appendFormat:@"All windows: %@\n",
     windowDescs.count ? [windowDescs componentsJoinedByString:@"; "] : @"<none>"];
    [out appendFormat:@"Foreground-active key window: %@\n",
     foregroundKeyWindow ? NSStringFromClass([foregroundKeyWindow class]) : @"<none>"];

    if (foregroundKeyWindow) {
        UIViewController *root = foregroundKeyWindow.rootViewController;
        [out appendFormat:@"Root VC: %@\n", root ? NSStringFromClass([root class]) : @"<none>"];
        [out appendFormat:@"Root view loaded: %@\n", (root && root.isViewLoaded) ? @"YES" : @"NO"];
        UIView *rootViewIfLoaded = root.viewIfLoaded;
        [out appendFormat:@"Root view in window (viewIfLoaded): %@\n",
         (rootViewIfLoaded && rootViewIfLoaded.window) ? @"YES" : @"NO"];
        [out appendFormat:@"Root presenting VC: %@\n",
         root.presentingViewController ? NSStringFromClass([root.presentingViewController class]) : @"<none>"];

        UIViewController *top = root;
        while (top.presentedViewController) top = top.presentedViewController;
        [out appendFormat:@"Top VC: %@\n", top ? NSStringFromClass([top class]) : @"<none>"];
        [out appendFormat:@"Top view loaded: %@\n", (top && top.isViewLoaded) ? @"YES" : @"NO"];
        UIView *topViewIfLoaded = top.viewIfLoaded;
        [out appendFormat:@"Top view in window (viewIfLoaded): %@\n",
         (topViewIfLoaded && topViewIfLoaded.window) ? @"YES" : @"NO"];
        [out appendFormat:@"Top VC presenting: %@\n",
         top.presentingViewController ? @"YES" : @"NO"];
        [out appendFormat:@"Top VC beingDismissed: %@\n",
         top.beingDismissed ? @"YES" : @"NO"];
        [out appendFormat:@"Top VC beingPresented: %@\n",
         top.beingPresented ? @"YES" : @"NO"];
    } else {
        [out appendString:@"Root/top VC: <no foreground-active key window>\n"];
    }
    return out;
}

static NSString *gkAuthAPIAvailability(void) {
    NSMutableString *out = [NSMutableString string];
    Class aswa = NSClassFromString(@"ASWebAuthenticationSession");
    [out appendFormat:@"ASWebAuthenticationSession class: %@\n", aswa ? @"present" : @"absent"];
    if (aswa) {
        SEL initOld = sel_registerName("initWithURL:callbackURLScheme:completionHandler:");
        SEL initNew = sel_registerName("initWithURL:callback:completionHandler:");
        [out appendFormat:@"Initialiser (callbackURLScheme): %@\n",
         class_getInstanceMethod(aswa, initOld) ? @"present" : @"absent"];
        [out appendFormat:@"Initialiser (callback object): %@\n",
         class_getInstanceMethod(aswa, initNew) ? @"present" : @"absent"];
        [out appendFormat:@"start method: %@\n",
         class_getInstanceMethod(aswa, sel_registerName("start")) ? @"present" : @"absent"];
        [out appendFormat:@"cancel method: %@\n",
         class_getInstanceMethod(aswa, sel_registerName("cancel")) ? @"present" : @"absent"];
        [out appendFormat:@"prefersEphemeralWebBrowserSession: %@\n",
         class_getInstanceMethod(aswa, sel_registerName("setPrefersEphemeralWebBrowserSession:")) ? @"present" : @"absent"];
    }
    Protocol *ctxProto = NSProtocolFromString(@"ASWebAuthenticationPresentationContextProviding");
    [out appendFormat:@"PresentationContextProviding protocol: %@\n",
     ctxProto ? @"present" : @"absent"];
    if (ctxProto) {
        [out appendFormat:@"presentationAnchorForWebAuthenticationSession: %@\n",
         protocol_getMethodDescription(ctxProto, sel_registerName("presentationAnchorForWebAuthenticationSession:"), YES, YES).name ? @"present" : @"absent"];
    }
    [out appendFormat:@"WKWebView class: %@\n", NSClassFromString(@"WKWebView") ? @"present" : @"absent"];
    [out appendFormat:@"SFSafariViewController class: %@\n",
     NSClassFromString(@"SFSafariViewController") ? @"present" : @"absent"];
    return out;
}

static NSString *gkProcessInfo(void) {
    NSMutableString *out = [NSMutableString string];
    NSProcessInfo *pi = [NSProcessInfo processInfo];
    [out appendFormat:@"Process name: %@\n", pi.processName ?: @"<unknown>"];
    [out appendFormat:@"PID: %d\n", pi.processIdentifier];
    [out appendFormat:@"Bundle ID: %@\n", [[NSBundle mainBundle] bundleIdentifier] ?: @"<unknown>"];
    [out appendFormat:@"Home directory: %@\n", NSHomeDirectory()];
    NSString *home = NSHomeDirectory();
    [out appendFormat:@"LiveContainer-like path: %@\n",
     ([home rangeOfString:@"LiveContainer"].location != NSNotFound) ? @"YES" : @"NO"];
    return out;
}

static NSString *gkSecurityCheckSection(void) {
    NSMutableString *out = [NSMutableString string];
    BOOL clsPresent = (NSClassFromString(@"IOSSecurityChecksProvider") != nil);
    [out appendFormat:@"Security check class available: %@\n", clsPresent ? @"YES" : @"NO"];
    if (!clsPresent) {
        [out appendString:@"Runtime lookup: class NOT FOUND at runtime.\n"];
        [out appendString:@"Interpretation: The class was not located by NSClassFromString.\n"];
        [out appendString:@"This does not prove the check is absent from the binary,\n"];
        [out appendString:@"does not prove it is not invoked via another path,\n"];
        [out appendString:@"and does not close the security check hypothesis.\n"];
        [out appendString:@"Hypothesis status: INCONCLUSIVE.\n"];
    } else {
        [out appendFormat:@"Genuine security check result: %@\n", gSecurityCheckResult];
        [out appendFormat:@"Result associated with attempt ID: %ld\n", (long)gSecurityCheckAttemptID];
        [out appendFormat:@"Observed before login attempt: %@\n",
         gSecurityCheckBeforeLogin ? @"YES" : @"NO"];
        [out appendFormat:@"Observed during login attempt: %@\n",
         gSecurityCheckDuringLogin ? @"YES" : @"NO"];
        [out appendFormat:@"Collection succeeded: %@\n",
         ([gSecurityCheckResult isEqualToString:@"NOT OBSERVED"]) ? @"NO" : @"YES"];
        [out appendString:@"Relationship to login failure: INCONCLUSIVE.\n"];
    }
    [out appendFormat:@"Current attempt ID: %ld\n", (long)gCurrentAttemptID];
    [out appendFormat:@"Observed flag: %@\n", gSecurityCheckObserved ? @"YES" : @"NO"];
    return out;
}

static NSString *gkAuthCompletionSection(void) {
    NSMutableString *out = [NSMutableString string];
    switch (gAuthCompletionState) {
        case GKAuthCompletionNotCaptured:
            [out appendString:@"Auth completion state: NOT CAPTURED\n"];
            [out appendString:@"Interpretation: Completion handler was not invoked during observation.\n"];
            [out appendString:@"This does NOT prove no error occurred.\n"];
            break;
        case GKAuthCompletionNoError:
            [out appendString:@"Auth completion state: CAPTURED (no error)\n"];
            [out appendString:@"Interpretation: Completion handler invoked with nil error.\n"];
            [out appendString:@"Localized description: NOT APPLICABLE (no error)\n"];
            [out appendString:@"Underlying error present: NOT APPLICABLE (no error)\n"];
            [out appendString:@"userInfo keys: NOT APPLICABLE (no error)\n"];
            [out appendFormat:@"Completion invoked on main thread: %@\n",
             gLastAuthCompletionMainThread ?: @"UNAVAILABLE"];
            break;
        case GKAuthCompletionError:
            [out appendString:@"Auth completion state: CAPTURED (error)\n"];
            [out appendFormat:@"Error domain: %@\n", gLastAuthErrorDomain ?: @"<nil>"];
            [out appendFormat:@"Error code: %ld\n", (long)gLastAuthErrorCode];
            [out appendFormat:@"Error associated with attempt ID: %ld\n", (long)gAuthCompletionAttemptID];
            [out appendString:@"Code interpretation (AuthenticationServices domain only):\n"];
            if ([gLastAuthErrorDomain isEqualToString:@"com.apple.AuthenticationServices.WebAuthenticationSession"]) {
                if (gLastAuthErrorCode == 1) {
                    [out appendString:@"  1 = CanceledLogin\n"];
                    [out appendString:@"  Note: This indicates cancellation. It does not independently\n"];
                    [out appendString:@"  establish the cause of cancellation or who initiated it.\n"];
                } else if (gLastAuthErrorCode == 2) {
                    [out appendString:@"  2 = PresentationContextNotProvided\n"];
                } else if (gLastAuthErrorCode == 3) {
                    [out appendString:@"  3 = PresentationContextInvalid\n"];
                } else {
                    [out appendFormat:@"  %ld = <code not mapped in this report>\n", (long)gLastAuthErrorCode];
                }
            } else {
                [out appendString:@"  <domain not mapped>\n"];
            }
            [out appendFormat:@"Localized description status: %@\n",
             gLastAuthErrorDescStatus ?: @"UNAVAILABLE"];
            if (gLastAuthErrorDesc) {
                [out appendFormat:@"Localized description: %@\n", gLastAuthErrorDesc];
            } else {
                [out appendString:@"Localized description: <not included>\n"];
            }
            [out appendFormat:@"userInfo keys status: %@\n",
             gLastAuthErrorUserInfoStatus ?: @"UNAVAILABLE"];
            if (gLastAuthErrorUserInfoKeys) {
                [out appendFormat:@"userInfo keys (names only): %@\n", gLastAuthErrorUserInfoKeys];
            } else {
                [out appendString:@"userInfo keys (names only): <none available>\n"];
            }
            [out appendFormat:@"Underlying error status: %@\n",
             gLastAuthUnderlyingStatus ?: @"UNAVAILABLE"];
            if ([gLastAuthUnderlyingStatus isEqualToString:@"PRESENT"]) {
                [out appendFormat:@"Underlying error domain: %@\n",
                 gLastAuthUnderlyingDomain ?: @"<nil>"];
                [out appendFormat:@"Underlying error code: %ld\n",
                 (long)gLastAuthUnderlyingCode];
            } else {
                [out appendString:@"Underlying error domain: <not applicable>\n"];
                [out appendString:@"Underlying error code: <not applicable>\n"];
            }
            [out appendFormat:@"Completion invoked on main thread: %@\n",
             gLastAuthCompletionMainThread ?: @"UNAVAILABLE"];
            [out appendFormat:@"Presentation context provider set at start: %@\n",
             gLastStartHadProvider ? @"YES" : @"NO"];
            [out appendFormat:@"Ephemeral browser session at start: %@\n",
             gLastStartEphemeral ? @"YES" : @"NO"];
            break;
    }
    return out;
}

static NSString *gkBuildReport(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendString:@"=== GKAuthDiag V5.4.2 Report ===\n"];
    [out appendFormat:@"Build ID: %@\n", GK_DIAG_BUILD_ID];
    [out appendFormat:@"Report time: %@\n\n", gkTimestamp()];

    [out appendString:@"--- 1. Application Information ---\n"];
    NSDictionary *info = [[NSBundle mainBundle] infoDictionary];
    [out appendFormat:@"Bundle ID: %@\n", info[@"CFBundleIdentifier"] ?: @"<unknown>"];
    [out appendFormat:@"Display name: %@\n",
     info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"] ?: @"<unknown>"];
    [out appendFormat:@"Version: %@\n", info[@"CFBundleShortVersionString"] ?: @"<unknown>"];
    [out appendFormat:@"Build: %@\n", info[@"CFBundleVersion"] ?: @"<unknown>"];
    [out appendFormat:@"Executable: %@\n", info[@"CFBundleExecutable"] ?: @"<unknown>"];
    [out appendFormat:@"Bundle path: %@\n", [[NSBundle mainBundle] bundlePath]];
    [out appendFormat:@"Executable path: %@\n", [[NSBundle mainBundle] executablePath] ?: @"<unknown>"];
    [out appendFormat:@"iOS version: %@\n", [[UIDevice currentDevice] systemVersion]];
    [out appendFormat:@"Device model: %@\n\n", [[UIDevice currentDevice] model]];

    [out appendString:@"--- 2. Build and Diagnostic Version ---\n"];
    [out appendFormat:@"Diagnostic build: %@\n", GK_DIAG_BUILD_ID];
    [out appendFormat:@"%@\n", gkProcessInfo()];

    [out appendString:@"\n--- 3. Registered URL Schemes ---\n"];
    [out appendFormat:@"%@\n", gkURLSchemes()];

    [out appendString:@"--- 4. Receipt Metadata ---\n"];
    [out appendFormat:@"%@\n", gkReceiptReport()];

    [out appendString:@"--- 5. Runtime Class Availability ---\n"];
    [out appendFormat:@"%@\n", gkClassAvailability()];

    [out appendString:@"--- 6. Lifecycle Monitoring ---\n"];
    [gLock lock];
    NSArray *lifeCopy = [gLifecycleEvents copy];
    [gLock unlock];
    if (lifeCopy.count == 0) [out appendString:@"<no lifecycle events recorded>\n"];
    else for (NSString *e in lifeCopy) [out appendFormat:@"%@\n", e];
    [out appendFormat:@"Discarded lifecycle events: %lu\n\n", (unsigned long)gDiscardedLifecycleCount];

    [out appendString:@"--- 7. Presentation Environment (current) ---\n"];
    [out appendFormat:@"%@\n", gkPresentationSnapshot()];

    [out appendString:@"--- 8. Authentication API Availability ---\n"];
    [out appendFormat:@"%@\n", gkAuthAPIAvailability()];

    [out appendString:@"--- 9. Signing and Capability Metadata ---\n"];
    [out appendFormat:@"%@\n", gkProvisioningProfileReport()];

    [out appendString:@"--- 10. Authentication Environment Observations ---\n"];
    [out appendFormat:@"Current activation state: %ld\n", (long)[UIApplication sharedApplication].applicationState];
    [out appendFormat:@"ASWebAuthenticationSession available: %@\n",
     NSClassFromString(@"ASWebAuthenticationSession") ? @"YES" : @"NO"];
    [out appendFormat:@"%@\n", gkAuthCompletionSection()];

    [out appendString:@"--- 11. Security Check Investigation ---\n"];
    [out appendFormat:@"%@\n", gkSecurityCheckSection()];

    [out appendString:@"--- 12. Timestamped Test Events ---\n"];
    [gLock lock];
    NSArray *eventsCopy = [gEvents copy];
    [gLock unlock];
    if (eventsCopy.count == 0) [out appendString:@"<no events recorded>\n"];
    else for (NSString *e in eventsCopy) [out appendFormat:@"%@\n", e];
    [out appendFormat:@"Discarded events: %lu\n\n", (unsigned long)gDiscardedEventCount];

    [out appendString:@"--- 13. Diagnostic Limitations ---\n"];
    [out appendString:@"- Profile-declared entitlements are not effective runtime entitlements.\n"];
    [out appendString:@"- Effective runtime entitlements: UNKNOWN.\n"];
    [out appendString:@"- Auth completion NOT CAPTURED does not prove no error occurred.\n"];
    [out appendString:@"- Error code 1 in AuthenticationServices indicates cancellation;\n"];
    [out appendString:@"  it does not independently establish timing or cause.\n"];
    [out appendString:@"- Server-side rejection cannot be directly observed from the client.\n"];
    [out appendString:@"- Runtime class lookup failure does not prove a class is absent from the binary.\n"];
    [out appendString:@"- Security check relationship to login failure: INCONCLUSIVE.\n"];
    [out appendString:@"- No simulated or mock results are present in this report.\n"];
    [out appendString:@"- userInfo keys are reported as names only; values are never read.\n"];
    [out appendString:@"- Localized descriptions are filtered: URLs, tokens, cookies,\n"];
    [out appendString:@"  session identifiers, passwords and secrets are redacted.\n"];
    [out appendString:@"- Underlying error domain/code are captured only when\n"];
    [out appendString:@"  NSUnderlyingErrorKey exists and is an NSError.\n"];
    [out appendString:@"- No authentication URLs, credentials, cookies, tokens,\n"];
    [out appendString:@"  callback payloads or call stacks are collected.\n"];
    [out appendString:@"- 'UNAVAILABLE' means the value could not be obtained;\n"];
    [out appendString:@"  'ABSENT' means it was legitimately not present.\n\n"];

    [out appendString:@"--- 14. Summary of Observed Results ---\n"];
    [out appendFormat:@"Total events captured: %lu\n", (unsigned long)eventsCopy.count];
    [out appendFormat:@"Receipt present: %@\n",
     [[NSFileManager defaultManager] fileExistsAtPath:[[NSBundle mainBundle] appStoreReceiptURL].path] ? @"YES" : @"NO"];
    [out appendFormat:@"ASWebAuthenticationSession class present: %@\n",
     NSClassFromString(@"ASWebAuthenticationSession") ? @"YES" : @"NO"];
    [out appendFormat:@"App Attest class present: %@\n",
     NSClassFromString(@"DCAppAttestService") ? @"YES" : @"NO"];
    [out appendFormat:@"FIRAppCheck class present: %@\n",
     NSClassFromString(@"FIRAppCheck") ? @"YES" : @"NO"];
    [out appendFormat:@"Security check class present: %@\n",
     NSClassFromString(@"IOSSecurityChecksProvider") ? @"YES" : @"NO"];
    [out appendFormat:@"Security check result: %@\n", gSecurityCheckResult];
    [out appendFormat:@"Auth completion state: %ld\n", (long)gAuthCompletionState];
    [out appendFormat:@"Auth error domain: %@\n", gLastAuthErrorDomain ?: @"<none>"];
    [out appendFormat:@"Auth error code: %ld\n", (long)gLastAuthErrorCode];
    [out appendFormat:@"Auth underlying error status: %@\n", gLastAuthUnderlyingStatus ?: @"<none>"];
    [out appendFormat:@"Auth completion on main thread: %@\n", gLastAuthCompletionMainThread ?: @"<none>"];
    [out appendString:@"\n=== End of Report ===\n"];
    return out;
}

// ---------------------------------------------------------------------------
// Pass-through window — never becomes key
// ---------------------------------------------------------------------------

@interface GKPassThroughWindow : UIWindow
@end

@implementation GKPassThroughWindow
- (BOOL)canBecomeKeyWindow {
    return NO;
}
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

@interface GKOverlayViewController : UIViewController
@end
@implementation GKOverlayViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];
}
@end

static void gkCreateOverlayIfNeeded(void) {
    if (gOverlayCreated) return;
    UIWindowScene *scene = nil;
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]] &&
            s.activationState == UISceneActivationStateForegroundActive) {
            scene = (UIWindowScene *)s;
            break;
        }
    }
    if (!scene) return;

    gOverlayWindow = [[GKPassThroughWindow alloc] initWithWindowScene:scene];
    gOverlayWindow.windowLevel = UIWindowLevelAlert;
    gOverlayWindow.backgroundColor = [UIColor clearColor];
    gOverlayWindow.userInteractionEnabled = YES;
    gOverlayWindow.tag = GK_DIAG_WINDOW_TAG;

    GKOverlayViewController *vc = [[GKOverlayViewController alloc] init];
    gOverlayWindow.rootViewController = vc;

    gOverlayButton = [UIButton buttonWithType:UIButtonTypeSystem];
    gOverlayButton.translatesAutoresizingMaskIntoConstraints = NO;
    [gOverlayButton setTitle:@"GK" forState:UIControlStateNormal];
    [gOverlayButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    gOverlayButton.backgroundColor = [UIColor colorWithRed:0.2 green:0.4 blue:0.8 alpha:0.8];
    gOverlayButton.titleLabel.font = [UIFont boldSystemFontOfSize:11];
    gOverlayButton.layer.cornerRadius = 18;
    gOverlayButton.layer.borderWidth = 1;
    gOverlayButton.layer.borderColor = [UIColor whiteColor].CGColor;
    [gOverlayButton addTarget:vc action:@selector(gkCopyReport) forControlEvents:UIControlEventTouchUpInside];

    [vc.view addSubview:gOverlayButton];
    [NSLayoutConstraint activateConstraints:@[
        [gOverlayButton.widthAnchor constraintEqualToConstant:36],
        [gOverlayButton.heightAnchor constraintEqualToConstant:36],
        [gOverlayButton.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor constant:-8],
        [gOverlayButton.topAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.topAnchor constant:8],
    ]];

    gOverlayWindow.hidden = NO;
    gOverlayCreated = YES;
    gkAddEvent(@"UI", @"Diagnostic overlay created (canBecomeKey=NO, pass-through, tagged)");
}

@interface GKOverlayViewController (Actions)
- (void)gkCopyReport;
@end
@implementation GKOverlayViewController (Actions)
- (void)gkCopyReport {
    NSString *report = gkBuildReport();
    [UIPasteboard generalPasteboard].string = report;
    if (gOverlayButton) {
        [gOverlayButton setTitle:@"✓" forState:UIControlStateNormal];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [gOverlayButton setTitle:@"GK" forState:UIControlStateNormal];
        });
    }
}
@end

static void gkStartSamplingTimer(void) {
    if (gSamplingTimer) return;
    gSamplingTimer = [NSTimer scheduledTimerWithTimeInterval:GK_SAMPLE_INTERVAL
                                                      repeats:YES
                                                        block:^(NSTimer *timer) {
        if (!gCollectionActive) return;
        NSString *snap = gkPresentationSnapshot();
        if (!gLastSnapshotHash || ![gLastSnapshotHash isEqualToString:snap]) {
            gLastSnapshotHash = snap;
            gkAddEvent(@"SNAP", [NSString stringWithFormat:@"Presentation changed:\n%@", snap]);
        }
        if (!gOverlayCreated) gkCreateOverlayIfNeeded();
    }];
}

// ---------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------

%hook ASWebAuthenticationSession

- (instancetype)initWithURL:(NSURL *)URL callbackURLScheme:(NSString *)callbackURLScheme completionHandler:(ASWebAuthenticationSessionCompletionHandler)completionHandler {
    ASWebAuthenticationSessionCompletionHandler wrapped = ^(NSURL * _Nullable callbackURL, NSError * _Nullable error) {
        BOOL onMain = [NSThread isMainThread];
        NSString *mainThreadStr = onMain ? @"YES" : @"NO";

        [gLock lock];
        gAuthCompletionAttemptID = gCurrentAttemptID;
        gLastAuthCompletionMainThread = mainThreadStr;
        if (error) {
            gLastAuthErrorDomain = error.domain;
            gLastAuthErrorCode = error.code;
            gAuthCompletionState = GKAuthCompletionError;
            [gLock unlock];
            gkExtractErrorMetadata(error);
            gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Completion error domain=%@ code=%ld onMain=%@",
                                 error.domain, (long)error.code, mainThreadStr]);
        } else {
            gLastAuthErrorDomain = nil;
            gLastAuthErrorCode = 0;
            gLastAuthErrorDesc = nil;
            gLastAuthErrorDescStatus = @"NOT APPLICABLE (no error)";
            gLastAuthErrorUserInfoKeys = nil;
            gLastAuthErrorUserInfoStatus = @"NOT APPLICABLE (no error)";
            gLastAuthUnderlyingStatus = @"NOT APPLICABLE (no error)";
            gLastAuthUnderlyingDomain = nil;
            gLastAuthUnderlyingCode = 0;
            gAuthCompletionState = GKAuthCompletionNoError;
            [gLock unlock];
            gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Completion no error onMain=%@", mainThreadStr]);
        }
        if (completionHandler) completionHandler(callbackURL, error);
    };
    id result = %orig(URL, callbackURLScheme, wrapped);
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"ASWebAuthenticationSession init (scheme=%@)",
                         callbackURLScheme ?: @"<nil>"]);
    return result;
}

- (instancetype)initWithURL:(NSURL *)URL callback:(ASWebAuthenticationSessionCallback *)callback completionHandler:(ASWebAuthenticationSessionCompletionHandler)completionHandler {
    ASWebAuthenticationSessionCompletionHandler wrapped = ^(NSURL * _Nullable callbackURL, NSError * _Nullable error) {
        BOOL onMain = [NSThread isMainThread];
        NSString *mainThreadStr = onMain ? @"YES" : @"NO";

        [gLock lock];
        gAuthCompletionAttemptID = gCurrentAttemptID;
        gLastAuthCompletionMainThread = mainThreadStr;
        if (error) {
            gLastAuthErrorDomain = error.domain;
            gLastAuthErrorCode = error.code;
            gAuthCompletionState = GKAuthCompletionError;
            [gLock unlock];
            gkExtractErrorMetadata(error);
            gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Completion error domain=%@ code=%ld onMain=%@",
                                 error.domain, (long)error.code, mainThreadStr]);
        } else {
            gLastAuthErrorDomain = nil;
            gLastAuthErrorCode = 0;
            gLastAuthErrorDesc = nil;
            gLastAuthErrorDescStatus = @"NOT APPLICABLE (no error)";
            gLastAuthErrorUserInfoKeys = nil;
            gLastAuthErrorUserInfoStatus = @"NOT APPLICABLE (no error)";
            gLastAuthUnderlyingStatus = @"NOT APPLICABLE (no error)";
            gLastAuthUnderlyingDomain = nil;
            gLastAuthUnderlyingCode = 0;
            gAuthCompletionState = GKAuthCompletionNoError;
            [gLock unlock];
            gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Completion no error onMain=%@", mainThreadStr]);
        }
        if (completionHandler) completionHandler(callbackURL, error);
    };
    id result = %orig(URL, callback, wrapped);
    gkAddEvent(@"AUTH", @"ASWebAuthenticationSession init (callback object)");
    return result;
}

- (BOOL)start {
    [gLock lock];
    gCurrentAttemptID++;
    NSInteger thisAttempt = gCurrentAttemptID;
    gSecurityCheckDuringLogin = NO;
    gSecurityCheckBeforeLogin = (gSecurityCheckResult != nil && ![gSecurityCheckResult isEqualToString:@"NOT OBSERVED"]);
    [gLock unlock];

    ASWebAuthenticationSession *session = self;
    BOOL hasProvider = (session.presentationContextProvider != nil);
    BOOL ephemeral = session.prefersEphemeralWebBrowserSession;
    gLastStartHadProvider = hasProvider;
    gLastStartEphemeral = ephemeral;

    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"start CALLED (attempt %ld) provider=%d ephemeral=%d",
                         (long)thisAttempt, hasProvider, ephemeral]);
    BOOL result = %orig;
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"start RETURNED %@ (attempt %ld)",
                         result ? @"YES" : @"NO", (long)thisAttempt]);
    return result;
}

- (void)cancel {
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"cancel CALLED (attempt %ld)", (long)gCurrentAttemptID]);
    %orig;
}

%end

%hook IOSSecurityChecksProvider

- (BOOL)passesSecurityChecks {
    gkAddEvent(@"SEC", @"passesSecurityChecks CALLED");
    BOOL result = %orig;
    [gLock lock];
    gSecurityCheckObserved = YES;
    gSecurityCheckResult = result ? @"YES" : @"NO";
    gSecurityCheckAttemptID = gCurrentAttemptID;
    if (gCurrentAttemptID > 0) gSecurityCheckDuringLogin = YES;
    else gSecurityCheckBeforeLogin = YES;
    [gLock unlock];
    gkAddEvent(@"SEC", [NSString stringWithFormat:@"passesSecurityChecks RETURNED %@ (attempt %ld)",
                         result ? @"YES" : @"NO", (long)gCurrentAttemptID]);
    return result;
}

%end

%hook FIRAppCheck

- (void)tokenForcingRefresh:(BOOL)forcingRefresh completion:(void (^)(id token, NSError *error))completion {
    gkAddEvent(@"ATTEST", [NSString stringWithFormat:@"FIRAppCheck.tokenForcingRefresh:%@ CALLED",
                           forcingRefresh ? @"YES" : @"NO"]);
    %orig;
}

%end

%hook DCAppAttestService

- (BOOL)isSupported {
    BOOL result = %orig;
    gkAddEvent(@"ATTEST", [NSString stringWithFormat:@"DCAppAttestService.isSupported RETURNED %@",
                           result ? @"YES" : @"NO"]);
    return result;
}

%end

%ctor {
    gLock = [[NSLock alloc] init];
    gEvents = [NSMutableArray array];
    gLifecycleEvents = [NSMutableArray array];

    gkAddEvent(@"INIT", [NSString stringWithFormat:@"GKAuthDiag V5.4.2 loaded (build %@)", GK_DIAG_BUILD_ID]);
    gkAddEvent(@"INIT", [NSString stringWithFormat:@"Bundle: %@",
                         [[NSBundle mainBundle] bundleIdentifier] ?: @"<unknown>"]);
    gkAddEvent(@"INIT", [NSString stringWithFormat:@"Process: %@ PID %d",
                         [NSProcessInfo processInfo].processName,
                         [NSProcessInfo processInfo].processIdentifier]);

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UIApplicationDidBecomeActiveNotification");
        gkAddEvent(@"LIFE", @"UIApplicationDidBecomeActiveNotification");
        dispatch_async(dispatch_get_main_queue(), ^{ gkCreateOverlayIfNeeded(); });
    }];
    [nc addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UIApplicationWillResignActiveNotification");
        gkAddEvent(@"LIFE", @"UIApplicationWillResignActiveNotification");
    }];
    [nc addObserverForName:UISceneDidActivateNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UISceneDidActivateNotification");
        gkAddEvent(@"LIFE", @"UISceneDidActivateNotification");
    }];
    [nc addObserverForName:UISceneWillDeactivateNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UISceneWillDeactivateNotification");
        gkAddEvent(@"LIFE", @"UISceneWillDeactivateNotification");
    }];
    [nc addObserverForName:UISceneDidEnterBackgroundNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UISceneDidEnterBackgroundNotification");
        gkAddEvent(@"LIFE", @"UISceneDidEnterBackgroundNotification");
    }];
    [nc addObserverForName:UISceneWillEnterForegroundNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UISceneWillEnterForegroundNotification");
        gkAddEvent(@"LIFE", @"UISceneWillEnterForegroundNotification");
    }];
    [nc addObserverForName:UIWindowDidBecomeKeyNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        UIWindow *w = n.object;
        NSString *owner = (w && w.tag == GK_DIAG_WINDOW_TAG) ? @"[DIAGNOSTIC-OWNED]" : @"[APP]";
        NSString *msg = [NSString stringWithFormat:@"UIWindowDidBecomeKey: %@ %@",
                         owner, w ? NSStringFromClass([w class]) : @"<nil>"];
        gkAddLifecycleEvent(msg);
        gkAddEvent(@"LIFE", msg);
    }];
    [nc addObserverForName:UIWindowDidResignKeyNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        UIWindow *w = n.object;
        NSString *owner = (w && w.tag == GK_DIAG_WINDOW_TAG) ? @"[DIAGNOSTIC-OWNED]" : @"[APP]";
        NSString *msg = [NSString stringWithFormat:@"UIWindowDidResignKey: %@ %@",
                         owner, w ? NSStringFromClass([w class]) : @"<nil>"];
        gkAddLifecycleEvent(msg);
        gkAddEvent(@"LIFE", msg);
    }];

    for (NSNumber *sec in @[@5, @15, @30, @60]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(sec.doubleValue * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            gkAddEvent(@"RECEIPT", [NSString stringWithFormat:@"Receipt check at %@s:\n%@",
                                    sec, gkReceiptReport()]);
        });
    }

    dispatch_async(dispatch_get_main_queue(), ^{ gkStartSamplingTimer(); });
}
