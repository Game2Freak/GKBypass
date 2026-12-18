#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach/mach_time.h>

// ============================================================================
// GKBypass V5.5.4
// Build ID: GKBypass-V5.5.4-2026-01-26
// ============================================================================

#define GK_DIAG_BUILD_ID @"GKBypass-V5.5.4-2026-01-26"
#define GK_MAX_EVENTS 1200
#define GK_MAX_LIFECYCLE 200
#define GK_MAX_ATTEMPTS 16
#define GK_SAMPLE_INTERVAL 0.25
#define GK_DIAG_WINDOW_TAG 0x474B4449

// ============================================================================
// Custom types — defined BEFORE any function declaration that references them
// ============================================================================

typedef struct {
    BOOL urlAvailable;
    BOOL pathAvailable;
    BOOL fileExists;
    BOOL metadataAvailable;
    BOOL regularFile;
    BOOL readable;
    unsigned long long fileSize;
} GKReceiptStatus;

// ============================================================================
// Forward class declarations — for classes used in function prototypes
// ============================================================================

@class GKAttemptSnapshot;
@class GKReportSnapshot;

// ============================================================================
// Forward declarations — every function used before its definition
// ============================================================================

static void gkCreateOverlayIfNeededOnMain(void);
static void gkInvalidateOverlay(void);
static void gkOverlayWindowCleanup(void);
static void gkStartSamplingTimer(void);
static void gkStopSamplingTimer(void);
static UIWindowScene *gkFindActiveScene(void);
static uint64_t gkMonoNow(void);
static double gkMonoToSecondsChecked(uint64_t start, uint64_t end, BOOL *outValid);
static NSString *gkTimestamp(void);
static void gkAddEvent(NSString *category, NSString *message);
static void gkAddLifecycleEvent(NSString *message);
static BOOL gkIsBooleanNumber(NSNumber *value);
static NSString *gkFormatPlistValue(id value);
static GKReceiptStatus gkGetReceiptStatus(void);
static NSString *gkReceiptReportFromStatus(GKReceiptStatus st);
static NSUInteger gkDiscardedCount(NSUInteger total, NSUInteger retained);
static GKReportSnapshot *gkSnapshotLocked(void);
static NSString *gkBuildReport(void);

// ============================================================================
// Global state — protection domains documented per group
// ============================================================================

// gLock-protected
static NSMutableArray *gEvents = nil;
static NSMutableArray *gLifecycleEvents = nil;
static NSMutableArray *gAttempts = nil;
static NSUInteger gDiscardedEventCount = 0;
static NSUInteger gDiscardedLifecycleCount = 0;
static NSUInteger gTotalEventsRecorded = 0;
static NSUInteger gTotalLifecycleRecorded = 0;
static NSUInteger gTotalAttemptsRecorded = 0;
static NSInteger gCurrentAttemptID = 0;
static BOOL gSecurityCheckObservedGlobal = NO;
static NSString *gSecurityCheckResultGlobal = @"NOT OBSERVED";
static uint64_t gSecurityCheckMonoGlobal = 0;

// Immutable after %ctor
static NSLock *gLock = nil;
static BOOL gCollectionActive = YES;

// Main-thread-only
static UIWindow *gOverlayWindow = nil;
static UIButton *gOverlayButton = nil;
static BOOL gOverlayCreated = NO;
static BOOL gOverlayNeedsRecreate = NO;
static NSTimer *gSamplingTimer = nil;
static NSString *gLastSnapshotHash = nil;

// ============================================================================
// Live attempt record — write-once before completionCaptured, then frozen
// ============================================================================

@interface GKAttemptRecord : NSObject
@property (nonatomic, assign) NSInteger attemptID;
@property (nonatomic, assign) uint64_t startMono;
@property (nonatomic, assign) uint64_t completionMono;
@property (nonatomic, assign) BOOL completionCaptured;
@property (nonatomic, copy) NSString *errorDomain;
@property (nonatomic, assign) NSInteger errorCode;
@property (nonatomic, copy) NSString *errorClassification;
@property (nonatomic, copy) NSString *userInfoKeysStatus;
@property (nonatomic, copy) NSString *userInfoKeys;
@property (nonatomic, copy) NSString *underlyingStatus;
@property (nonatomic, copy) NSString *underlyingDomain;
@property (nonatomic, assign) NSInteger underlyingCode;
@property (nonatomic, copy) NSString *completionMainThread;
@property (nonatomic, assign) BOOL startHadProvider;
@property (nonatomic, assign) BOOL startEphemeral;
@property (nonatomic, assign) BOOL securityCheckObserved;
@property (nonatomic, copy) NSString *securityCheckResult;
@property (nonatomic, assign) uint64_t securityCheckMono;
@end

@implementation GKAttemptRecord
@end

// ============================================================================
// Immutable attempt snapshot — readonly properties, custom initialiser
// ============================================================================

@interface GKAttemptSnapshot : NSObject
@property (nonatomic, assign, readonly) NSInteger attemptID;
@property (nonatomic, assign, readonly) uint64_t startMono;
@property (nonatomic, assign, readonly) uint64_t completionMono;
@property (nonatomic, assign, readonly) BOOL completionCaptured;
@property (nonatomic, copy, readonly) NSString *errorDomain;
@property (nonatomic, assign, readonly) NSInteger errorCode;
@property (nonatomic, copy, readonly) NSString *errorClassification;
@property (nonatomic, copy, readonly) NSString *userInfoKeysStatus;
@property (nonatomic, copy, readonly) NSString *userInfoKeys;
@property (nonatomic, copy, readonly) NSString *underlyingStatus;
@property (nonatomic, copy, readonly) NSString *underlyingDomain;
@property (nonatomic, assign, readonly) NSInteger underlyingCode;
@property (nonatomic, copy, readonly) NSString *completionMainThread;
@property (nonatomic, assign, readonly) BOOL startHadProvider;
@property (nonatomic, assign, readonly) BOOL startEphemeral;
@property (nonatomic, assign, readonly) BOOL securityCheckObserved;
@property (nonatomic, copy, readonly) NSString *securityCheckResult;
@property (nonatomic, assign, readonly) uint64_t securityCheckMono;
- (instancetype)initWithRecord:(GKAttemptRecord *)record;
@end

@implementation GKAttemptSnapshot
- (instancetype)initWithRecord:(GKAttemptRecord *)record {
    self = [super init];
    if (!self) return nil;
    _attemptID = record.attemptID;
    _startMono = record.startMono;
    _completionMono = record.completionMono;
    _completionCaptured = record.completionCaptured;
    _errorDomain = [record.errorDomain copy];
    _errorCode = record.errorCode;
    _errorClassification = [record.errorClassification copy];
    _userInfoKeysStatus = [record.userInfoKeysStatus copy];
    _userInfoKeys = [record.userInfoKeys copy];
    _underlyingStatus = [record.underlyingStatus copy];
    _underlyingDomain = [record.underlyingDomain copy];
    _underlyingCode = record.underlyingCode;
    _completionMainThread = [record.completionMainThread copy];
    _startHadProvider = record.startHadProvider;
    _startEphemeral = record.startEphemeral;
    _securityCheckObserved = record.securityCheckObserved;
    _securityCheckResult = [record.securityCheckResult copy];
    _securityCheckMono = record.securityCheckMono;
    return self;
}
@end

// ============================================================================
// Immutable report snapshot — readonly properties, custom initialiser
// ============================================================================

@interface GKReportSnapshot : NSObject
@property (nonatomic, copy, readonly) NSArray<NSString *> *events;
@property (nonatomic, copy, readonly) NSArray<NSString *> *lifecycle;
@property (nonatomic, copy, readonly) NSArray<GKAttemptSnapshot *> *attempts;
@property (nonatomic, assign, readonly) NSUInteger totalEventsRecorded;
@property (nonatomic, assign, readonly) NSUInteger totalLifecycleRecorded;
@property (nonatomic, assign, readonly) NSUInteger totalAttemptsRecorded;
@property (nonatomic, assign, readonly) NSInteger currentAttemptID;
@property (nonatomic, assign, readonly) BOOL securityCheckObserved;
@property (nonatomic, copy, readonly) NSString *securityCheckResult;
@property (nonatomic, assign, readonly) uint64_t securityCheckMono;
- (instancetype)initWithEvents:(NSArray<NSString *> *)events
                     lifecycle:(NSArray<NSString *> *)lifecycle
                      attempts:(NSArray<GKAttemptSnapshot *> *)attempts
          totalEventsRecorded:(NSUInteger)totalEvents
       totalLifecycleRecorded:(NSUInteger)totalLifecycle
        totalAttemptsRecorded:(NSUInteger)totalAttempts
              currentAttemptID:(NSInteger)currentAttempt
         securityCheckObserved:(BOOL)secObserved
          securityCheckResult:(NSString *)secResult
            securityCheckMono:(uint64_t)secMono;
@end

@implementation GKReportSnapshot
- (instancetype)initWithEvents:(NSArray<NSString *> *)events
                     lifecycle:(NSArray<NSString *> *)lifecycle
                      attempts:(NSArray<GKAttemptSnapshot *> *)attempts
          totalEventsRecorded:(NSUInteger)totalEvents
       totalLifecycleRecorded:(NSUInteger)totalLifecycle
        totalAttemptsRecorded:(NSUInteger)totalAttempts
              currentAttemptID:(NSInteger)currentAttempt
         securityCheckObserved:(BOOL)secObserved
          securityCheckResult:(NSString *)secResult
            securityCheckMono:(uint64_t)secMono {
    self = [super init];
    if (!self) return nil;
    _events = [events copy];
    _lifecycle = [lifecycle copy];
    _attempts = [attempts copy];
    _totalEventsRecorded = totalEvents;
    _totalLifecycleRecorded = totalLifecycle;
    _totalAttemptsRecorded = totalAttempts;
    _currentAttemptID = currentAttempt;
    _securityCheckObserved = secObserved;
    _securityCheckResult = [secResult copy];
    _securityCheckMono = secMono;
    return self;
}
@end

// ============================================================================
// Snapshot acquisition — caller holds gLock
// ============================================================================

static GKReportSnapshot *gkSnapshotLocked(void) {
    NSArray<NSString *> *eventsCopy = [NSArray arrayWithArray:gEvents ?: @[]];
    NSArray<NSString *> *lifecycleCopy = [NSArray arrayWithArray:gLifecycleEvents ?: @[]];
    NSMutableArray<GKAttemptSnapshot *> *immAttempts = [NSMutableArray array];
    for (GKAttemptRecord *r in gAttempts ?: @[]) {
        [immAttempts addObject:[[GKAttemptSnapshot alloc] initWithRecord:r]];
    }
    NSArray<GKAttemptSnapshot *> *attemptsCopy = [NSArray arrayWithArray:immAttempts];
    return [[GKReportSnapshot alloc]
            initWithEvents:eventsCopy
                 lifecycle:lifecycleCopy
                  attempts:attemptsCopy
      totalEventsRecorded:gTotalEventsRecorded
   totalLifecycleRecorded:gTotalLifecycleRecorded
    totalAttemptsRecorded:gTotalAttemptsRecorded
          currentAttemptID:gCurrentAttemptID
     securityCheckObserved:gSecurityCheckObservedGlobal
      securityCheckResult:[gSecurityCheckResultGlobal copy]
        securityCheckMono:gSecurityCheckMonoGlobal];
}

// ============================================================================
// Discarded count — derived, not tracked separately
// ============================================================================

static NSUInteger gkDiscardedCount(NSUInteger total, NSUInteger retained) {
    return total >= retained ? (total - retained) : 0;
}

// ============================================================================
// Monotonic timing
// ============================================================================

static uint64_t gkMonoNow(void) {
    return mach_absolute_time();
}

static double gkMonoToSecondsChecked(uint64_t start, uint64_t end, BOOL *outValid) {
    if (end < start) {
        if (outValid) *outValid = NO;
        return 0.0;
    }
    static mach_timebase_info_data_t tb;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&tb); });
    if (tb.denom == 0) {
        if (outValid) *outValid = NO;
        return 0.0;
    }
    if (outValid) *outValid = YES;
    return (double)(end - start) * (double)tb.numer / (double)tb.denom / 1e9;
}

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

// ============================================================================
// Event logging
// ============================================================================

static void gkAddEvent(NSString *category, NSString *message) {
    if (!gCollectionActive) return;
    [gLock lock];
    if (!gEvents) gEvents = [NSMutableArray array];
    NSString *line = [NSString stringWithFormat:@"[%@] [%@] %@", gkTimestamp(), category, message];
    [gEvents addObject:line];
    gTotalEventsRecorded++;
    if (gEvents.count > GK_MAX_EVENTS) {
        [gEvents removeObjectAtIndex:0];
    }
    [gLock unlock];
}

static void gkAddLifecycleEvent(NSString *message) {
    [gLock lock];
    if (!gLifecycleEvents) gLifecycleEvents = [NSMutableArray array];
    NSString *line = [NSString stringWithFormat:@"[%@] %@", gkTimestamp(), message];
    [gLifecycleEvents addObject:line];
    gTotalLifecycleRecorded++;
    if (gLifecycleEvents.count > GK_MAX_LIFECYCLE) {
        [gLifecycleEvents removeObjectAtIndex:0];
    }
    [gLock unlock];
}

// ============================================================================
// Predefined error classification
// ============================================================================

static NSString *gkClassifyAuthError(NSString *domain, NSInteger code) {
    if (!domain) return @"UNCLASSIFIED_NO_DOMAIN";
    if ([domain isEqualToString:@"com.apple.AuthenticationServices.WebAuthenticationSession"]) {
        switch (code) {
            case 1: return @"ASWebAuth_CANCELED_LOGIN";
            case 2: return @"ASWebAuth_PRESENTATION_CONTEXT_NOT_PROVIDED";
            case 3: return @"ASWebAuth_PRESENTATION_CONTEXT_INVALID";
            default: return @"ASWebAuth_UNMAPPED_CODE";
        }
    }
    if ([domain isEqualToString:NSURLErrorDomain]) return @"NSURL_ERROR";
    if ([domain isEqualToString:NSCocoaErrorDomain]) return @"NSCOCOA_ERROR";
    if ([domain isEqualToString:NSOSStatusErrorDomain]) return @"NSOSSTATUS_ERROR";
    return @"UNCLASSIFIED_DOMAIN";
}

static NSArray<NSString *> *gkKnownSafeUserInfoKeys(void) {
    static NSArray *keys = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        keys = @[@"NSLocalizedDescription", @"NSUnderlyingError",
                 @"NSLocalizedFailureReason", @"NSLocalizedRecoverySuggestion",
                 @"NSDebugDescription"];
    });
    return keys;
}

// ============================================================================
// Error metadata — CALLER MUST HOLD gLock
// ============================================================================

static void gkExtractErrorMetadataLocked(GKAttemptRecord *rec, NSError *error) {
    rec.errorDomain = error.domain;
    rec.errorCode = error.code;
    rec.errorClassification = gkClassifyAuthError(error.domain, error.code);

    NSDictionary *ui = error.userInfo;
    if (!ui) {
        rec.userInfoKeysStatus = @"UNAVAILABLE (userInfo is nil)";
    } else if (ui.count == 0) {
        rec.userInfoKeysStatus = @"ABSENT (no keys)";
    } else {
        NSArray *safeKeys = gkKnownSafeUserInfoKeys();
        NSMutableArray *present = [NSMutableArray array];
        for (NSString *k in safeKeys) {
            if (ui[k] != nil) [present addObject:k];
        }
        if (present.count > 0) {
            rec.userInfoKeys = [present componentsJoinedByString:@", "];
            rec.userInfoKeysStatus = @"CAPTURED (safe key names only)";
        } else {
            rec.userInfoKeysStatus = @"PRESENT (no safe keys present)";
        }
    }

    id underlying = ui ? ui[NSUnderlyingErrorKey] : nil;
    if (!ui) {
        rec.underlyingStatus = @"UNAVAILABLE (userInfo is nil)";
    } else if (!underlying) {
        rec.underlyingStatus = @"ABSENT (no NSUnderlyingErrorKey)";
    } else if ([underlying isKindOfClass:[NSError class]]) {
        NSError *u = (NSError *)underlying;
        rec.underlyingStatus = @"PRESENT";
        rec.underlyingDomain = u.domain;
        rec.underlyingCode = u.code;
    } else {
        rec.underlyingStatus = @"PRESENT but not NSError";
    }
}

// ============================================================================
// CF Boolean detection
// ============================================================================

static BOOL gkIsBooleanNumber(NSNumber *value) {
    if (![value isKindOfClass:[NSNumber class]]) return NO;
    return CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID();
}

static NSString *gkFormatPlistValue(id value) {
    if (value == nil) return @"<absent>";
    if ([value isKindOfClass:[NSString class]]) return (NSString *)value;
    if ([value isKindOfClass:[NSNumber class]]) {
        if (gkIsBooleanNumber((NSNumber *)value)) {
            return [(NSNumber *)value boolValue] ? @"true" : @"false";
        }
        return [(NSNumber *)value description];
    }
    if ([value isKindOfClass:[NSArray class]]) {
        return [NSString stringWithFormat:@"<array count %lu>", (unsigned long)[(NSArray *)value count]];
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        return [NSString stringWithFormat:@"<dict count %lu>", (unsigned long)[(NSDictionary *)value count]];
    }
    if ([value isKindOfClass:[NSData class]]) {
        return [NSString stringWithFormat:@"<data length %lu>", (unsigned long)[(NSData *)value length]];
    }
    return [NSString stringWithFormat:@"<unsupported type: %@>", NSStringFromClass([value class])];
}

// ============================================================================
// Provisioning profile inspection
// ============================================================================

static NSString *gkProvisioningProfileReport(void) {
    NSMutableString *out = [NSMutableString string];
    NSString *profilePath = [[NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"];
    if (!profilePath) {
        profilePath = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"embedded.mobileprovision"];
    }
    if (!profilePath || ![[NSFileManager defaultManager] fileExistsAtPath:profilePath]) {
        [out appendString:@"Embedded provisioning profile: NO (file absent)\n"];
        [out appendString:@"Effective runtime entitlements: UNAVAILABLE (no profile)\n"];
        return out;
    }
    [out appendString:@"Embedded provisioning profile: YES\n"];
    NSData *data = [NSData dataWithContentsOfFile:profilePath];
    if (!data || data.length == 0) {
        [out appendString:@"Profile readable: NO (empty file)\n"];
        [out appendString:@"Effective runtime entitlements: UNAVAILABLE\n"];
        return out;
    }
    [out appendFormat:@"Profile size: %llu bytes\n", (unsigned long long)data.length];

    NSRange plistStart = [data rangeOfData:[@"<plist" dataUsingEncoding:NSUTF8StringEncoding]
                                   options:0 range:NSMakeRange(0, data.length)];
    NSRange plistEnd = [data rangeOfData:[@"</plist>" dataUsingEncoding:NSUTF8StringEncoding]
                                 options:NSDataSearchBackwards range:NSMakeRange(0, data.length)];
    if (plistStart.location == NSNotFound || plistEnd.location == NSNotFound ||
        plistEnd.location < plistStart.location) {
        [out appendString:@"Profile plist boundaries: UNAVAILABLE (not located)\n"];
        return out;
    }
    NSUInteger payloadLen = plistEnd.location + plistEnd.length - plistStart.location;
    if (plistStart.location + payloadLen > data.length) {
        [out appendString:@"Profile plist boundaries: UNAVAILABLE (invalid range)\n"];
        return out;
    }
    NSData *payload = [data subdataWithRange:NSMakeRange(plistStart.location, payloadLen)];
    NSError *err = nil;
    id plist = [NSPropertyListSerialization propertyListWithData:payload
                                                         options:NSPropertyListImmutable
                                                          format:NULL error:&err];
    if (!plist || ![plist isKindOfClass:[NSDictionary class]]) {
        [out appendString:@"Profile plist parse: UNAVAILABLE (parse failed)\n"];
        return out;
    }
    NSDictionary *dict = (NSDictionary *)plist;
    [out appendFormat:@"[PROFILE-DECLARED] TeamIdentifier: %@\n", gkFormatPlistValue(dict[@"TeamIdentifier"])];
    NSDictionary *entitlements = dict[@"Entitlements"];
    if ([entitlements isKindOfClass:[NSDictionary class]]) {
        NSArray *keys = @[@"application-identifier",
                          @"keychain-access-groups",
                          @"com.apple.developer.associated-domains",
                          @"com.apple.developer.devicecheck.appattest-environment",
                          @"get-task-allow"];
        for (NSString *k in keys) {
            [out appendFormat:@"[PROFILE-DECLARED] %@: %@\n", k, gkFormatPlistValue(entitlements[k])];
        }
    } else {
        [out appendString:@"[PROFILE-DECLARED] Entitlements dictionary: <absent>\n"];
    }
    [out appendString:@"Effective runtime entitlements: UNAVAILABLE (not inspectable)\n"];
    return out;
}

// ============================================================================
// Receipt
// ============================================================================

static GKReceiptStatus gkGetReceiptStatus(void) {
    GKReceiptStatus st = {0};
    NSURL *receiptURL = [[NSBundle mainBundle] appStoreReceiptURL];
    st.urlAvailable = (receiptURL != nil);
    if (!receiptURL) return st;
    NSString *path = receiptURL.path;
    if (!path || path.length == 0) return st;
    st.pathAvailable = YES;
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL exists = [fm fileExistsAtPath:path];
    st.fileExists = exists;
    if (exists) {
        NSError *err = nil;
        NSDictionary *attrs = [fm attributesOfItemAtPath:path error:&err];
        if (attrs) {
            st.metadataAvailable = YES;
            st.fileSize = [attrs fileSize];
            st.regularFile = [attrs[NSFileType] isEqual:NSFileTypeRegular];
        }
        st.readable = [fm isReadableFileAtPath:path];
    }
    return st;
}

static NSString *gkReceiptReportFromStatus(GKReceiptStatus st) {
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"Receipt URL available: %@\n", st.urlAvailable ? @"YES" : @"NO"];
    if (!st.urlAvailable || !st.pathAvailable) {
        [out appendString:@"Receipt URL path: UNAVAILABLE\n"];
        [out appendString:@"Receipt file exists: UNAVAILABLE\n"];
        [out appendString:@"Receipt file size: UNAVAILABLE\n"];
        [out appendString:@"Receipt regular file: UNAVAILABLE\n"];
        [out appendString:@"Receipt readable: UNAVAILABLE\n"];
        return out;
    }
    [out appendString:@"Receipt URL path: AVAILABLE\n"];
    [out appendFormat:@"Receipt file exists: %@\n", st.fileExists ? @"YES" : @"NO"];
    if (st.fileExists) {
        if (st.metadataAvailable) {
            [out appendFormat:@"Receipt file size: %llu bytes\n", st.fileSize];
            [out appendFormat:@"Receipt regular file: %@\n", st.regularFile ? @"YES" : @"NO"];
        } else {
            [out appendString:@"Receipt file size: UNAVAILABLE (metadata unavailable)\n"];
            [out appendString:@"Receipt regular file: UNAVAILABLE (metadata unavailable)\n"];
        }
        [out appendFormat:@"Receipt readable: %@\n", st.readable ? @"YES" : @"NO"];
    } else {
        [out appendString:@"Receipt file size: UNAVAILABLE (file not present)\n"];
        [out appendString:@"Receipt regular file: NO (file not present)\n"];
        [out appendString:@"Receipt readable: NO (file not present)\n"];
    }
    return out;
}

static NSString *gkReceiptReport(void) {
    return gkReceiptReportFromStatus(gkGetReceiptStatus());
}

static NSString *gkURLSchemes(void) {
    id types = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleURLTypes"];
    if (![types isKindOfClass:[NSArray class]] || [(NSArray *)types count] == 0) {
        return @"<none registered>";
    }
    NSMutableString *out = [NSMutableString string];
    for (id entry in (NSArray *)types) {
        if (![entry isKindOfClass:[NSDictionary class]]) continue;
        id schemes = ((NSDictionary *)entry)[@"CFBundleURLSchemes"];
        if (![schemes isKindOfClass:[NSArray class]]) continue;
        for (id scheme in (NSArray *)schemes) {
            if ([scheme isKindOfClass:[NSString class]]) {
                [out appendFormat:@"- %@\n", scheme];
            }
        }
    }
    return out.length > 0 ? out : @"<none registered>";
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
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *w in ws.windows) {
            NSString *owner = (w.tag == GK_DIAG_WINDOW_TAG) ? @"[DIAGNOSTIC-OWNED]" : @"[APP]";
            [windowDescs addObject:[NSString stringWithFormat:
                @"%@ %@ level=%.0f alpha=%.2f hidden=%d key=%d canBecomeKey=%d",
                owner, NSStringFromClass([w class]), w.windowLevel, w.alpha,
                w.isHidden, w.isKeyWindow, w.canBecomeKeyWindow]];
            if (w.isKeyWindow && scene.activationState == UISceneActivationStateForegroundActive) {
                foregroundKeyWindow = w;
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
        [out appendFormat:@"Root view in window: %@\n",
         (rootViewIfLoaded && rootViewIfLoaded.window) ? @"YES" : @"NO"];
        UIViewController *top = root;
        while (top.presentedViewController) top = top.presentedViewController;
        [out appendFormat:@"Top VC: %@\n", top ? NSStringFromClass([top class]) : @"<none>"];
        [out appendFormat:@"Top view loaded: %@\n", (top && top.isViewLoaded) ? @"YES" : @"NO"];
        UIView *topViewIfLoaded = top.viewIfLoaded;
        [out appendFormat:@"Top view in window: %@\n",
         (topViewIfLoaded && topViewIfLoaded.window) ? @"YES" : @"NO"];
        [out appendFormat:@"Top VC presenting: %@\n",
         top.presentingViewController ? @"YES" : @"NO"];
        [out appendFormat:@"Top VC beingDismissed: %@\n",
         top.beingDismissed ? @"YES" : @"NO"];
    }
    return out;
}

static NSString *gkAuthAPIAvailability(void) {
    NSMutableString *out = [NSMutableString string];
    Class aswa = NSClassFromString(@"ASWebAuthenticationSession");
    [out appendFormat:@"ASWebAuthenticationSession class: %@\n", aswa ? @"present" : @"absent"];
    if (aswa) {
        [out appendFormat:@"Initialiser (callbackURLScheme): %@\n",
         class_getInstanceMethod(aswa, sel_registerName("initWithURL:callbackURLScheme:completionHandler:")) ? @"present" : @"absent"];
        [out appendFormat:@"Initialiser (callback object): %@\n",
         class_getInstanceMethod(aswa, sel_registerName("initWithURL:callback:completionHandler:")) ? @"present" : @"absent"];
        [out appendFormat:@"start: %@\n",
         class_getInstanceMethod(aswa, sel_registerName("start")) ? @"present" : @"absent"];
        [out appendFormat:@"cancel: %@\n",
         class_getInstanceMethod(aswa, sel_registerName("cancel")) ? @"present" : @"absent"];
        [out appendFormat:@"prefersEphemeralWebBrowserSession: %@\n",
         class_getInstanceMethod(aswa, sel_registerName("setPrefersEphemeralWebBrowserSession:")) ? @"present" : @"absent"];
    }
    Protocol *ctxProto = NSProtocolFromString(@"ASWebAuthenticationPresentationContextProviding");
    [out appendFormat:@"PresentationContextProviding protocol: %@\n", ctxProto ? @"present" : @"absent"];
    [out appendFormat:@"WKWebView: %@\n", NSClassFromString(@"WKWebView") ? @"present" : @"absent"];
    [out appendFormat:@"SFSafariViewController: %@\n",
     NSClassFromString(@"SFSafariViewController") ? @"present" : @"absent"];
    return out;
}

static NSString *gkProcessInfo(void) {
    NSMutableString *out = [NSMutableString string];
    NSProcessInfo *pi = [NSProcessInfo processInfo];
    [out appendFormat:@"Process name: %@\n", pi.processName ?: @"<unknown>"];
    [out appendFormat:@"PID: %d\n", pi.processIdentifier];
    [out appendFormat:@"Bundle ID: %@\n", [[NSBundle mainBundle] bundleIdentifier] ?: @"<unknown>"];
    NSString *home = NSHomeDirectory();
    [out appendFormat:@"Home directory: %@\n", home ?: @"<unknown>"];
    BOOL liveLike = home && ([home rangeOfString:@"LiveContainer"].location != NSNotFound);
    [out appendFormat:@"LiveContainer-like path: %@\n", liveLike ? @"YES" : @"NO"];
    return out;
}

// ============================================================================
// Attempts section from snapshot
// ============================================================================

static NSString *gkAttemptsSectionFromSnapshot(NSArray<GKAttemptSnapshot *> *snapshot) {
    if (snapshot.count == 0) return @"<no attempts recorded>\n";
    NSMutableString *out = [NSMutableString string];
    for (GKAttemptSnapshot *rec in snapshot) {
        [out appendFormat:@"--- Attempt %ld ---\n", (long)rec.attemptID];
        [out appendFormat:@"Start monotonic: %llu\n", (unsigned long long)rec.startMono];
        if (rec.completionCaptured) {
            BOOL valid = NO;
            double elapsed = gkMonoToSecondsChecked(rec.startMono, rec.completionMono, &valid);
            [out appendString:@"Completion captured: YES\n"];
            [out appendFormat:@"Completion monotonic: %llu\n", (unsigned long long)rec.completionMono];
            if (valid) {
                [out appendFormat:@"Elapsed (monotonic): %.3f s\n", elapsed];
            } else {
                [out appendString:@"Elapsed: INVALID (completion monotonic before start)\n"];
            }
            [out appendFormat:@"Error domain: %@\n", rec.errorDomain ?: @"<nil>"];
            [out appendFormat:@"Error code: %ld\n", (long)rec.errorCode];
            [out appendFormat:@"Error classification: %@\n", rec.errorClassification ?: @"<unclassified>"];
            [out appendFormat:@"userInfo keys status: %@\n", rec.userInfoKeysStatus ?: @"UNAVAILABLE"];
            if (rec.userInfoKeys) {
                [out appendFormat:@"userInfo safe keys: %@\n", rec.userInfoKeys];
            }
            [out appendFormat:@"Underlying status: %@\n", rec.underlyingStatus ?: @"UNAVAILABLE"];
            if ([rec.underlyingStatus isEqualToString:@"PRESENT"]) {
                [out appendFormat:@"Underlying domain: %@\n", rec.underlyingDomain ?: @"<nil>"];
                [out appendFormat:@"Underlying code: %ld\n", (long)rec.underlyingCode];
            }
            [out appendFormat:@"Completion on main thread: %@\n", rec.completionMainThread ?: @"UNAVAILABLE"];
        } else {
            [out appendString:@"Completion captured: NO\n"];
            [out appendString:@"Elapsed: UNAVAILABLE (completion not captured)\n"];
        }
        [out appendFormat:@"Start had provider: %@\n", rec.startHadProvider ? @"YES" : @"NO"];
        [out appendFormat:@"Start ephemeral: %@\n", rec.startEphemeral ? @"YES" : @"NO"];
        [out appendFormat:@"Security check observed: %@\n", rec.securityCheckObserved ? @"YES" : @"NO"];
        if (rec.securityCheckObserved) {
            [out appendFormat:@"Security check result: %@\n", rec.securityCheckResult ?: @"<unknown>"];
            [out appendFormat:@"Security check monotonic: %llu\n", (unsigned long long)rec.securityCheckMono];
        }
        [out appendString:@"\n"];
    }
    return out;
}

// ============================================================================
// Report builder — one lock acquisition, immutable snapshot
// ============================================================================

static NSString *gkBuildReport(void) {
    [gLock lock];
    GKReportSnapshot *snap = gkSnapshotLocked();
    [gLock unlock];

    NSMutableString *out = [NSMutableString string];
    [out appendString:@"=== GKBypass V5.5.4 Report ===\n"];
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
    GKReceiptStatus receiptSt = gkGetReceiptStatus();
    [out appendFormat:@"%@\n", gkReceiptReportFromStatus(receiptSt)];

    [out appendString:@"--- 5. Runtime Class Availability ---\n"];
    [out appendFormat:@"%@\n", gkClassAvailability()];

    [out appendString:@"--- 6. Lifecycle Monitoring ---\n"];
    if (snap.lifecycle.count == 0) [out appendString:@"<no lifecycle events recorded>\n"];
    else for (NSString *e in snap.lifecycle) [out appendFormat:@"%@\n", e];
    [out appendFormat:@"Lifecycle retained: %lu\n", (unsigned long)snap.lifecycle.count];
    [out appendFormat:@"Lifecycle total recorded: %lu\n", (unsigned long)snap.totalLifecycleRecorded];
    [out appendFormat:@"Lifecycle discarded: %lu\n\n",
     (unsigned long)gkDiscardedCount(snap.totalLifecycleRecorded, snap.lifecycle.count)];

    [out appendString:@"--- 7. Presentation Environment (current) ---\n"];
    [out appendFormat:@"%@\n", gkPresentationSnapshot()];

    [out appendString:@"--- 8. Authentication API Availability ---\n"];
    [out appendFormat:@"%@\n", gkAuthAPIAvailability()];

    [out appendString:@"--- 9. Signing and Capability Metadata ---\n"];
    [out appendFormat:@"%@\n", gkProvisioningProfileReport()];

    [out appendString:@"--- 10. Authentication Attempts ---\n"];
    [out appendFormat:@"%@\n", gkAttemptsSectionFromSnapshot(snap.attempts)];
    [out appendFormat:@"Attempts retained: %lu\n", (unsigned long)snap.attempts.count];
    [out appendFormat:@"Attempts total recorded: %lu\n", (unsigned long)snap.totalAttemptsRecorded];
    [out appendFormat:@"Attempts discarded: %lu\n\n",
     (unsigned long)gkDiscardedCount(snap.totalAttemptsRecorded, snap.attempts.count)];

    [out appendString:@"--- 11. Security Check Investigation ---\n"];
    BOOL clsPresent = (NSClassFromString(@"IOSSecurityChecksProvider") != nil);
    [out appendFormat:@"Security check class available: %@\n", clsPresent ? @"YES" : @"NO"];
    if (!clsPresent) {
        [out appendString:@"Runtime lookup: class NOT FOUND at runtime.\n"];
        [out appendString:@"Interpretation: NSClassFromString returned nil.\n"];
        [out appendString:@"This does not prove the check is absent from the binary,\n"];
        [out appendString:@"does not prove it is not invoked via another path,\n"];
        [out appendString:@"and does not close the security check hypothesis.\n"];
        [out appendString:@"Hypothesis status: INCONCLUSIVE.\n"];
    } else {
        [out appendFormat:@"Genuine security check result: %@\n", snap.securityCheckResult];
        [out appendFormat:@"Observed flag: %@\n", snap.securityCheckObserved ? @"YES" : @"NO"];
        [out appendFormat:@"Observation monotonic: %llu\n", (unsigned long long)snap.securityCheckMono];
        [out appendString:@"Relationship to login failure: INCONCLUSIVE.\n"];
    }
    [out appendFormat:@"Current attempt ID: %ld\n\n", (long)snap.currentAttemptID];

    [out appendString:@"--- 12. Timestamped Test Events ---\n"];
    if (snap.events.count == 0) [out appendString:@"<no events recorded>\n"];
    else for (NSString *e in snap.events) [out appendFormat:@"%@\n", e];
    [out appendFormat:@"Events retained: %lu\n", (unsigned long)snap.events.count];
    [out appendFormat:@"Events total recorded: %lu\n", (unsigned long)snap.totalEventsRecorded];
    [out appendFormat:@"Events discarded: %lu\n\n",
     (unsigned long)gkDiscardedCount(snap.totalEventsRecorded, snap.events.count)];

    [out appendString:@"--- 13. Diagnostic Limitations ---\n"];
    [out appendString:@"- The report is generated from a single gLock acquisition. Events\n"];
    [out appendString:@"  occurring after the snapshot are not included.\n"];
    [out appendString:@"- Attempt records are copied into immutable GKAttemptSnapshot\n"];
    [out appendString:@"  values before the lock is released. Subsequent mutation of\n"];
    [out appendString:@"  the live GKAttemptRecord cannot affect this report.\n"];
    [out appendString:@"- The events and lifecycle arrays are immutable copies whose\n"];
    [out appendString:@"  elements are immutable NSString values.\n"];
    [out appendString:@"- gLock-protected state is documented per variable. Main-thread-\n"];
    [out appendString:@"  only state is documented per variable. No claim is made that\n"];
    [out appendString:@"  all state is synchronized; only the documented groups are.\n"];
    [out appendString:@"- error.userInfo is inspected for the presence of five predefined\n"];
    [out appendString:@"  keys. The values of those keys are not read. Other keys are not\n"];
    [out appendString:@"  enumerated. Structured properties of error (domain, code) are\n"];
    [out appendString:@"  read as documented.\n"];
    [out appendString:@"- Error classification uses predefined system categories.\n"];
    [out appendString:@"  Unrestricted localized descriptions are not captured.\n"];
    [out appendString:@"- UNAVAILABLE means the value could not be determined. It is\n"];
    [out appendString:@"  not a negative result. NO means a confirmed negative observation.\n"];
    [out appendString:@"- Receipt file size is reported as UNAVAILABLE when the file is\n"];
    [out appendString:@"  absent; absence is reported separately as file exists: NO.\n"];
    [out appendString:@"- Profile-declared entitlements are not effective runtime\n"];
    [out appendString:@"  entitlements; effective runtime entitlements are UNAVAILABLE.\n"];
    [out appendString:@"- Auth completion NOT CAPTURED does not prove no error occurred.\n"];
    [out appendString:@"- 'ASWebAuth_CANCELED_LOGIN' (code 1) indicates cancellation but\n"];
    [out appendString:@"  does not independently establish who cancelled or why.\n"];
    [out appendString:@"- Server-side rejection cannot be directly observed.\n"];
    [out appendString:@"- Runtime class lookup failure does not prove a class is absent\n"];
    [out appendString:@"  from the binary.\n"];
    [out appendString:@"- Security check relationship to login failure: INCONCLUSIVE.\n"];
    [out appendString:@"- No simulated or mock results are present in this report.\n"];
    [out appendString:@"- No authentication URLs, credentials, cookies, tokens,\n"];
    [out appendString:@"  callback payloads or private session information are collected.\n"];
    [out appendString:@"- Elapsed durations use mach_absolute_time (monotonic). Invalid\n"];
    [out appendString:@"  measurements are reported as INVALID.\n"];
    [out appendString:@"- Timer operates while the app is foreground-active. It is not\n"];
    [out appendString:@"  paused on background; the sampling body checks gCollectionActive.\n"];
    [out appendString:@"- Overlay is single-window; it is invalidated on scene disconnect\n"];
    [out appendString:@"  and recreated in the currently active scene on next foreground.\n\n"];

    [out appendString:@"--- 14. Summary ---\n"];
    [out appendFormat:@"Events retained: %lu\n", (unsigned long)snap.events.count];
    [out appendFormat:@"Events total recorded: %lu\n", (unsigned long)snap.totalEventsRecorded];
    [out appendFormat:@"Events discarded: %lu\n",
     (unsigned long)gkDiscardedCount(snap.totalEventsRecorded, snap.events.count)];
    [out appendFormat:@"Attempts retained: %lu\n", (unsigned long)snap.attempts.count];
    [out appendFormat:@"Attempts total recorded: %lu\n", (unsigned long)snap.totalAttemptsRecorded];
    [out appendFormat:@"Attempts discarded: %lu\n",
     (unsigned long)gkDiscardedCount(snap.totalAttemptsRecorded, snap.attempts.count)];
    [out appendFormat:@"Lifecycle retained: %lu\n", (unsigned long)snap.lifecycle.count];
    [out appendFormat:@"Lifecycle total recorded: %lu\n", (unsigned long)snap.totalLifecycleRecorded];
    [out appendFormat:@"Lifecycle discarded: %lu\n",
     (unsigned long)gkDiscardedCount(snap.totalLifecycleRecorded, snap.lifecycle.count)];
    [out appendFormat:@"Receipt file exists: %@\n",
     receiptSt.fileExists ? @"YES" : (receiptSt.urlAvailable && receiptSt.pathAvailable ? @"NO" : @"UNAVAILABLE")];
    [out appendFormat:@"ASWebAuthenticationSession class present: %@\n",
     NSClassFromString(@"ASWebAuthenticationSession") ? @"YES" : @"NO"];
    [out appendFormat:@"Security check class present: %@\n",
     NSClassFromString(@"IOSSecurityChecksProvider") ? @"YES" : @"NO"];
    [out appendString:@"\n=== End of Report ===\n"];
    return out;
}

// ============================================================================
// Overlay window
// ============================================================================

@interface GKPassThroughWindow : UIWindow
@end

@implementation GKPassThroughWindow
- (BOOL)canBecomeKeyWindow { return NO; }
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self.rootViewController.view) return nil;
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

static UIWindowScene *gkFindActiveScene(void) {
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]] &&
            s.activationState == UISceneActivationStateForegroundActive) {
            return (UIWindowScene *)s;
        }
    }
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]]) return (UIWindowScene *)s;
    }
    return nil;
}

static void gkOverlayWindowCleanup(void) {
    if (gOverlayWindow) {
        [gOverlayWindow setHidden:YES];
        gOverlayWindow = nil;
    }
    gOverlayButton = nil;
    gOverlayCreated = NO;
}

static void gkCreateOverlayIfNeededOnMain(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ gkCreateOverlayIfNeededOnMain(); });
        return;
    }
    if (gOverlayCreated && !gOverlayNeedsRecreate) return;
    if (gOverlayNeedsRecreate) {
        gkOverlayWindowCleanup();
    }
    UIWindowScene *scene = gkFindActiveScene();
    if (!scene) return;

    gOverlayWindow = [[GKPassThroughWindow alloc] initWithWindowScene:scene];
    gOverlayWindow.windowLevel = UIWindowLevelAlert;
    gOverlayWindow.backgroundColor = [UIColor clearColor];
    gOverlayWindow.userInteractionEnabled = YES;
    gOverlayWindow.tag = GK_DIAG_WINDOW_TAG;

    GKOverlayViewController *vc = [[GKOverlayViewController alloc] init];
    gOverlayWindow.rootViewController = vc;

    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    [btn setTitle:@"GK" forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    btn.backgroundColor = [UIColor colorWithRed:0.2 green:0.4 blue:0.8 alpha:0.8];
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:11];
    btn.layer.cornerRadius = 18;
    btn.layer.borderWidth = 1;
    btn.layer.borderColor = [UIColor whiteColor].CGColor;
    [btn addTarget:vc action:@selector(gkCopyReport) forControlEvents:UIControlEventTouchUpInside];

    [vc.view addSubview:btn];
    [NSLayoutConstraint activateConstraints:@[
        [btn.widthAnchor constraintEqualToConstant:36],
        [btn.heightAnchor constraintEqualToConstant:36],
        [btn.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor constant:-8],
        [btn.topAnchor constraintEqualToAnchor:vc.view.safeAreaLayoutGuide.topAnchor constant:8],
    ]];

    gOverlayButton = btn;
    gOverlayWindow.hidden = NO;
    gOverlayCreated = YES;
    gOverlayNeedsRecreate = NO;
    gkAddEvent(@"UI", @"Diagnostic overlay created (canBecomeKey=NO, pass-through, tagged)");
}

static void gkInvalidateOverlay(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ gkInvalidateOverlay(); });
        return;
    }
    if (!gOverlayCreated && !gOverlayWindow) {
        gOverlayNeedsRecreate = YES;
        return;
    }
    gkOverlayWindowCleanup();
    gOverlayNeedsRecreate = YES;
    gkAddEvent(@"UI", @"Diagnostic overlay invalidated; will recreate on next foreground");
}

@interface GKOverlayViewController (Actions)
- (void)gkCopyReport;
@end
@implementation GKOverlayViewController (Actions)
- (void)gkCopyReport {
    NSString *report = gkBuildReport();
    [UIPasteboard generalPasteboard].string = report;
    UIButton *btn = gOverlayButton;
    if (btn) {
        [btn setTitle:@"✓" forState:UIControlStateNormal];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [btn setTitle:@"GK" forState:UIControlStateNormal];
        });
    }
}
@end

static void gkStartSamplingTimer(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ gkStartSamplingTimer(); });
        return;
    }
    if (gSamplingTimer) return;
    gSamplingTimer = [NSTimer scheduledTimerWithTimeInterval:GK_SAMPLE_INTERVAL
                                                      repeats:YES
                                                        block:^(NSTimer *timer) {
        if (!gCollectionActive) return;
        NSString *snap = gkPresentationSnapshot();
        if (!gLastSnapshotHash || ![gLastSnapshotHash isEqualToString:snap]) {
            gLastSnapshotHash = [snap copy];
            gkAddEvent(@"SNAP", [NSString stringWithFormat:@"Presentation changed:\n%@", snap]);
        }
        if (gOverlayNeedsRecreate || !gOverlayCreated) {
            gkCreateOverlayIfNeededOnMain();
        }
    }];
}

static void gkStopSamplingTimer(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ gkStopSamplingTimer(); });
        return;
    }
    if (gSamplingTimer) {
        [gSamplingTimer invalidate];
        gSamplingTimer = nil;
    }
}

// ============================================================================
// Hooks
// ============================================================================

%hook ASWebAuthenticationSession

- (instancetype)initWithURL:(NSURL *)URL callbackURLScheme:(NSString *)callbackURLScheme completionHandler:(ASWebAuthenticationSessionCompletionHandler)completionHandler {
    ASWebAuthenticationSessionCompletionHandler wrapped = ^(NSURL * _Nullable callbackURL, NSError * _Nullable error) {
        BOOL onMain = [NSThread isMainThread];
        uint64_t completionMono = gkMonoNow();

        [gLock lock];
        GKAttemptRecord *rec = nil;
        for (GKAttemptRecord *r in gAttempts) {
            if (r.attemptID == gCurrentAttemptID) { rec = r; break; }
        }
        NSInteger capturedID = rec ? rec.attemptID : -1;
        NSString *capturedClass = nil;
        if (rec) {
            rec.completionCaptured = YES;
            rec.completionMono = completionMono;
            rec.completionMainThread = onMain ? @"YES" : @"NO";
            if (error) {
                gkExtractErrorMetadataLocked(rec, error);
                capturedClass = rec.errorClassification;
            } else {
                rec.errorDomain = nil;
                rec.errorCode = 0;
                rec.errorClassification = @"NO_ERROR";
                rec.userInfoKeysStatus = @"NOT APPLICABLE (no error)";
                rec.underlyingStatus = @"NOT APPLICABLE (no error)";
                capturedClass = @"NO_ERROR";
            }
        }
        [gLock unlock];

        if (rec) {
            gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Attempt %ld completion class=%@ onMain=%d",
                                 (long)capturedID, capturedClass ?: @"?", onMain]);
        } else {
            gkAddEvent(@"AUTH", @"Completion fired with no matching attempt record");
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
        uint64_t completionMono = gkMonoNow();

        [gLock lock];
        GKAttemptRecord *rec = nil;
        for (GKAttemptRecord *r in gAttempts) {
            if (r.attemptID == gCurrentAttemptID) { rec = r; break; }
        }
        NSInteger capturedID = rec ? rec.attemptID : -1;
        NSString *capturedClass = nil;
        if (rec) {
            rec.completionCaptured = YES;
            rec.completionMono = completionMono;
            rec.completionMainThread = onMain ? @"YES" : @"NO";
            if (error) {
                gkExtractErrorMetadataLocked(rec, error);
                capturedClass = rec.errorClassification;
            } else {
                rec.errorDomain = nil;
                rec.errorCode = 0;
                rec.errorClassification = @"NO_ERROR";
                rec.userInfoKeysStatus = @"NOT APPLICABLE (no error)";
                rec.underlyingStatus = @"NOT APPLICABLE (no error)";
                capturedClass = @"NO_ERROR";
            }
        }
        [gLock unlock];

        if (rec) {
            gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Attempt %ld completion class=%@ onMain=%d",
                                 (long)capturedID, capturedClass ?: @"?", onMain]);
        } else {
            gkAddEvent(@"AUTH", @"Completion fired with no matching attempt record");
        }
        if (completionHandler) completionHandler(callbackURL, error);
    };
    id result = %orig(URL, callback, wrapped);
    gkAddEvent(@"AUTH", @"ASWebAuthenticationSession init (callback object)");
    return result;
}

- (BOOL)start {
    uint64_t startMono = gkMonoNow();

    [gLock lock];
    gCurrentAttemptID++;
    NSInteger thisAttempt = gCurrentAttemptID;

    GKAttemptRecord *rec = [[GKAttemptRecord alloc] init];
    rec.attemptID = thisAttempt;
    rec.startMono = startMono;
    if (!gAttempts) gAttempts = [NSMutableArray array];
    [gAttempts addObject:rec];
    gTotalAttemptsRecorded++;
    if (gAttempts.count > GK_MAX_ATTEMPTS) [gAttempts removeObjectAtIndex:0];

    if (gSecurityCheckObservedGlobal) {
        rec.securityCheckObserved = YES;
        rec.securityCheckResult = [gSecurityCheckResultGlobal copy];
        rec.securityCheckMono = gSecurityCheckMonoGlobal;
    }
    [gLock unlock];

    ASWebAuthenticationSession *session = self;
    BOOL hasProvider = (session.presentationContextProvider != nil);
    BOOL ephemeral = session.prefersEphemeralWebBrowserSession;

    [gLock lock];
    rec.startHadProvider = hasProvider;
    rec.startEphemeral = ephemeral;
    [gLock unlock];

    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Attempt %ld start CALLED provider=%d ephemeral=%d",
                         (long)thisAttempt, hasProvider, ephemeral]);
    BOOL result = %orig;
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Attempt %ld start RETURNED %@",
                         (long)thisAttempt, result ? @"YES" : @"NO"]);
    return result;
}

- (void)cancel {
    gkAddEvent(@"AUTH", [NSString stringWithFormat:@"Attempt %ld cancel CALLED", (long)gCurrentAttemptID]);
    %orig;
}

%end

%hook IOSSecurityChecksProvider

- (BOOL)passesSecurityChecks {
    gkAddEvent(@"SEC", @"passesSecurityChecks CALLED");
    BOOL result = %orig;
    uint64_t mono = gkMonoNow();
    [gLock lock];
    gSecurityCheckObservedGlobal = YES;
    gSecurityCheckResultGlobal = result ? @"YES" : @"NO";
    gSecurityCheckMonoGlobal = mono;
    GKAttemptRecord *rec = nil;
    for (GKAttemptRecord *r in gAttempts) {
        if (r.attemptID == gCurrentAttemptID) { rec = r; break; }
    }
    if (rec) {
        rec.securityCheckObserved = YES;
        rec.securityCheckResult = result ? @"YES" : @"NO";
        rec.securityCheckMono = mono;
    }
    [gLock unlock];
    gkAddEvent(@"SEC", [NSString stringWithFormat:@"passesSecurityChecks RETURNED %@", result ? @"YES" : @"NO"]);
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
    gAttempts = [NSMutableArray array];

    gkAddEvent(@"INIT", [NSString stringWithFormat:@"GKBypass V5.5.4 loaded (build %@)", GK_DIAG_BUILD_ID]);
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
        gkCreateOverlayIfNeededOnMain();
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
        gkCreateOverlayIfNeededOnMain();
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
        gkCreateOverlayIfNeededOnMain();
    }];
    [nc addObserverForName:UISceneDidDisconnectNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UISceneDidDisconnectNotification");
        gkAddEvent(@"LIFE", @"UISceneDidDisconnectNotification");
        gkInvalidateOverlay();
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
    [nc addObserverForName:UIApplicationWillTerminateNotification object:nil queue:nil
                usingBlock:^(NSNotification *n) {
        gkAddLifecycleEvent(@"UIApplicationWillTerminateNotification");
        gkAddEvent(@"LIFE", @"UIApplicationWillTerminateNotification");
        gkStopSamplingTimer();
    }];

    for (NSNumber *sec in @[@5, @15, @30, @60]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(sec.doubleValue * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            gkAddEvent(@"RECEIPT", [NSString stringWithFormat:@"Receipt check at %@s:\n%@",
                                    sec, gkReceiptReport()]);
        });
    }

    gkStartSamplingTimer();
}
