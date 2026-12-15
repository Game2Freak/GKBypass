#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static void GKLog(NSString *s) { NSLog(@"[GKBypass] %@", s); }

// ---- Fix 1: version number -------------------------------------------------
// Inside LiveContainer the app reads the wrong bundle, so it sees the wrong
// version. We hand back the app's REAL values from its own Info.plist.
static NSDictionary *GKRealInfo(void) {
    static NSDictionary *cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        NSArray *bases = @[@"/var/mobile/Containers/Data/Application",
                           @"/private/var/mobile/Containers/Data/Application"];
        for (NSString *base in bases) {
            for (NSString *sub in [fm contentsOfDirectoryAtPath:base error:nil]) {
                NSString *root = [NSString stringWithFormat:@"%@/%@", base, sub];
                NSArray *kids = [fm contentsOfDirectoryAtPath:root error:nil];
                for (NSString *kid in kids) {
                    NSString *appDir = [NSString stringWithFormat:@"%@/%@", root, kid];
                    BOOL isDir = NO;
                    if (![fm fileExistsAtPath:appDir isDirectory:&isDir] || !isDir) continue;
                    // Look directly, and one level down (guest app folders).
                    NSMutableArray *candidates = [NSMutableArray array];
                    [candidates addObject:[appDir stringByAppendingPathComponent:@"Info.plist"]];
                    for (NSString *inner in [fm contentsOfDirectoryAtPath:appDir error:nil]) {
                        NSString *p = [[NSString stringWithFormat:@"%@/%@", appDir, inner]
                                        stringByAppendingPathComponent:@"Info.plist"];
                        [candidates addObject:p];
                    }
                    for (NSString *p in candidates) {
                        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
                        if ([d[@"CFBundleIdentifier"] isEqualToString:@"com.greeneking.orderandpay"]) {
                            cached = d;
                            GKLog([NSString stringWithFormat:@"found real Info.plist, version %@",
                                   d[@"CFBundleShortVersionString"]]);
                            return;
                        }
                    }
                }
            }
        }
        GKLog(@"real Info.plist not found - version fix will pass through");
    });
    return cached;
}

static id (*orig_infoKey)(id, SEL, NSString *);
static id new_infoKey(id self, SEL _cmd, NSString *key) {
    if ([key isEqualToString:@"CFBundleShortVersionString"] ||
        [key isEqualToString:@"CFBundleVersion"] ||
        [key isEqualToString:@"CFBundleIdentifier"]) {
        id real = GKRealInfo()[key];
        if (real) return real;
    }
    return orig_infoKey(self, _cmd, key);
}

// ---- Fix 2: the app's own environment check --------------------------------
// Lets the app's "is this device OK" gate pass so the UI opens.
// Does NOT touch login, HTTPS, certificates, pinning or payments.
static BOOL GKPass(id self, SEL _cmd) { return YES; }

static void GKHookGate(void) {
    Class c = objc_getClass("IOSSecurityChecksProvider");
    if (!c) return;
    SEL s = NSSelectorFromString(@"passesSecurityChecks");
    Method m = class_getInstanceMethod(c, s);
    if (!m) m = class_getClassMethod(c, s);
    if (m) {
        method_setImplementation(m, (IMP)GKPass);
        GKLog(@"gate hooked");
    } else {
        GKLog(@"passesSecurityChecks selector not found");
    }
}

%ctor {
    @autoreleasepool {
        GKLog(@"loaded");
        Method m = class_getInstanceMethod([NSBundle class],
                                           @selector(objectForInfoDictionaryKey:));
        if (m) {
            orig_infoKey = (id (*)(id, SEL, NSString *))method_getImplementation(m);
            method_setImplementation(m, (IMP)new_infoKey);
            GKLog(@"version fix on");
        }
        GKHookGate();
        // The class may load after us - retry for a few seconds.
        for (int i = 1; i <= 6; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ GKHookGate(); });
        }
    }
}
