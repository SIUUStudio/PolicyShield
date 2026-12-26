#import "PolicyManager.h"
#import "Shared/PSShared.h"

NSString *const PSPolicyDidChangeNotification = @"PSPolicyDidChangeNotification";

static NSArray<NSString *> *PSList(id value) {
    NSArray *parts = nil;
    if ([value isKindOfClass:NSArray.class]) parts = value;
    if ([value isKindOfClass:NSString.class]) {
        NSCharacterSet *separators = [NSCharacterSet characterSetWithCharactersInString:@", ;\n\t"];
        parts = [value componentsSeparatedByCharactersInSet:separators];
    }
    NSMutableArray *clean = [NSMutableArray array];
    NSCharacterSet *dots = [NSCharacterSet characterSetWithCharactersInString:@"."];
    for (id part in parts) {
        if (![part isKindOfClass:NSString.class]) continue;
        NSString *item = [[part lowercaseString] stringByTrimmingCharactersInSet:dots];
        if (item.length) [clean addObject:item];
    }
    return clean;
}

static NSString *PSUserAgent(NSDictionary *values) {
    id preset = values[@"userAgentPreset"];
    if ([preset isEqual:@"safari-mac"]) {
        return @"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
    }
    if ([preset isEqual:@"chrome-ios"]) {
        return @"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.0.0 Mobile/15E148 Safari/604.1";
    }
    id custom = values[@"spoofUserAgent"];
    if ([preset isEqual:@"custom"] && [custom isKindOfClass:NSString.class] &&
        [custom rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location == NSNotFound) {
        return custom;
    }
    return @"";
}

@implementation PSPolicy

static PSPolicy *gCurrent;
static NSObject *gLock;

- (instancetype)initWithValues:(NSDictionary *)values {
    if ((self = [super init])) {
        BOOL (^flag)(NSString *) = ^BOOL(NSString *key) {
            id value = values[key];
            if (![value isKindOfClass:NSNumber.class]) value = PSHDefaults()[key];
            return [value boolValue];
        };
        _enabled = flag(@"enabled");
        _blockJIT = _enabled && flag(@"blockJITForUntrustedDomains");
        _stripTracking = _enabled && flag(@"stripTrackingParameters");
        _blockPunycode = _enabled && flag(@"blockPunycode");
        _interceptNotifications = _enabled && flag(@"interceptNotificationExtensions");
        _blockMailImages = _enabled && flag(@"blockRemoteImagesInMail");
        _clipboardGuard = _enabled && flag(@"clipboardGuard");
        _decoys = _enabled && flag(@"enableDecoyMarkers");
        _httpsOnly = _enabled && flag(@"httpsOnly");
        _webrtcGuard = _enabled && flag(@"webrtcGuard");
        _sinkhole = _enabled && flag(@"domainSinkhole");
        _stripPhotoMetadata = _enabled && flag(@"stripPhotoMetadata");
        _linkPreviewGuard = _enabled && flag(@"linkPreviewGuard");
        _blockExternalPreviews = _enabled && flag(@"blockExternalPreviews");
        _customBlockedDomains = [PSList(values[@"customBlockedDomains"]) copy];
        _shieldExemptApps = [PSList(values[@"shieldExemptApps"]) copy];
        _userAgent = _enabled ? [PSUserAgent(values) copy] : @"";
        // Require a dot: an entry such as "com" would trust every .com site.
        NSArray *domains = PSList(values[@"trustedDomains"] ?: PSHDefaults()[@"trustedDomains"]);
        _trustedDomains = [[domains filteredArrayUsingPredicate:
                            [NSPredicate predicateWithFormat:@"SELF CONTAINS '.'"]] copy];
        _clipboardExemptApps = [PSList(values[@"clipboardExemptApps"]) copy];
    }
    return self;
}

+ (NSDictionary *)loadValues {
    NSDictionary *file = PSHReadPrefs();
    if (!file) { // v1 rules file
        file = PSHReadFile(ROOT_PATH_NS(@"/var/mobile/Library/Preferences/com.policyshield.rules.plist"));
        if (file && [file[@"spoofUserAgent"] isKindOfClass:NSString.class]) {
            NSMutableDictionary *migrated = [file mutableCopy];
            migrated[@"userAgentPreset"] = @"custom";
            file = migrated;
        }
    }
    if (file) return file;
    // Sandbox denied or no file yet: use the mirrored switches, else defaults.
    // Any process can write notify state, so it may only switch on the optional
    // features. Everything that protects by default stays on.
    NSDictionary *flags = PSHReadFlags();
    NSMutableDictionary *safe = [NSMutableDictionary dictionary];
    for (NSString *key in flags) {
        if ([flags[key] boolValue] && ![PSHDefaults()[key] boolValue]) safe[key] = @YES;
    }
    return safe;
}

+ (void)reload {
    @try {
        PSPolicy *fresh = [[PSPolicy alloc] initWithValues:[self loadValues]];
        @synchronized (gLock) { gCurrent = fresh; }
        dispatch_async(dispatch_get_main_queue(), ^{
            [NSNotificationCenter.defaultCenter postNotificationName:PSPolicyDidChangeNotification object:nil];
        });
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] reload failed, keeping previous policy: %@", e);
    }
}

static void PSChanged(CFNotificationCenterRef center, void *observer, CFNotificationName name,
                      const void *object, CFDictionaryRef userInfo) {
    [PSPolicy reload];
}

+ (void)start {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gLock = [NSObject new];
        [self reload];
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL, PSChanged,
                                        CFSTR(PSH_CHANGED), NULL,
                                        CFNotificationSuspensionBehaviorDeliverImmediately);
    });
}

+ (PSPolicy *)current {
    [self start];
    @synchronized (gLock) {
        return gCurrent ?: [[PSPolicy alloc] initWithValues:@{}];
    }
}

- (BOOL)isTrustedHost:(NSString *)host {
    NSString *h = [host.lowercaseString stringByTrimmingCharactersInSet:
                   [NSCharacterSet characterSetWithCharactersInString:@"."]];
    if (!h.length) return NO;
    for (NSString *domain in self.trustedDomains) {
        if ([h isEqualToString:domain] || [h hasSuffix:[@"." stringByAppendingString:domain]]) return YES;
    }
    return NO;
}

- (BOOL)isUntrustedWebURL:(NSURL *)url {
    NSString *scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return NO;
    return ![self isTrustedHost:url.host];
}

- (BOOL)isPunycodeHost:(NSString *)host {
    for (NSString *label in [host.lowercaseString componentsSeparatedByString:@"."]) {
        if ([label hasPrefix:@"xn--"]) return YES;
    }
    // Some NSURL versions hand back the Unicode form.
    return host && ![host canBeConvertedToEncoding:NSASCIIStringEncoding];
}

- (NSURL *)cleanedURL:(NSURL *)url {
    NSString *scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return url;
    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:YES];
    NSString *query = components.percentEncodedQuery;
    if (!query.length) return url;

    NSSet *exact = [NSSet setWithArray:@[@"fbclid", @"gclid", @"dclid", @"gbraid", @"wbraid", @"msclkid",
                                         @"mc_cid", @"mc_eid", @"igshid", @"yclid", @"twclid", @"ttclid"]];
    // "ref" is functional on many sites, so trusted domains keep it.
    BOOL stripRef = ![self isTrustedHost:url.host];
    NSMutableArray *kept = [NSMutableArray array];
    NSArray *pairs = [query componentsSeparatedByString:@"&"];
    for (NSString *pair in pairs) {
        NSString *name = [pair componentsSeparatedByString:@"="].firstObject.lowercaseString;
        if ([name hasPrefix:@"utm_"] || [exact containsObject:name] ||
            (stripRef && [name isEqualToString:@"ref"])) continue;
        [kept addObject:pair];
    }
    if (kept.count == pairs.count) return url;
    components.percentEncodedQuery = kept.count ? [kept componentsJoinedByString:@"&"] : nil;
    return components.URL ?: url;
}

@end
