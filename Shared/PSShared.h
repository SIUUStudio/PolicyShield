#import <Foundation/Foundation.h>
// Where jailbreak files live depends on the package being built.
#ifdef PS_ROOTHIDE
#import <roothide.h>
#define PSHRootPath(path) jbroot(path)
#else
#import <rootless.h>
#define PSHRootPath(path) ROOT_PATH_NS(path)
#endif
#import <notify.h>
#import <arpa/inet.h>

// Shared by the tweaks and the Settings bundle.
#define PSH_CHANGED "com.policyshield.prefs/changed"
#define PSH_STATE   "com.policyshield.prefs.flags"
#define PSH_VALID   (1ULL << 63)

static inline NSString *PSHPrefsPath(void) {
    return PSHRootPath(@"/var/mobile/Library/Preferences/com.policyshield.prefs.plist");
}

// Domain lists written by Settings: sorted, lowercase, one domain per line.
static inline NSString *PSHBlocklistPath(void) {
    return PSHRootPath(@"/var/mobile/Library/Preferences/com.policyshield.blocklist.txt");
}
// The ad/tracker subset, small enough to compile into WebKit content rules.
static inline NSString *PSHWebBlocklistPath(void) {
    return PSHRootPath(@"/var/mobile/Library/Preferences/com.policyshield.blocklist.web.txt");
}

// Order defines the bit layout of the notify state word. Append only.
static inline NSArray<NSString *> *PSHFlagKeys(void) {
    return @[@"enabled", @"blockJITForUntrustedDomains", @"stripTrackingParameters",
             @"blockPunycode", @"interceptNotificationExtensions", @"blockRemoteImagesInMail",
             @"clipboardGuard", @"enableDecoyMarkers",
             @"httpsOnly", @"webrtcGuard",
             @"domainSinkhole", @"stripPhotoMetadata", @"linkPreviewGuard", @"blockExternalPreviews"];
}

static inline NSDictionary *PSHDefaults(void) {
    return @{
        @"enabled": @YES,
        @"blockJITForUntrustedDomains": @YES,
        @"stripTrackingParameters": @YES,
        @"blockPunycode": @YES,
        @"interceptNotificationExtensions": @YES,
        @"blockRemoteImagesInMail": @YES,
        @"clipboardGuard": @NO,
        @"enableDecoyMarkers": @NO,
        @"httpsOnly": @YES,
        @"webrtcGuard": @YES,
        @"domainSinkhole": @YES,
        @"stripPhotoMetadata": @YES,
        @"linkPreviewGuard": @YES,
        @"blockExternalPreviews": @NO,
        @"customBlockedDomains": @"",
        @"shieldExemptApps": @"",
        @"trustedDomains": @"apple.com, icloud.com",
        @"userAgentPreset": @"default",
        @"spoofUserAgent": @"",
        @"clipboardExemptApps": @""
    };
}

static inline NSDictionary *PSHReadFile(NSString *path) {
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data.length || data.length > 1024 * 1024) return nil;
    id object = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable
                                                          format:NULL error:NULL];
    if (!object) object = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [object isKindOfClass:NSDictionary.class] ? object : nil;
}

// A v3 file has none of the v4 keys. Derive the preset-dependent ones from its
// switches, so an upgraded Balanced or Paranoid setup keeps its preset.
static inline NSDictionary *PSHReadPrefs(void) {
    NSDictionary *file = PSHReadFile(PSHPrefsPath());
    if (!file || file[@"linkPreviewGuard"] || !file[@"blockJITForUntrustedDomains"]) return file;
    NSMutableDictionary *values = [file mutableCopy];
    values[@"linkPreviewGuard"] = file[@"blockJITForUntrustedDomains"];
    values[@"blockExternalPreviews"] = file[@"clipboardGuard"] ?: @NO;
    return values;
}

// Mirrors the boolean switches into notifyd for processes that cannot read the file.
static inline void PSHPublishFlags(NSDictionary *values) {
    static int token = NOTIFY_TOKEN_INVALID; // kept registered so the state survives
    if (token == NOTIFY_TOKEN_INVALID && notify_register_check(PSH_STATE, &token) != NOTIFY_STATUS_OK) {
        token = NOTIFY_TOKEN_INVALID;
        return;
    }
    uint64_t word = PSH_VALID;
    NSArray *keys = PSHFlagKeys();
    for (NSUInteger i = 0; i < keys.count; i++) {
        id value = values[keys[i]] ?: PSHDefaults()[keys[i]];
        if ([value isKindOfClass:NSNumber.class] && [value boolValue]) word |= (1ULL << i);
    }
    notify_set_state(token, word);
}

static inline NSDictionary *PSHReadFlags(void) {
    static int token = NOTIFY_TOKEN_INVALID;
    if (token == NOTIFY_TOKEN_INVALID && notify_register_check(PSH_STATE, &token) != NOTIFY_STATUS_OK) {
        token = NOTIFY_TOKEN_INVALID;
        return nil;
    }
    uint64_t word = 0;
    if (notify_get_state(token, &word) != NOTIFY_STATUS_OK || !(word & PSH_VALID)) return nil;
    NSMutableDictionary *values = [NSMutableDictionary dictionary];
    NSArray *keys = PSHFlagKeys();
    for (NSUInteger i = 0; i < keys.count; i++) values[keys[i]] = @((word >> i) & 1ULL ? YES : NO);
    return values;
}

#pragma mark - Presets

static inline NSDictionary *PSHPresetValues(NSString *name) {
    BOOL strict = [name isEqualToString:@"strict"], paranoid = [name isEqualToString:@"paranoid"];
    if (!strict && !paranoid && ![name isEqualToString:@"balanced"]) return nil;
    BOOL hard = strict || paranoid;
    return @{
        @"stripTrackingParameters": @YES,
        @"blockPunycode": @YES,
        @"blockRemoteImagesInMail": @YES,
        @"domainSinkhole": @YES,
        @"stripPhotoMetadata": @YES,
        @"linkPreviewGuard": @(hard),
        @"blockExternalPreviews": @(paranoid),
        @"blockJITForUntrustedDomains": @(hard),
        @"interceptNotificationExtensions": @(hard),
        @"httpsOnly": @(hard),
        @"webrtcGuard": @(hard),
        @"clipboardGuard": @(paranoid),
        @"enableDecoyMarkers": @(paranoid),
        @"userAgentPreset": paranoid ? @"chrome-ios" : @"default"
    };
}

// The preset is derived from the switches, so any manual change shows as Custom.
static inline NSString *PSHPresetFor(NSDictionary *values) {
    for (NSString *name in @[@"balanced", @"strict", @"paranoid"]) {
        NSDictionary *preset = PSHPresetValues(name);
        BOOL match = YES;
        for (NSString *key in preset) {
            if (![preset[key] isEqual:values[key] ?: PSHDefaults()[key]]) { match = NO; break; }
        }
        if (match) return name;
    }
    return @"custom";
}

#pragma mark - Domains and events

#define PSHEventFileName @"com.policyshield.events.plist"
#define PSHEventLimit 50

// Lowercased ASCII or Punycode host with at least one dot, else nil.
static inline NSString *PSHValidDomain(id value) {
    if (![value isKindOfClass:NSString.class] || [value length] > 253) return nil;
    NSString *host = [[value lowercaseString] stringByTrimmingCharactersInSet:
                      [NSCharacterSet characterSetWithCharactersInString:@". \n\t"]];
    NSCharacterSet *bad = [[NSCharacterSet characterSetWithCharactersInString:
                            @"abcdefghijklmnopqrstuvwxyz0123456789.-"] invertedSet];
    if (![host containsString:@"."] || [host rangeOfCharacterFromSet:bad].location != NSNotFound) return nil;
    return host;
}

static inline BOOL PSHIsIPHost(NSString *host) {
    struct in_addr v4;
    struct in6_addr v6;
    // inet_aton also accepts disguised forms such as 0x7f000001 or 2130706433.
    return host.length && (inet_aton(host.UTF8String, &v4) == 1 || inet_pton(AF_INET6, host.UTF8String, &v6) == 1);
}

static inline BOOL PSHIsPrivateIP(NSString *host) {
    struct in_addr v4;
    if (inet_aton(host.UTF8String, &v4) == 1) {
        uint32_t a = ntohl(v4.s_addr);
        return (a >> 24) == 10 || (a >> 24) == 127 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8 || (a >> 16) == 0xA9FE;
    }
    NSString *h = host.lowercaseString;
    return [h isEqualToString:@"::1"] || [h hasPrefix:@"fe80:"] || [h hasPrefix:@"fc"] || [h hasPrefix:@"fd"];
}

static inline NSArray<NSString *> *PSHShorteners(void) {
    return @[@"bit.ly", @"tinyurl.com", @"t.co", @"rb.gy", @"goo.gl", @"ow.ly", @"is.gd",
             @"buff.ly", @"cutt.ly", @"shorturl.at", @"tiny.cc", @"rebrand.ly"];
}

static inline BOOL PSHIsShortener(NSString *host) {
    NSString *h = host.lowercaseString;
    if ([h hasPrefix:@"www."]) h = [h substringFromIndex:4];
    return h && [PSHShorteners() containsObject:h];
}

// Why a link deserves a warning, or nil.
static inline NSString *PSHSuspicionFor(NSURL *url) {
    NSString *scheme = url.scheme.lowercaseString, *host = url.host.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return nil;
    if (!host.length) return nil;
    for (NSString *label in [host componentsSeparatedByString:@"."]) {
        if ([label hasPrefix:@"xn--"]) return @"It uses a Punycode name that can imitate another site.";
    }
    if (![host canBeConvertedToEncoding:NSASCIIStringEncoding]) return @"It uses non-Latin characters that can imitate another site.";
    if (PSHIsIPHost(host) && !PSHIsPrivateIP(host)) return @"It points to a bare IP address instead of a named site.";
    if (PSHIsShortener(host)) return @"It is a shortened link that hides the real destination.";
    return nil;
}

#pragma mark - Processes

// Allow list: anything not named here (SpringBoard, launchd, mDNSResponder,
// other daemons, extensions) never gets the v4 hooks.
static inline BOOL PSHIsThirdPartyApp(void) {
    NSString *path = NSBundle.mainBundle.bundlePath;
    return [path containsString:@"/Containers/Bundle/Application/"] && [path hasSuffix:@".app"];
}

static inline BOOL PSHIsBundle(NSString *identifier) {
    return [NSBundle.mainBundle.bundleIdentifier isEqualToString:identifier];
}

static inline NSArray *PSHReadEvents(NSString *path) {
    NSData *data = path ? [NSData dataWithContentsOfFile:path] : nil;
    if (!data.length || data.length > 256 * 1024) return @[];
    id list = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable
                                                        format:NULL error:NULL];
    if (![list isKindOfClass:NSArray.class]) return @[];
    NSMutableArray *valid = [NSMutableArray array];
    for (id event in (NSArray *)list) { // files are app-writable: check every field
        if ([event isKindOfClass:NSDictionary.class] && [event[@"time"] isKindOfClass:NSDate.class] &&
            [event[@"process"] isKindOfClass:NSString.class] && [event[@"rule"] isKindOfClass:NSString.class] &&
            [event[@"domain"] isKindOfClass:NSString.class] && [event[@"detail"] isKindOfClass:NSString.class]) {
            [valid addObject:event];
        }
    }
    return valid;
}
