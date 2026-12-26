#import <UserNotifications/UserNotifications.h>
#import <substrate.h>
#import "PolicyManager.h"

typedef void (^PSContentHandler)(UNNotificationContent *);

static BOOL PSIsRiskyURL(NSString *text) {
    NSString *lower = text.lowercaseString;
    if ([lower hasPrefix:@"data:"] || [lower hasPrefix:@"file:"]) return YES;
    if (![lower containsString:@"://"]) return NO;
    NSURL *url = [NSURL URLWithString:text];
    NSString *scheme = url.scheme.lowercaseString;
    if ([scheme isEqualToString:@"ftp"] || [scheme isEqualToString:@"http"]) return YES;
    if ([scheme isEqualToString:@"https"]) return ![PSPolicy.current isTrustedHost:url.host];
    return NO; // App deep links are left intact.
}

static NSString *PSScrubString(NSString *text) {
    NSString *trimmed = [text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (PSIsRiskyURL(trimmed)) return @"";

    // Extensions have a tight memory limit: skip text without links and build one detector.
    if (![text containsString:@"://"]) return text;
    static NSDataDetector *detector;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ detector = [NSDataDetector dataDetectorWithTypes:NSTextCheckingTypeLink error:NULL]; });
    NSMutableString *result = [text mutableCopy];
    NSArray<NSTextCheckingResult *> *matches = [detector matchesInString:text options:0
                                                                   range:NSMakeRange(0, text.length)];
    for (NSTextCheckingResult *match in matches.reverseObjectEnumerator) {
        if (PSIsRiskyURL([text substringWithRange:match.range])) [result deleteCharactersInRange:match.range];
    }
    return result;
}

static id PSScrub(id value, NSUInteger depth) {
    if (depth > 8) return @""; // Drop absurdly deep payloads.
    if ([value isKindOfClass:NSString.class]) return PSScrubString(value);
    if ([value isKindOfClass:NSArray.class]) {
        NSMutableArray *out = [NSMutableArray array];
        for (id item in (NSArray *)value) [out addObject:PSScrub(item, depth + 1)];
        return out;
    }
    if ([value isKindOfClass:NSDictionary.class]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        for (id key in (NSDictionary *)value) out[key] = PSScrub(((NSDictionary *)value)[key], depth + 1);
        return out;
    }
    return value;
}

static UNNotificationRequest *PSSanitizeRequest(UNNotificationRequest *request) {
    UNMutableNotificationContent *content = [request.content mutableCopy];
    NSMutableDictionary *info = [NSMutableDictionary dictionary];
    for (id key in content.userInfo) {
        id value = content.userInfo[key];
        // "aps" is Apple's envelope (alert text, flags); leave it untouched.
        info[key] = [key isEqual:@"aps"] ? value : PSScrub(value, 0);
    }
    content.userInfo = info;
    content.attachments = @[];
    return [UNNotificationRequest requestWithIdentifier:request.identifier
                                                content:content
                                                trigger:request.trigger];
}

static UNNotificationContent *PSFilterAttachments(UNNotificationContent *content) {
    NSSet *allowed = [NSSet setWithArray:@[@"public.jpeg", @"public.png", @"com.compuserve.gif",
                                           @"public.heic", @"public.mpeg-4", @"public.mp3",
                                           @"public.mpeg-4-audio", @"com.apple.m4a-audio"]];
    NSMutableArray *kept = [NSMutableArray array];
    for (UNNotificationAttachment *attachment in content.attachments) {
        if ([allowed containsObject:attachment.type]) [kept addObject:attachment];
    }
    if (kept.count == content.attachments.count) return content;
    UNMutableNotificationContent *copy = [content mutableCopy];
    copy.attachments = kept;
    return copy;
}

static void (*orig_didReceive)(id, SEL, UNNotificationRequest *, PSContentHandler);

static void hook_didReceive(id self, SEL _cmd, UNNotificationRequest *request, PSContentHandler handler) {
    UNNotificationRequest *safeRequest = request;
    PSContentHandler safeHandler = handler;
    @try {
        if (!PSPolicy.current.interceptNotifications) {
            orig_didReceive(self, _cmd, request, handler);
            return;
        }
        safeRequest = PSSanitizeRequest(request) ?: request;
        safeHandler = ^(UNNotificationContent *content) {
            UNNotificationContent *filtered = content;
            @try {
                filtered = PSFilterAttachments(content);
            } @catch (NSException *e) {
                NSLog(@"[PolicyShield] attachment filter skipped: %@", e);
            }
            handler(filtered);
        };
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] payload left unchanged: %@", e);
    }
    orig_didReceive(self, _cmd, safeRequest, safeHandler);
}

%ctor {
    @autoreleasepool {
        NSDictionary *extension = NSBundle.mainBundle.infoDictionary[@"NSExtension"];
        if (![extension isKindOfClass:NSDictionary.class]) return;
        if (![extension[@"NSExtensionPointIdentifier"] isEqual:@"com.apple.usernotifications.service"]) return;
        [PSPolicy start];

        // Hook the app's subclass: overrides never pass through the base class.
        NSString *name = extension[@"NSExtensionPrincipalClass"];
        Class cls = [name isKindOfClass:NSString.class] ? NSClassFromString(name) : Nil;
        SEL sel = @selector(didReceiveNotificationRequest:withContentHandler:);
        if (![cls instancesRespondToSelector:sel]) return;
        MSHookMessageEx(cls, sel, (IMP)hook_didReceive, (IMP *)&orig_didReceive);
    }
}
