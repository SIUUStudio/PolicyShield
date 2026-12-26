#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#import <substrate.h>
#import <netdb.h>
#import "PolicyManager.h"
#import "Shared/PSShared.h"
#import "EventLogger.h"
#import "Blocklist.h"

static BOOL PSExempt(PSPolicy *policy) {
    NSString *bundle = NSBundle.mainBundle.bundleIdentifier.lowercaseString;
    return bundle && [policy.shieldExemptApps containsObject:bundle];
}

static BOOL PSShouldSink(NSString *host, NSString *layer) {
    PSPolicy *policy = PSPolicy.current;
    if (!policy.sinkhole || PSExempt(policy) || ![PSBlocklist isBlockedHost:host]) return NO;
    [PSEventLog recordRule:layer domain:host detail:host];
    return YES;
}

#pragma mark - BSD resolver

// Covers code that calls getaddrinfo itself. NSURLSession and WebKit resolve
// through other paths, handled below.
static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);

static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                            struct addrinfo **result) {
    static __thread bool busy; // policy and list loading must never recurse into us
    if (!node || busy || (hints && (hints->ai_flags & AI_NUMERICHOST))) {
        return orig_getaddrinfo(node, service, hints, result);
    }
    busy = true;
    BOOL blocked = NO;
    @autoreleasepool {
        @try {
            NSString *host = [NSString stringWithUTF8String:node];
            blocked = host && PSShouldSink(host, @"DNS blocked");
        } @catch (NSException *e) {
            NSLog(@"[PolicyShield] DNS check skipped: %@", e);
        }
    }
    busy = false;
    if (!blocked) return orig_getaddrinfo(node, service, hints, result);
    if (result) *result = NULL;
    return EAI_NONAME;
}

#pragma mark - NSURLSession

// resume lives on private task classes, so find them from a throwaway task.
static void PSHookTaskResume(void) {
    NSURLSession *session = [NSURLSession sessionWithConfiguration:NSURLSessionConfiguration.ephemeralSessionConfiguration];
    NSURLSessionTask *probe = [session dataTaskWithURL:[NSURL URLWithString:@"https://probe.invalid/"]];
    SEL resume = @selector(resume);
    for (Class cls = object_getClass(probe); cls && cls != NSObject.class; cls = class_getSuperclass(cls)) {
        unsigned int count = 0;
        Method *methods = class_copyMethodList(cls, &count);
        BOOL declares = NO;
        for (unsigned int i = 0; i < count; i++) declares |= sel_isEqual(method_getName(methods[i]), resume);
        free(methods);
        if (!declares) continue;

        __block IMP orig = NULL;
        IMP hook = imp_implementationWithBlock(^(NSURLSessionTask *task) {
            @try {
                NSURL *url = task.currentRequest.URL ?: task.originalRequest.URL;
                // A cancelled task still reports to its delegate or completion handler.
                if (url.host && task.state == NSURLSessionTaskStateSuspended &&
                    PSShouldSink(url.host, @"Request blocked")) [task cancel];
            } @catch (NSException *e) {
                NSLog(@"[PolicyShield] request check skipped: %@", e);
            }
            ((void (*)(id, SEL))orig)(task, resume);
        });
        MSHookMessageEx(cls, resume, hook, &orig);
    }
    [probe cancel];
    [session invalidateAndCancel];
}

#pragma mark - WebKit content rules

static NSHashTable<WKUserContentController *> *PSWebControllers; // main thread only
static WKContentRuleList *PSSinkRules;
static NSString *PSSinkIdentifier; // the list that is loaded or being built

static NSString *const PSSinkPrefix = @"com.policyshield.sinkhole.";

static void PSApplySinkRules(void) {
    PSPolicy *policy = PSPolicy.current;
    BOOL active = policy.sinkhole && !PSExempt(policy);
    for (WKUserContentController *controller in PSWebControllers) {
        if (!PSSinkRules) continue;
        [controller removeContentRuleList:PSSinkRules];
        if (active) [controller addContentRuleList:PSSinkRules];
    }
}

static void PSInstallRules(WKContentRuleList *list) {
    for (WKUserContentController *controller in PSWebControllers) {
        if (PSSinkRules) [controller removeContentRuleList:PSSinkRules];
    }
    PSSinkRules = list;
    PSApplySinkRules();
}

// Changes whenever the downloaded list or a relevant setting changes.
static NSString *PSRulesIdentifier(PSPolicy *policy) {
    NSDictionary *info = [NSFileManager.defaultManager attributesOfItemAtPath:PSHWebBlocklistPath() error:NULL];
    NSString *key = [NSString stringWithFormat:@"%llu|%.0f|%d|%@|%@", [info fileSize],
                     [info fileModificationDate].timeIntervalSince1970, policy.blockExternalPreviews,
                     [policy.customBlockedDomains componentsJoinedByString:@","],
                     [policy.trustedDomains componentsJoinedByString:@","]];
    uint64_t hash = 1469598103934665603ULL;
    for (const char *c = key.UTF8String; c && *c; c++) hash = (hash ^ (uint8_t)*c) * 1099511628211ULL;
    return [PSSinkPrefix stringByAppendingFormat:@"%016llx", hash];
}

static NSDictionary *PSRule(NSString *domain, NSString *action) {
    NSString *escaped = [domain stringByReplacingOccurrencesOfString:@"." withString:@"\\."];
    return @{@"trigger": @{@"url-filter": [NSString stringWithFormat:@"^[^:]+://+([^:/]+\\.)?%@[:/]", escaped]},
             @"action": @{@"type": action}};
}

static void PSRemoveStaleRules(NSString *keep) {
    [WKContentRuleListStore.defaultStore getAvailableContentRuleListIdentifiers:^(NSArray<NSString *> *all) {
        for (NSString *identifier in all) {
            if (![identifier hasPrefix:PSSinkPrefix] || [identifier isEqualToString:keep]) continue;
            [WKContentRuleListStore.defaultStore removeContentRuleListForIdentifier:identifier
                                                                  completionHandler:^(NSError *error) {}];
        }
    }];
}

static void PSSyncSinkRules(void) {
    PSPolicy *policy = PSPolicy.current;
    if (!PSWebControllers.anyObject) return;
    if (!policy.sinkhole || PSExempt(policy)) { PSApplySinkRules(); return; }
    NSString *identifier = PSRulesIdentifier(policy);
    if ([identifier isEqualToString:PSSinkIdentifier]) { PSApplySinkRules(); return; }
    PSSinkIdentifier = identifier;

    WKContentRuleListStore *store = WKContentRuleListStore.defaultStore;
    [store lookUpContentRuleListForIdentifier:identifier completionHandler:^(WKContentRuleList *cached, NSError *missing) {
        if (cached) { PSInstallRules(cached); return; }
        NSArray *trusted = policy.trustedDomains;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            NSMutableArray *rules = [NSMutableArray array];
            for (NSString *domain in [PSBlocklist webRuleDomains]) [rules addObject:PSRule(domain, @"block")];
            for (NSString *item in trusted) { // must follow the block rules
                NSString *domain = PSHValidDomain(item);
                if (domain) [rules addObject:PSRule(domain, @"ignore-previous-rules")];
            }
            NSData *data = [NSJSONSerialization dataWithJSONObject:rules options:0 error:NULL];
            NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            dispatch_async(dispatch_get_main_queue(), ^{
                [store compileContentRuleListForIdentifier:identifier encodedContentRuleList:json
                                         completionHandler:^(WKContentRuleList *list, NSError *error) {
                    if (!list) { NSLog(@"[PolicyShield] sinkhole rules failed: %@", error); return; }
                    if (![identifier isEqualToString:PSSinkIdentifier]) return; // superseded
                    PSInstallRules(list);
                    PSRemoveStaleRules(identifier);
                }];
            });
        });
    }];
}

%hook WKWebView
- (instancetype)initWithFrame:(CGRect)frame configuration:(WKWebViewConfiguration *)configuration {
    WKWebView *view = %orig;
    @try {
        if (view && NSThread.isMainThread) {
            WKUserContentController *controller = view.configuration.userContentController;
            [PSWebControllers addObject:controller];
            PSSyncSinkRules();
        }
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] sinkhole rules skipped: %@", e);
    }
    return view;
}
%end

%ctor {
    @autoreleasepool {
        if (!PSHIsThirdPartyApp() && !PSHIsBundle(@"com.apple.mobilesafari")) return;
        [PSPolicy start];
        PSWebControllers = [NSHashTable weakObjectsHashTable];
        [NSNotificationCenter.defaultCenter addObserverForName:PSPolicyDidChangeNotification object:nil
                                                         queue:NSOperationQueue.mainQueue
                                                    usingBlock:^(NSNotification *note) { PSSyncSinkRules(); }];
        MSHookFunction((void *)getaddrinfo, (void *)hook_getaddrinfo, (void **)&orig_getaddrinfo);
        dispatch_async(dispatch_get_main_queue(), ^{ PSHookTaskResume(); });
        %init;
    }
}
