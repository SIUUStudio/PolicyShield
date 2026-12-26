#import <WebKit/WebKit.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <substrate.h>
#import "PolicyManager.h"
#import "Shared/PSShared.h"
#import "EventLogger.h"
#import "Blocklist.h"

typedef void (^PSPolicyHandler)(WKNavigationActionPolicy, WKWebpagePreferences *);

@interface WKUserContentController (PolicyShield)
- (void)_removeUserScript:(WKUserScript *)script;
@end

@interface WKWebpagePreferences (PolicyShield)
- (void)_setCustomUserAgent:(NSString *)agent;
@end

static NSMutableSet<NSString *> *PSAllowedRisky; // main thread only, per launch

static NSMutableSet<NSString *> *PSAllowedHTTP;                    // approved this launch
static NSMutableDictionary<NSString *, NSDate *> *PSUpgradedHosts;  // main thread only

static BOOL PSIsGET(NSURLRequest *request) {
    return !request.HTTPMethod || [request.HTTPMethod caseInsensitiveCompare:@"GET"] == NSOrderedSame;
}

static NSURLRequest *PSCleanedRequest(NSURLRequest *request) {
    PSPolicy *policy = PSPolicy.current;
    if (!policy.stripTracking || !request.URL || !PSIsGET(request)) return request;
    NSURL *clean = [policy cleanedURL:request.URL];
    if (clean == request.URL) return request;
    NSMutableURLRequest *copy = [request mutableCopy];
    copy.URL = clean;
    return copy;
}

static BOOL PSPresent(WKWebView *view, UIAlertController *alert) {
    UIViewController *presenter = view.window.rootViewController;
    while (presenter.presentedViewController) presenter = presenter.presentedViewController;
    if (!presenter || [presenter isKindOfClass:UIAlertController.class]) return NO;
    [presenter presentViewController:alert animated:YES completion:nil];
    return YES;
}

// Local and single-label hosts rarely offer HTTPS.
static BOOL PSIsLocalHost(NSString *host) {
    if (![host containsString:@"."] || [host hasSuffix:@".local"] || [host containsString:@":"]) return YES;
    if ([host hasPrefix:@"10."] || [host hasPrefix:@"192.168."] || [host hasPrefix:@"127."] ||
        [host hasPrefix:@"169.254."]) {
        return [host rangeOfCharacterFromSet:NSCharacterSet.letterCharacterSet].location == NSNotFound;
    }
    NSArray *parts = [host componentsSeparatedByString:@"."];
    NSInteger second = parts.count == 4 ? [parts[1] integerValue] : 0;
    return [host hasPrefix:@"172."] && parts.count == 4 && second >= 16 && second <= 31;
}

static void PSWarnHTTP(WKWebView *view, NSURL *httpURL) {
    NSString *host = httpURL.host.lowercaseString;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Connection is not secure"
        message:[NSString stringWithFormat:@"%@ did not load over HTTPS. Others on this network could read or change an HTTP page.", host]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak WKWebView *weakView = view;
    [alert addAction:[UIAlertAction actionWithTitle:@"Use HTTP" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *a) {
        [PSAllowedHTTP addObject:host];
        [weakView loadRequest:[NSURLRequest requestWithURL:httpURL]];
    }]];
    PSPresent(view, alert);
}

static void PSHandleLoadFailure(WKWebView *view, NSError *error) {
    if (![error.domain isEqualToString:NSURLErrorDomain] || error.code == NSURLErrorCancelled) return;
    NSURL *url = error.userInfo[NSURLErrorFailingURLErrorKey];
    NSString *host = url.host.lowercaseString;
    if (!host || ![url.scheme isEqualToString:@"https"] || !PSUpgradedHosts[host]) return;
    [PSUpgradedHosts removeObjectForKey:host];
    NSURLComponents *parts = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:YES];
    parts.scheme = @"http";
    if (parts.URL) PSWarnHTTP(view, parts.URL);
}

// Runs in the page. Relay-only ICE hides local and public addresses.
static NSString *PSGuardSource(NSArray<NSString *> *trusted) {
    NSData *json = [NSJSONSerialization dataWithJSONObject:trusted options:0 error:NULL];
    NSString *list = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] ?: @"[]";
    NSString *body = @"(function(t){"
        "var ok=function(h){return t.some(function(d){return h===d||h.endsWith('.'+d)})};"
        "var hs=[location.hostname];var a=location.ancestorOrigins;"
        "for(var i=0;a&&i<a.length;i++){try{hs.push(new URL(a[i]).hostname)}catch(e){}}"
        "hs=hs.filter(Boolean);if(hs.length&&hs.every(ok))return;"
        "var R=window.RTCPeerConnection||window.webkitRTCPeerConnection;"
        "if(R){var fix=function(c){return Object.assign({},c||{},{iceTransportPolicy:'relay'})};"
        "var set=R.prototype.setConfiguration;"
        "if(set)R.prototype.setConfiguration=function(c){return set.call(this,fix(c))};"
        "var P=new Proxy(R,{construct:function(T,x,n){return Reflect.construct(T,[fix(x[0])],n)}});"
        "R.prototype.constructor=P;"
        "['RTCPeerConnection','webkitRTCPeerConnection'].forEach(function(k){if(window[k])"
        "Object.defineProperty(window,k,{value:P,writable:false,configurable:false})})}"
        "if(window.MediaDevices)Object.defineProperty(MediaDevices.prototype,'enumerateDevices',"
        "{value:function(){return Promise.resolve([])},writable:false,configurable:false});"
        "})";
    return [NSString stringWithFormat:@"%@(%@);", body, list];
}

// Keeps the controller's guard script in step with the current policy.
static void PSSyncGuard(WKWebView *view) {
    static char scriptKey;
    WKUserContentController *controller = view.configuration.userContentController;
    WKUserScript *old = objc_getAssociatedObject(controller, &scriptKey);
    PSPolicy *policy = PSPolicy.current;
    NSString *source = policy.webrtcGuard ? PSGuardSource(policy.trustedDomains) : nil;
    BOOL present = old && [controller.userScripts containsObject:old];
    if (present && [old.source isEqualToString:source]) return;
    if (present && [controller respondsToSelector:@selector(_removeUserScript:)]) [controller _removeUserScript:old];
    WKUserScript *script = source ? [[WKUserScript alloc] initWithSource:source
                                        injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                     forMainFrameOnly:NO] : nil;
    if (script) [controller addUserScript:script];
    objc_setAssociatedObject(controller, &scriptKey, script, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL PSWarnRisky(WKWebView *view, NSURLRequest *request, NSString *reason) {
    NSString *host = request.URL.host.lowercaseString;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"\u26A0\uFE0F Suspicious link"
        message:[NSString stringWithFormat:@"%@\n%@", host, reason]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Stay Safe" style:UIAlertActionStyleCancel handler:nil]];
    __weak WKWebView *weakView = view;
    [alert addAction:[UIAlertAction actionWithTitle:@"Visit Anyway" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *a) {
        [PSAllowedRisky addObject:host];
        [weakView loadRequest:request];
    }]];
    return PSPresent(view, alert);
}

static void PSNotifyBlocked(WKWebView *view, NSString *host) {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Blocked by PolicyShield"
        message:[NSString stringWithFormat:@"%@ is on your blocklist. Add it to Trusted Domains to allow it.", host]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
    PSPresent(view, alert);
}

static void PSApplyPreferences(WKNavigationAction *action, WKWebpagePreferences *prefs) {
    if (action.targetFrame && !action.targetFrame.isMainFrame) return;
    PSPolicy *policy = PSPolicy.current;
    if (![policy isUntrustedWebURL:action.request.URL]) return;

    if (policy.blockJIT) {
        // Selector check instead of @available, which needs a runtime some Linux toolchains lack.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
        if ([prefs respondsToSelector:@selector(setLockdownModeEnabled:)]) prefs.lockdownModeEnabled = YES;
#pragma clang diagnostic pop
    }
    if (policy.userAgent.length && [prefs respondsToSelector:@selector(_setCustomUserAgent:)]) {
        [prefs _setCustomUserAgent:policy.userAgent];
    }
}

// Returns YES when it has taken over the navigation (cancelled or reloaded).
static BOOL PSRedirectIfNeeded(WKWebView *view, WKNavigationAction *action,
                               WKWebpagePreferences *prefs, PSPolicyHandler handler) {
    if (!action.targetFrame.isMainFrame) return NO;
    PSPolicy *policy = PSPolicy.current;
    NSURLRequest *request = action.request;
    NSString *host = request.URL.host.lowercaseString;

    if (policy.sinkhole && [PSBlocklist isBlockedHost:host]) {
        handler(WKNavigationActionPolicyCancel, prefs);
        [PSEventLog recordRule:@"Domain blocked" domain:host detail:host];
        PSNotifyBlocked(view, host);
        return YES;
    }
    if ((policy.blockPunycode || policy.linkPreviewGuard) && [policy isUntrustedWebURL:request.URL] &&
        ![PSAllowedRisky containsObject:host]) {
        // The link guard adds IP and shortener warnings to the Punycode check.
        NSString *reason = policy.linkPreviewGuard ? PSHSuspicionFor(request.URL) :
            ([policy isPunycodeHost:host] ? @"It uses a Punycode name that can imitate another site." : nil);
        if (reason) {
            handler(WKNavigationActionPolicyCancel, prefs);
            [PSEventLog recordRule:@"Suspicious link held" domain:host detail:host];
            if (!PSWarnRisky(view, request, reason)) NSLog(@"[PolicyShield] held a suspicious link");
            return YES;
        }
    }
    if (action.navigationType == WKNavigationTypeBackForward || !PSIsGET(request)) return NO;

    NSURLRequest *clean = PSCleanedRequest(request);
    BOOL upgrade = policy.httpsOnly && [request.URL.scheme.lowercaseString isEqualToString:@"http"] &&
        [policy isUntrustedWebURL:request.URL] && host && !PSIsLocalHost(host) && ![PSAllowedHTTP containsObject:host];

    if (upgrade) {
        NSDate *last = PSUpgradedHosts[host];
        // A redirect straight back to HTTP means the site downgrades.
        if (action.navigationType == WKNavigationTypeOther && last && -last.timeIntervalSinceNow < 10) {
            handler(WKNavigationActionPolicyCancel, prefs);
            [PSEventLog recordRule:@"HTTP downgrade blocked" domain:host detail:host];
            PSWarnHTTP(view, clean.URL);
            return YES;
        }
        NSURLComponents *parts = [NSURLComponents componentsWithURL:clean.URL resolvingAgainstBaseURL:YES];
        parts.scheme = @"https";
        if (!parts.URL) return NO;
        NSMutableURLRequest *secure = [clean mutableCopy];
        secure.URL = parts.URL;
        PSUpgradedHosts[host] = [NSDate date];
        [PSEventLog recordRule:@"Upgraded to HTTPS" domain:host detail:host];
        clean = secure;
    } else {
        if (clean == request) return NO;
        // A server that redirects the parameters back would loop. Rewrite a URL once per 5 s.
        static char lastKey, timeKey;
        NSString *target = clean.URL.absoluteString;
        NSDate *when = objc_getAssociatedObject(view, &timeKey);
        if ([target isEqualToString:objc_getAssociatedObject(view, &lastKey)] && -when.timeIntervalSinceNow < 5) return NO;
        objc_setAssociatedObject(view, &lastKey, target, OBJC_ASSOCIATION_COPY_NONATOMIC);
        objc_setAssociatedObject(view, &timeKey, [NSDate date], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [PSEventLog recordRule:@"Tracking removed" domain:host detail:host ?: @""];
    }
    handler(WKNavigationActionPolicyCancel, prefs);
    dispatch_async(dispatch_get_main_queue(), ^{ [view loadRequest:clean]; });
    return YES;
}

static PSPolicyHandler PSWrapHandler(WKWebView *view, WKNavigationAction *action,
                                     WKWebpagePreferences *fallback, PSPolicyHandler handler) {
    return ^(WKNavigationActionPolicy decision, WKWebpagePreferences *chosen) {
        WKWebpagePreferences *effective = chosen ?: fallback;
        @try {
            // Respect an app's own Cancel or Download decision.
            if (decision == WKNavigationActionPolicyAllow) {
                if (PSRedirectIfNeeded(view, action, effective, handler)) return;
                PSSyncGuard(view);
                PSApplyPreferences(action, effective);
            }
        } @catch (NSException *e) {
            NSLog(@"[PolicyShield] navigation policy skipped: %@", e);
        }
        handler(decision, effective);
    };
}

static void PSHookDelegate(id delegate) {
    if (!delegate) return;
    Class cls = object_getClass(delegate);
    static char hookedKey;
    if (objc_getAssociatedObject(cls, &hookedKey)) return;

    SEL modern = @selector(webView:decidePolicyForNavigationAction:preferences:decisionHandler:);
    SEL legacy = @selector(webView:decidePolicyForNavigationAction:decisionHandler:);
    SEL spi = NSSelectorFromString(@"_webView:decidePolicyForNavigationAction:preferences:userInfo:decisionHandler:");

    BOOL hasModern = class_getInstanceMethod(cls, modern) != NULL;
    BOOL hasLegacy = class_getInstanceMethod(cls, legacy) != NULL;
    BOOL hasSPI = class_getInstanceMethod(cls, spi) != NULL;

    // Forwarding proxies answer respondsToSelector without owning the method.
    // Adding our own would shadow the app's logic, so leave them alone.
    if ((!hasModern && [delegate respondsToSelector:modern]) ||
        (!hasLegacy && [delegate respondsToSelector:legacy])) return;

    objc_setAssociatedObject(cls, &hookedKey, @YES, OBJC_ASSOCIATION_RETAIN);

    // Offer HTTP only after an upgraded load fails.
    SEL failed = @selector(webView:didFailProvisionalNavigation:withError:);
    if (class_getInstanceMethod(cls, failed)) {
        __block IMP orig = NULL;
        IMP hook = imp_implementationWithBlock(^(id me, WKWebView *view, WKNavigation *navigation, NSError *error) {
            ((void (*)(id, SEL, id, id, id))orig)(me, failed, view, navigation, error);
            @try { PSHandleLoadFailure(view, error); }
            @catch (NSException *e) { NSLog(@"[PolicyShield] failure check skipped: %@", e); }
        });
        MSHookMessageEx(cls, failed, hook, &orig);
    } else if (![delegate respondsToSelector:failed]) {
        class_addMethod(cls, failed, imp_implementationWithBlock(^(id me, WKWebView *view,
                                                                   WKNavigation *navigation, NSError *error) {
            PSHandleLoadFailure(view, error);
        }), "v@:@@@");
    }

    // WebKit prefers the private userInfo variant when a delegate (e.g. Safari) has it.
    if (hasSPI) {
        __block IMP orig = NULL;
        IMP hook = imp_implementationWithBlock(^(id me, WKWebView *view, WKNavigationAction *action,
                                                 WKWebpagePreferences *prefs, id info, PSPolicyHandler handler) {
            ((void (*)(id, SEL, id, id, id, id, id))orig)(me, spi, view, action, prefs, info,
                                                          PSWrapHandler(view, action, prefs, handler));
        });
        MSHookMessageEx(cls, spi, hook, &orig);
    }

    if (hasModern) {
        __block IMP orig = NULL;
        IMP hook = imp_implementationWithBlock(^(id me, WKWebView *view, WKNavigationAction *action,
                                                 WKWebpagePreferences *prefs, PSPolicyHandler handler) {
            ((void (*)(id, SEL, id, id, id, id))orig)(me, modern, view, action, prefs,
                                                      PSWrapHandler(view, action, prefs, handler));
        });
        MSHookMessageEx(cls, modern, hook, &orig);
        return;
    }

    IMP added = imp_implementationWithBlock(^(id<WKNavigationDelegate> me, WKWebView *view,
                                              WKNavigationAction *action, WKWebpagePreferences *prefs,
                                              PSPolicyHandler handler) {
        PSPolicyHandler wrapped = PSWrapHandler(view, action, prefs, handler);
        if (hasLegacy) {
            [me webView:view decidePolicyForNavigationAction:action
                                             decisionHandler:^(WKNavigationActionPolicy decision) {
                wrapped(decision, prefs);
            }];
        } else {
            wrapped(WKNavigationActionPolicyAllow, prefs);
        }
    });
    class_addMethod(cls, modern, added, "v@:@@@@?");
}

#pragma mark - Mail remote image blocking

static WKContentRuleList *PSImageRules;
static NSHashTable<WKUserContentController *> *PSControllers;

static void PSSyncImageRules(void) {
    if (!PSImageRules) return;
    BOOL block = PSPolicy.current.blockMailImages;
    for (WKUserContentController *controller in PSControllers) {
        [controller removeContentRuleList:PSImageRules];
        if (block) [controller addContentRuleList:PSImageRules];
    }
}

static void PSCompileImageRules(void) {
    NSString *json = @"[{\"trigger\":{\"url-filter\":\"^https?://\",\"resource-type\":[\"image\"]},"
                     @"\"action\":{\"type\":\"block\"}}]";
    [WKContentRuleListStore.defaultStore
        compileContentRuleListForIdentifier:@"com.policyshield.mailimages"
                     encodedContentRuleList:json
                          completionHandler:^(WKContentRuleList *list, NSError *error) {
        if (!list) NSLog(@"[PolicyShield] rule compile failed: %@", error);
        PSImageRules = list;
        PSSyncImageRules();
    }];
}

%hook WKWebView

- (instancetype)initWithFrame:(CGRect)frame configuration:(WKWebViewConfiguration *)configuration {
    WKWebView *view = %orig;
    @try {
        if (view && PSControllers) {
            [PSControllers addObject:view.configuration.userContentController];
            PSSyncImageRules();
        }
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] content rules skipped: %@", e);
    }
    return view;
}

- (void)setNavigationDelegate:(id<WKNavigationDelegate>)delegate {
    // Must run before %orig: WebKit caches the delegate's selectors there.
    @try {
        PSHookDelegate(delegate);
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] delegate hook skipped: %@", e);
    }
    %orig;
}

- (WKNavigation *)loadRequest:(NSURLRequest *)request {
    NSURLRequest *safe = request;
    @try {
        safe = PSCleanedRequest(request);
        if (safe != request) [PSEventLog recordRule:@"Tracking removed" domain:safe.URL.host detail:safe.URL.host ?: @""];
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] URL cleaning skipped: %@", e);
    }
    return %orig(safe);
}

%end

%hook WKPreferences

// Global popup clamp. WKPreferences carries no URL, so this cannot be per-domain.
- (void)setJavaScriptCanOpenWindowsAutomatically:(BOOL)enabled {
    BOOL clamp = PSPolicy.current.blockJIT;
    %orig(clamp ? NO : enabled);
}

%end

%ctor {
    @autoreleasepool {
        NSString *bundle = NSBundle.mainBundle.bundleIdentifier;
        // UI-process hooks: Safari and Mail only.
        BOOL isMail = [bundle isEqualToString:@"com.apple.mobilemail"];
        if (!isMail && ![bundle isEqualToString:@"com.apple.mobilesafari"]) return;
        [PSPolicy start];
        PSAllowedRisky = [NSMutableSet set];
        PSAllowedHTTP = [NSMutableSet set];
        PSUpgradedHosts = [NSMutableDictionary dictionary];

        // Safari starts before its WebContent processes: mirror the switches for them.
        NSDictionary *file = PSHReadPrefs();
        if (file) PSHPublishFlags(file);

        if (isMail) {
            PSControllers = [NSHashTable weakObjectsHashTable];
            [NSNotificationCenter.defaultCenter addObserverForName:PSPolicyDidChangeNotification object:nil
                                                             queue:NSOperationQueue.mainQueue
                                                        usingBlock:^(NSNotification *note) { PSSyncImageRules(); }];
            dispatch_async(dispatch_get_main_queue(), ^{ PSCompileImageRules(); });
        }
        %init;
    }
}
