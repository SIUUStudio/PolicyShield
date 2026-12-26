#import <UIKit/UIKit.h>
#import <LinkPresentation/LinkPresentation.h>
#import "PolicyManager.h"
#import "Shared/PSShared.h"
#import "EventLogger.h"
#import "Blocklist.h"

// Strict: previews only for trusted, unsuspicious links. Paranoid: none at all.
static BOOL PSBlocksPreview(NSURL *url) {
    PSPolicy *policy = PSPolicy.current;
    NSString *scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return NO;
    if (policy.blockExternalPreviews) return YES;
    if (!policy.linkPreviewGuard) return NO;
    return PSHSuspicionFor(url) != nil || ![policy isTrustedHost:url.host] ||
           (policy.sinkhole && [PSBlocklist isBlockedHost:url.host]);
}

static BOOL PSRefusePreview(NSURL *url, void (^handler)(LPLinkMetadata *, NSError *)) {
    @try {
        if (!url || !PSBlocksPreview(url)) return NO;
        [PSEventLog recordRule:@"Link preview blocked" domain:url.host detail:url.host ?: @"?"];
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] preview check skipped: %@", e);
        return NO;
    }
    if (handler) {
        NSError *error = [NSError errorWithDomain:LPErrorDomain code:LPErrorMetadataFetchFailed userInfo:nil];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ handler(nil, error); });
    }
    return YES;
}

%group Previews

%hook LPMetadataProvider

- (void)startFetchingMetadataForURL:(NSURL *)url completionHandler:(void (^)(LPLinkMetadata *, NSError *))handler {
    if (!PSRefusePreview(url, handler)) %orig;
}

%end

%end

// Added in iOS 15, so only hooked where it exists.
%group RequestPreviews

%hook LPMetadataProvider

- (void)startFetchingMetadataForRequest:(NSURLRequest *)request
                      completionHandler:(void (^)(LPLinkMetadata *, NSError *))handler {
    if (!PSRefusePreview(request.URL, handler)) %orig;
}

%end

%end

static UIViewController *PSTopController(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (!window.isKeyWindow) continue;
            UIViewController *top = window.rootViewController;
            while (top.presentedViewController) top = top.presentedViewController;
            return top;
        }
    }
    return nil;
}

%group MessagesLinks

%hook UIApplication

- (void)openURL:(NSURL *)url options:(NSDictionary *)options completionHandler:(void (^)(BOOL))completion {
    NSString *reason = nil;
    @try {
        if (PSPolicy.current.linkPreviewGuard && ![PSPolicy.current isTrustedHost:url.host]) reason = PSHSuspicionFor(url);
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] link check skipped: %@", e);
    }
    UIViewController *top = reason ? PSTopController() : nil;
    if (!top || [top isKindOfClass:UIAlertController.class]) { %orig; return; }

    [PSEventLog recordRule:@"Suspicious link held" domain:url.host detail:url.host];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"\u26A0\uFE0F Suspicious link"
        message:[NSString stringWithFormat:@"%@\n%@", url.host, reason]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Stay Safe" style:UIAlertActionStyleCancel
                                            handler:^(UIAlertAction *action) {
        if (completion) completion(NO);
    }]];
    // %orig inside a block calls the original with the captured arguments.
    [alert addAction:[UIAlertAction actionWithTitle:@"Open Anyway" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
        %orig;
    }]];
    [top presentViewController:alert animated:YES completion:nil];
}

%end

%end

%ctor {
    @autoreleasepool {
        BOOL messages = PSHIsBundle(@"com.apple.MobileSMS");
        if (!messages && !PSHIsThirdPartyApp()) return;
        [PSPolicy start];
        %init(Previews);
        if ([LPMetadataProvider instancesRespondToSelector:NSSelectorFromString(@"startFetchingMetadataForRequest:completionHandler:")]) {
            %init(RequestPreviews);
        }
        if (messages) %init(MessagesLinks);
    }
}
