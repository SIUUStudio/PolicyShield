#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <stdatomic.h>
#import "PolicyManager.h"
#import "EventLogger.h"

static _Atomic double gLastGesture;
static atomic_bool gActive;
static BOOL gGuardReads;

static void PSMarkGesture(void) {
    atomic_store(&gLastGesture, CACurrentMediaTime());
}

static BOOL PSShouldBlockRead(UIPasteboard *board) {
    if (!gGuardReads) return NO;
    @try {
        PSPolicy *policy = PSPolicy.current;
        if (!policy.clipboardGuard) return NO;
        NSString *bundle = NSBundle.mainBundle.bundleIdentifier.lowercaseString;
        if (bundle && [policy.clipboardExemptApps containsObject:bundle]) return NO;
        // Named, app-private pasteboards are not guarded.
        if (![board.name isEqualToString:UIPasteboardNameGeneral]) return NO;
        BOOL recent = CACurrentMediaTime() - atomic_load(&gLastGesture) < 1.0;
        if (atomic_load(&gActive) && recent) return NO;
        [PSEventLog recordRule:@"Clipboard read blocked" domain:nil detail:bundle ?: @"?"];
        return YES;
    } @catch (NSException *e) {
        return NO;
    }
}

static NSURL *PSCleanCopiedURL(NSURL *url) {
    PSPolicy *policy = PSPolicy.current;
    return (url && policy.stripTracking) ? [policy cleanedURL:url] : url;
}

static NSString *PSCleanCopiedString(NSString *text) {
    // Only rewrite when the whole string is a single web URL.
    if (![text.lowercaseString hasPrefix:@"http"] ||
        [text rangeOfCharacterFromSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].location != NSNotFound) {
        return text;
    }
    NSURL *url = [NSURL URLWithString:text];
    if (!url) return text;
    NSURL *clean = PSCleanCopiedURL(url);
    return clean == url ? text : clean.absoluteString;
}

%group Gestures

%hook UIWindow
- (void)sendEvent:(UIEvent *)event {
    if (event.type == UIEventTypeTouches || event.type == UIEventTypePresses) PSMarkGesture();
    %orig;
}
%end

%hook UIApplication
- (BOOL)sendAction:(SEL)action to:(id)target from:(id)sender forEvent:(UIEvent *)event {
    if (action == @selector(paste:)) PSMarkGesture();
    return %orig;
}
%end

%end

%group Pasteboard

%hook PSPasteboardClass

- (NSString *)string { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (NSArray *)strings { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (NSURL *)URL { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (NSArray *)URLs { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (UIImage *)image { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (NSArray *)images { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (NSArray *)items { return PSShouldBlockRead((UIPasteboard *)self) ? @[] : %orig; }
- (NSData *)dataForPasteboardType:(NSString *)type { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }
- (id)valueForPasteboardType:(NSString *)type { return PSShouldBlockRead((UIPasteboard *)self) ? nil : %orig; }

- (void)setString:(NSString *)string { %orig(PSCleanCopiedString(string)); }
- (void)setURL:(NSURL *)url { %orig(PSCleanCopiedURL(url)); }

%end

%end

%ctor {
    @autoreleasepool {
        NSString *path = NSBundle.mainBundle.bundlePath;
        // Third-party apps, plus Safari for copy cleaning. Never SpringBoard, daemons or extensions.
        BOOL thirdParty = [path containsString:@"/Containers/Bundle/Application/"] && [path hasSuffix:@".app"];
        BOOL safari = [NSBundle.mainBundle.bundleIdentifier isEqualToString:@"com.apple.mobilesafari"];
        if (!thirdParty && !safari) return;
        gGuardReads = thirdParty;
        [PSPolicy start];

        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        [center addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:nil
                        usingBlock:^(NSNotification *note) { atomic_store(&gActive, true); }];
        [center addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:nil
                        usingBlock:^(NSNotification *note) { atomic_store(&gActive, false); }];

        // The general pasteboard is a private subclass that overrides the getters.
        Class board = objc_getClass("_UIConcretePasteboard") ?: objc_getClass("UIPasteboard");
        %init(Gestures);
        %init(Pasteboard, PSPasteboardClass = board);
    }
}
