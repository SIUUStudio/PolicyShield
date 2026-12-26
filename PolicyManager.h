#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Posted in-process after the policy reloads.
extern NSString *const PSPolicyDidChangeNotification;

/// Immutable snapshot. Fetch a fresh one through +current at each decision.
@interface PSPolicy : NSObject

@property (nonatomic, readonly) BOOL enabled;
// Each of the following is already NO when the master switch is off.
@property (nonatomic, readonly) BOOL blockJIT;
@property (nonatomic, readonly) BOOL stripTracking;
@property (nonatomic, readonly) BOOL blockPunycode;
@property (nonatomic, readonly) BOOL interceptNotifications;
@property (nonatomic, readonly) BOOL blockMailImages;
@property (nonatomic, readonly) BOOL clipboardGuard;
@property (nonatomic, readonly) BOOL decoys;
@property (nonatomic, readonly) BOOL httpsOnly;
@property (nonatomic, readonly) BOOL webrtcGuard;
@property (nonatomic, readonly) BOOL sinkhole;
@property (nonatomic, readonly) BOOL stripPhotoMetadata;
@property (nonatomic, readonly) BOOL linkPreviewGuard;
@property (nonatomic, readonly) BOOL blockExternalPreviews;
@property (nonatomic, readonly, copy) NSArray<NSString *> *customBlockedDomains;
@property (nonatomic, readonly, copy) NSArray<NSString *> *shieldExemptApps;
@property (nonatomic, readonly, copy) NSString *userAgent;
@property (nonatomic, readonly, copy) NSArray<NSString *> *trustedDomains;
@property (nonatomic, readonly, copy) NSArray<NSString *> *clipboardExemptApps;

+ (PSPolicy *)current;
/// Loads the policy and starts observing changes. Safe to call repeatedly.
+ (void)start;

- (BOOL)isTrustedHost:(nullable NSString *)host;
- (BOOL)isUntrustedWebURL:(nullable NSURL *)url;
- (BOOL)isPunycodeHost:(nullable NSString *)host;
/// Returns the input object itself when nothing needs to be removed.
- (NSURL *)cleanedURL:(NSURL *)url;

@end

NS_ASSUME_NONNULL_END
