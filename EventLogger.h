#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Records up to 50 events in the calling app's own Caches folder.
/// Never call this from a notification service extension.
@interface PSEventLog : NSObject
/// domain is a bare host for web events, or nil. Full URLs are never stored.
+ (void)recordRule:(NSString *)rule domain:(nullable NSString *)domain detail:(NSString *)detail;
@end

NS_ASSUME_NONNULL_END
