#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Local domain sinkhole: built-in trackers, the downloaded list and custom domains.
@interface PSBlocklist : NSObject
/// Trusted domains always win. A listed domain also covers its subdomains.
+ (BOOL)isBlockedHost:(nullable NSString *)host;
/// Domains compiled into WebKit content rules.
+ (NSArray<NSString *> *)webRuleDomains;
@end

NS_ASSUME_NONNULL_END
