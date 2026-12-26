#import <Foundation/Foundation.h>

/// Downloads public domain lists over HTTPS and writes the local blocklists.
@interface PSHBlocklistUpdater : NSObject
/// completion runs on the main queue. Old lists are kept when anything fails.
+ (void)updateWithCompletion:(void (^)(NSString *message, BOOL success))completion;
@end
