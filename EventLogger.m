#import "EventLogger.h"
#import "Shared/PSShared.h"

@implementation PSEventLog

+ (void)recordRule:(NSString *)rule domain:(NSString *)domain detail:(NSString *)detail {
    static dispatch_queue_t queue;
    static NSMutableDictionary<NSString *, NSDate *> *recent;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("com.policyshield.log", DISPATCH_QUEUE_SERIAL);
        recent = [NSMutableDictionary dictionary];
    });
    NSString *process = [NSProcessInfo.processInfo.processName copy];
    NSString *host = [domain.lowercaseString copy];
    dispatch_async(queue, ^{
        @try {
            // Collapse bursts, such as an app polling the clipboard.
            NSString *key = [NSString stringWithFormat:@"%@|%@", rule, host ?: detail];
            if (recent[key] && -recent[key].timeIntervalSinceNow < 5) return;
            if (recent.count > 100) [recent removeAllObjects];
            recent[key] = [NSDate date];

            NSString *folder = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
            NSString *path = [folder stringByAppendingPathComponent:PSHEventFileName];
            if (!path) return;
            NSMutableArray *events = [PSHReadEvents(path) mutableCopy];
            [events addObject:@{@"time": [NSDate date], @"process": process ?: @"?",
                                @"rule": rule, @"domain": host ?: @"", @"detail": detail ?: @""}];
            while (events.count > PSHEventLimit) [events removeObjectAtIndex:0];
            NSData *data = [NSPropertyListSerialization dataWithPropertyList:events
                                format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
            [data writeToFile:path options:NSDataWritingAtomic error:NULL];
        } @catch (NSException *e) {
            NSLog(@"[PolicyShield] event not logged: %@", e);
        }
    });
}

@end
