#import "PSHBlocklistUpdater.h"
#import "../Shared/PSShared.h"

// Plain downloads: nothing about the device or its browsing is sent.
static NSString *const kTrackerURL = @"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
static NSString *const kPhishingURL = @"https://raw.githubusercontent.com/blocklistproject/Lists/master/alt-version/phishing-nl.txt";

#define PSHDownloadLimit (16 * 1024 * 1024)
#define PSHMinimumEntries 1000

// Accepts hosts-file lines ("0.0.0.0 name") and one-domain-per-line lists.
static NSSet<NSString *> *PSHParse(NSData *data) {
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    NSMutableSet *domains = [NSMutableSet set];
    [text enumerateLinesUsingBlock:^(NSString *line, BOOL *stop) {
        @autoreleasepool {
            NSString *body = [line componentsSeparatedByString:@"#"].firstObject;
            NSMutableArray *fields = [[body componentsSeparatedByCharactersInSet:
                                       NSCharacterSet.whitespaceCharacterSet] mutableCopy];
            [fields removeObject:@""];
            if (!fields.count) return;
            NSString *name = fields.count > 1 && PSHIsIPHost(fields[0]) ? fields[1] : fields[0];
            NSString *domain = PSHValidDomain(name);
            if (domain && !PSHIsIPHost(domain) && ![domain hasPrefix:@"localhost"]) [domains addObject:domain];
        }
    }];
    return domains;
}

static BOOL PSHWrite(NSSet<NSString *> *domains, NSString *path) {
    // Byte order, which the tweak's binary search relies on. Domains are ASCII.
    NSArray *sorted = [domains.allObjects sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        return [a compare:b options:NSLiteralSearch];
    }];
    NSData *data = [[[sorted componentsJoinedByString:@"\n"] stringByAppendingString:@"\n"]
                    dataUsingEncoding:NSASCIIStringEncoding];
    if (!data || data.length > PSHDownloadLimit || ![data writeToFile:path options:NSDataWritingAtomic error:NULL]) {
        return NO;
    }
    [NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions: @0644} ofItemAtPath:path error:NULL];
    return YES;
}

static void PSHFetch(NSURLSession *session, NSString *address, void (^done)(NSSet *domains, NSString *problem)) {
    [[session dataTaskWithURL:[NSURL URLWithString:address]
            completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        NSSet *domains = nil;
        NSString *problem = error.localizedDescription;
        if (!problem) {
            if (![http.URL.scheme isEqualToString:@"https"] || http.statusCode != 200) {
                problem = [NSString stringWithFormat:@"Server answered %ld.", (long)http.statusCode];
            } else if (data.length > PSHDownloadLimit) {
                problem = @"The list is larger than expected.";
            } else {
                domains = PSHParse(data);
                if (domains.count < PSHMinimumEntries) problem = @"The list looks incomplete.";
            }
        }
        done(problem ? nil : domains, problem);
    }] resume];
}

@implementation PSHBlocklistUpdater

+ (void)updateWithCompletion:(void (^)(NSString *, BOOL))completion {
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.timeoutIntervalForRequest = 30;
    configuration.timeoutIntervalForResource = 120;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration];
    void (^finish)(NSString *, BOOL) = ^(NSString *message, BOOL success) {
        [session finishTasksAndInvalidate];
        dispatch_async(dispatch_get_main_queue(), ^{ completion(message, success); });
    };

    PSHFetch(session, kTrackerURL, ^(NSSet *trackers, NSString *problem) {
        if (!trackers) { finish(problem, NO); return; }
        PSHFetch(session, kPhishingURL, ^(NSSet *phishing, NSString *phishingProblem) {
            if (!phishing) { finish(phishingProblem, NO); return; }
            NSSet *all = [trackers setByAddingObjectsFromSet:phishing];
            if (!PSHWrite(trackers, PSHWebBlocklistPath()) || !PSHWrite(all, PSHBlocklistPath())) {
                finish(@"The blocklist could not be saved.", NO);
                return;
            }
            notify_post(PSH_CHANGED);
            finish([NSString stringWithFormat:@"%lu domains installed.", (unsigned long)all.count], YES);
        });
    });
}

@end
