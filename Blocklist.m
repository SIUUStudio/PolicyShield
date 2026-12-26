#import "Blocklist.h"
#import "PolicyManager.h"
#import "Shared/PSShared.h"

#define PSListByteLimit (16 * 1024 * 1024)
#define PSWebRuleLimit 100000

// Active even before the first download, or when the sandbox hides the file.
static NSArray<NSString *> *PSBuiltIn(void) {
    return @[@"doubleclick.net", @"googlesyndication.com", @"googleadservices.com", @"google-analytics.com",
             @"app-measurement.com", @"adnxs.com", @"scorecardresearch.com", @"criteo.com",
             @"adjust.com", @"appsflyer.com"];
}

static NSData *PSMappedList(NSString *path) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedAlways error:NULL];
    return data.length <= PSListByteLimit ? data : nil;
}

// Binary search over the mapped, sorted file: no per-process copy of the list.
static BOOL PSContains(NSData *data, const char *needle) {
    const char *bytes = (const char *)data.bytes;
    size_t length = strlen(needle), low = 0, high = data.length;
    while (low < high) {
        size_t start = low + (high - low) / 2;
        while (start > low && bytes[start - 1] != '\n') start--;
        size_t end = start;
        while (end < high && bytes[end] != '\n') end++;
        size_t lineLength = end - start;
        int order = memcmp(bytes + start, needle, MIN(lineLength, length));
        if (order == 0) order = lineLength < length ? -1 : (lineLength > length ? 1 : 0);
        if (order == 0) return YES;
        if (order < 0) low = end + 1;
        else high = start;
    }
    return NO;
}

@implementation PSBlocklist

static NSData *gList;
static BOOL gLoaded;

+ (NSData *)list {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // Settings posts a change after an update: drop the old mapping.
        [NSNotificationCenter.defaultCenter addObserverForName:PSPolicyDidChangeNotification object:nil queue:nil
                                                    usingBlock:^(NSNotification *note) {
            @synchronized (PSBlocklist.class) { gLoaded = NO; gList = nil; }
        }];
    });
    @synchronized (PSBlocklist.class) {
        if (!gLoaded) {
            gList = PSMappedList(PSHBlocklistPath());
            gLoaded = YES;
        }
        return gList;
    }
}

+ (BOOL)isBlockedHost:(NSString *)host {
    NSString *h = PSHValidDomain(host); // rejects bare names and odd characters
    if (!h || PSHIsIPHost(h)) return NO;
    PSPolicy *policy = PSPolicy.current;
    if ([policy isTrustedHost:h]) return NO;
    if (policy.blockExternalPreviews && PSHIsShortener(h)) return YES;

    NSData *list = [self list];
    NSSet *builtIn = [NSSet setWithArray:PSBuiltIn()];
    NSArray *custom = policy.customBlockedDomains;
    NSArray<NSString *> *labels = [h componentsSeparatedByString:@"."];
    for (NSUInteger i = 0; i + 1 < labels.count; i++) {
        NSString *suffix = [[labels subarrayWithRange:NSMakeRange(i, labels.count - i)] componentsJoinedByString:@"."];
        if ([custom containsObject:suffix] || [builtIn containsObject:suffix] ||
            (list && PSContains(list, suffix.UTF8String))) return YES;
    }
    return NO;
}

+ (NSArray<NSString *> *)webRuleDomains {
    PSPolicy *policy = PSPolicy.current;
    NSMutableOrderedSet *domains = [NSMutableOrderedSet orderedSetWithArray:PSBuiltIn()];
    for (NSString *item in policy.customBlockedDomains) {
        NSString *domain = PSHValidDomain(item);
        if (domain) [domains addObject:domain];
    }
    if (policy.blockExternalPreviews) [domains addObjectsFromArray:PSHShorteners()];
    NSData *data = PSMappedList(PSHWebBlocklistPath());
    NSString *text = data ? [[NSString alloc] initWithData:data encoding:NSASCIIStringEncoding] : nil;
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        if (domains.count >= PSWebRuleLimit) break;
        NSString *domain = PSHValidDomain(line);
        if (domain) [domains addObject:domain];
    }
    return domains.array;
}

@end
