#import <UIKit/UIKit.h>
#import "PSHActivityController.h"
#import "PSHRootListController.h"
#import "../Shared/PSShared.h"

@implementation PSHActivityController

// Each app logs into its own Caches folder; Settings gathers them.
- (NSArray<NSString *> *)eventFiles {
    NSFileManager *files = NSFileManager.defaultManager;
    NSMutableArray *paths = [NSMutableArray arrayWithObject:
        [@"/var/mobile/Library/Caches" stringByAppendingPathComponent:PSHEventFileName]];
    NSString *root = @"/var/mobile/Containers/Data/Application";
    for (NSString *container in [files contentsOfDirectoryAtPath:root error:NULL]) {
        NSString *path = [NSString pathWithComponents:@[root, container, @"Library/Caches", PSHEventFileName]];
        if ([files fileExistsAtPath:path]) [paths addObject:path];
    }
    return paths;
}

- (NSArray *)events {
    NSMutableArray *all = [NSMutableArray array];
    for (NSString *path in self.eventFiles) [all addObjectsFromArray:PSHReadEvents(path)];
    [all sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [b[@"time"] compare:a[@"time"]];
    }];
    return all.count > PSHEventLimit ? [all subarrayWithRange:NSMakeRange(0, PSHEventLimit)] : all;
}

- (PSSpecifier *)buttonNamed:(NSString *)name action:(SEL)action {
    PSSpecifier *button = [PSSpecifier preferenceSpecifierNamed:name target:self set:NULL get:NULL
                                                         detail:Nil cell:PSButtonCell edit:Nil];
    button.buttonAction = action;
    return button;
}

- (NSArray *)specifiers {
    if (_specifiers) return _specifiers;
    NSMutableArray *list = [NSMutableArray array];
    [list addObject:[PSSpecifier groupSpecifierWithName:nil]];
    [list addObject:[self buttonNamed:@"Clear Log" action:@selector(clearLog)]];

    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.dateStyle = NSDateFormatterShortStyle;
    formatter.timeStyle = NSDateFormatterShortStyle;
    NSArray *events = self.events;
    if (!events.count) {
        PSSpecifier *empty = [PSSpecifier groupSpecifierWithName:nil];
        [empty setProperty:@"No activity recorded yet." forKey:@"footerText"];
        [list addObject:empty];
    }
    for (NSDictionary *event in events) {
        PSSpecifier *group = [PSSpecifier groupSpecifierWithName:nil];
        [group setProperty:[NSString stringWithFormat:@"%@ · %@ · %@", [formatter stringFromDate:event[@"time"]],
                            event[@"process"], event[@"rule"]] forKey:@"footerText"];
        [list addObject:group];
        NSString *domain = event[@"domain"];
        PSSpecifier *row = [self buttonNamed:domain.length ? domain : event[@"detail"]
                                      action:@selector(eventTapped:)];
        [row setProperty:domain forKey:@"domain"];
        [list addObject:row];
    }
    _specifiers = [list copy];
    return _specifiers;
}

- (void)eventTapped:(PSSpecifier *)specifier {
    NSString *domain = PSHValidDomain([specifier propertyForKey:@"domain"]);
    if (!domain) return;
    BOOL punycode = [domain hasPrefix:@"xn--"] || [domain containsString:@".xn--"];
    NSString *message = punycode ? @"This is a Punycode name that may imitate another site. Trusting it removes the warning and most other protections."
                                 : @"Trusted domains and their subdomains skip most protections.";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:[@"Trust " stringByAppendingString:domain]
                                    message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Trust" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
        NSMutableDictionary *values = [PSHRootListController values];
        NSArray *current = [PSHRootListController domainsIn:values[@"trustedDomains"]];
        values[@"trustedDomains"] = [[PSHRootListController domainsIn:[current arrayByAddingObject:domain]]
                                     componentsJoinedByString:@", "];
        NSError *error = nil;
        if (![PSHRootListController save:values error:&error]) NSLog(@"[PolicyShield] save failed: %@", error);
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)clearLog {
    for (NSString *path in self.eventFiles) [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
    [self reloadSpecifiers];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    self.title = @"Recent Blocked Activity";
    [self reloadSpecifiers];
}

@end
