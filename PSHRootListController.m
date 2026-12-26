#import <UIKit/UIKit.h>
#import "PSHRootListController.h"
#import "../Shared/PSShared.h"
#import "PSHBlocklistUpdater.h"

@implementation PSHRootListController {
    BOOL _updating;
}

- (NSArray *)specifiers {
    if (!_specifiers) _specifiers = [self loadSpecifiersFromPlistName:@"Root" target:self];
    return _specifiers;
}

+ (NSMutableDictionary *)values {
    NSMutableDictionary *values = [PSHDefaults() mutableCopy];
    NSDictionary *saved = PSHReadPrefs();
    if (saved) [values addEntriesFromDictionary:saved];
    return values;
}

+ (NSArray<NSString *> *)domainsIn:(id)value {
    NSArray *parts = [value isKindOfClass:NSArray.class] ? value : nil;
    if ([value isKindOfClass:NSString.class]) {
        parts = [value componentsSeparatedByCharactersInSet:
                 [NSCharacterSet characterSetWithCharactersInString:@", ;\n\t"]];
    }
    NSMutableOrderedSet *domains = [NSMutableOrderedSet orderedSet];
    for (id part in parts) {
        NSString *domain = PSHValidDomain(part);
        if (domain && domains.count < 200) [domains addObject:domain];
    }
    return domains.array;
}

+ (BOOL)save:(NSDictionary *)values error:(NSError **)error {
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:values
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0 error:error];
    if (![data writeToFile:PSHPrefsPath() options:NSDataWritingAtomic error:error]) return NO;
    [NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions: @0644}
                                   ofItemAtPath:PSHPrefsPath() error:NULL];
    PSHPublishFlags(values); // state first, so observers see the new switches
    notify_post(PSH_CHANGED);
    return YES;
}

- (id)readPreferenceValue:(PSSpecifier *)specifier {
    NSString *key = [specifier propertyForKey:@"key"];
    if ([key isEqualToString:@"securityPreset"]) return PSHPresetFor([self.class values]);
    return key ? [self.class values][key] : nil;
}

- (void)setPreferenceValue:(id)value specifier:(PSSpecifier *)specifier {
    NSString *key = [specifier propertyForKey:@"key"];
    if (!key || !value) return;
    NSMutableDictionary *values = [self.class values];
    if ([key isEqualToString:@"securityPreset"]) {
        NSDictionary *preset = PSHPresetValues(value);
        if (!preset) { [self reloadSpecifiers]; return; } // "Custom" only reflects the switches
        [values addEntriesFromDictionary:preset];
        [self save:values];
        [self reloadSpecifiers];
    } else {
        values[key] = value;
        [self save:values];
        [self reloadSpecifierID:@"securityPreset" animated:YES];
    }
}

- (void)save:(NSDictionary *)values {
    NSError *error = nil;
    if (![self.class save:values error:&error]) [self showMessage:error.localizedDescription ?: @"Unknown error"
                                                           title:@"Could not save"];
}

- (void)exportRules {
    [self.view endEditing:YES];
    NSArray *domains = [self.class domainsIn:[self.class values][@"trustedDomains"]];
    NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"policyShield": @4, @"trustedDomains": domains}
                                                   options:NSJSONWritingPrettyPrinted error:NULL];
    UIPasteboard.generalPasteboard.string = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    [self showMessage:[NSString stringWithFormat:@"%lu domains copied.", (unsigned long)domains.count] title:@"Copied"];
}

- (void)importRules {
    [self.view endEditing:YES];
    NSString *text = UIPasteboard.generalPasteboard.string;
    NSData *data = text.length < 65536 ? [text dataUsingEncoding:NSUTF8StringEncoding] : nil;
    id object = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
    NSArray *incoming = [object isKindOfClass:NSDictionary.class] ? [self.class domainsIn:object[@"trustedDomains"]] : @[];
    if (!incoming.count) {
        [self showMessage:@"The clipboard has no PolicyShield rules." title:@"Nothing to import"];
        return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Trust these domains?"
                                    message:[incoming componentsJoinedByString:@"\n"]
                             preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Add" style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        NSMutableDictionary *values = [self.class values];
        NSArray *merged = [[self.class domainsIn:values[@"trustedDomains"]] arrayByAddingObjectsFromArray:incoming];
        values[@"trustedDomains"] = [[self.class domainsIn:merged] componentsJoinedByString:@", "];
        [self save:values];
        [self reloadSpecifiers];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)updateBlocklist {
    [self.view endEditing:YES];
    if (_updating) return;
    _updating = YES;
    UINavigationItem *item = self.navigationItem;
    item.prompt = @"Downloading blocklists…";
    __weak PSHRootListController *weakSelf = self;
    [PSHBlocklistUpdater updateWithCompletion:^(NSString *message, BOOL success) {
        item.prompt = nil;
        PSHRootListController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf->_updating = NO;
        [strongSelf showMessage:message title:success ? @"Blocklist updated" : @"Update failed"];
    }];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reloadSpecifiers]; // the activity page can add trusted domains
}

- (void)showMessage:(NSString *)message title:(NSString *)title {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)resetDefaults {
    [self.view endEditing:YES];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Reset PolicyShield?"
                                    message:@"All settings, including trusted domains, return to defaults."
                             preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
        [self save:PSHDefaults()];
        [self reloadSpecifiers];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

// Text fields commit when editing ends.
- (void)viewWillDisappear:(BOOL)animated {
    [self.view endEditing:YES];
    [super viewWillDisappear:animated];
}

@end
