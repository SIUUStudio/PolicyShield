#import <Preferences/PSListController.h>
#import <Preferences/PSSpecifier.h>

@interface PSHRootListController : PSListController
- (void)resetDefaults;
- (void)exportRules;
- (void)importRules;
- (void)updateBlocklist;
/// Current settings, and persisting them with a live broadcast.
+ (NSMutableDictionary *)values;
+ (BOOL)save:(NSDictionary *)values error:(NSError **)error;
+ (NSArray<NSString *> *)domainsIn:(id)value;
@end
