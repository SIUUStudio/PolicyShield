#import <UIKit/UIKit.h>
#import <ImageIO/ImageIO.h>
#import <CoreServices/UTType.h>
#import <substrate.h>
#import "PolicyManager.h"
#import "Shared/PSShared.h"
#import "EventLogger.h"

// Works only on copies handed to the app. The library original is never written.

static BOOL PSStripActive(void) {
    PSPolicy *policy = PSPolicy.current;
    NSString *bundle = NSBundle.mainBundle.bundleIdentifier.lowercaseString;
    return policy.stripPhotoMetadata && !(bundle && [policy.shieldExemptApps containsObject:bundle]);
}

// UniformTypeIdentifiers needs iOS 14, so use the C functions (deprecated in 15).
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static BOOL PSIsImageType(NSString *identifier) {
    return identifier && UTTypeConformsTo((__bridge CFStringRef)identifier, CFSTR("public.image"));
}

static BOOL PSIsLosslessType(NSString *identifier) {
    return [@[@"public.jpeg", @"public.png", @"public.tiff"] containsObject:identifier];
}
#pragma clang diagnostic pop

static BOOL PSIsClean(CGImageSourceRef source) {
    size_t count = CGImageSourceGetCount(source);
    for (size_t i = 0; i < count; i++) {
        NSDictionary *props = CFBridgingRelease(CGImageSourceCopyPropertiesAtIndex(source, i, NULL));
        NSDictionary *exif = props[(id)kCGImagePropertyExifDictionary];
        NSDictionary *tiff = props[(id)kCGImagePropertyTIFFDictionary];
        if (props[(id)kCGImagePropertyGPSDictionary] || props[(id)kCGImagePropertyMakerAppleDictionary] ||
            exif[(id)kCGImagePropertyExifDateTimeOriginal] || exif[(id)kCGImagePropertyExifLensModel] ||
            exif[(id)kCGImagePropertyExifBodySerialNumber] ||
            tiff[(id)kCGImagePropertyTIFFMake] || tiff[(id)kCGImagePropertyTIFFModel]) return NO;

        CGImageMetadataRef metadata = CGImageSourceCopyMetadataAtIndex(source, i, NULL);
        if (!metadata) continue;
        CGImageMetadataTagRef tag = CGImageMetadataCopyTagWithPath(metadata, NULL, CFSTR("exif:GPSLatitude"));
        CFRelease(metadata);
        if (tag) { CFRelease(tag); return NO; }
    }
    return YES;
}

typedef NS_ENUM(NSInteger, PSStripMethod) { PSLossless, PSRewrite, PSDecode };

static NSData *PSRewriteImage(CGImageSourceRef source, CFStringRef type, PSStripMethod method) {
    size_t count = CGImageSourceGetCount(source);
    NSMutableData *output = [NSMutableData data];
    CGImageDestinationRef destination =
        CGImageDestinationCreateWithData((__bridge CFMutableDataRef)output, type, count, NULL);
    if (!destination) return nil;

    BOOL ok = YES;
    if (method == PSLossless) {
        // Replace all metadata without recompressing, keeping only orientation.
        NSDictionary *props = CFBridgingRelease(CGImageSourceCopyPropertiesAtIndex(source, 0, NULL));
        CGImageMetadataRef metadata = CGImageMetadataCreateMutable();
        NSNumber *orientation = props[(id)kCGImagePropertyOrientation] ?: @1;
        CGImageMetadataSetValueMatchingImageProperty((CGMutableImageMetadataRef)metadata,
            kCGImagePropertyTIFFDictionary, kCGImagePropertyTIFFOrientation, (__bridge CFNumberRef)orientation);
        NSDictionary *options = @{(id)kCGImageDestinationMetadata: (__bridge id)metadata,
                                  (id)kCGImageDestinationMergeMetadata: @NO,
                                  (id)kCGImageMetadataShouldExcludeGPS: @YES};
        ok = CGImageDestinationCopyImageSource(destination, source, (__bridge CFDictionaryRef)options, NULL);
        CFRelease(metadata);
    } else {
        for (size_t i = 0; ok && i < count; i++) {
            NSDictionary *props = CFBridgingRelease(CGImageSourceCopyPropertiesAtIndex(source, i, NULL));
            NSMutableDictionary *options = [NSMutableDictionary dictionary];
            options[(id)kCGImageDestinationLossyCompressionQuality] = @0.95;
            options[(id)kCGImagePropertyOrientation] = props[(id)kCGImagePropertyOrientation] ?: @1;
            if (method == PSRewrite) {
                for (id key in @[(id)kCGImagePropertyGPSDictionary, (id)kCGImagePropertyExifDictionary,
                                 (id)kCGImagePropertyTIFFDictionary, (id)kCGImagePropertyIPTCDictionary,
                                 (id)kCGImagePropertyMakerAppleDictionary]) options[key] = (id)kCFNull;
                CGImageDestinationAddImageFromSource(destination, source, i, (__bridge CFDictionaryRef)options);
            } else {
                CGImageRef image = CGImageSourceCreateImageAtIndex(source, i, NULL);
                if (image) {
                    CGImageDestinationAddImage(destination, image, (__bridge CFDictionaryRef)options);
                    CGImageRelease(image);
                } else {
                    ok = NO;
                }
            }
        }
        ok = ok && CGImageDestinationFinalize(destination);
    }
    CFRelease(destination);
    return ok && output.length ? output : nil;
}

// Returns the input itself when already clean or not an image, a clean copy
// otherwise, and nil when metadata is present but cannot be removed.
static NSData *PSSanitized(NSData *data) {
    CGImageSourceRef source = data.length ? CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL) : NULL;
    if (!source) return data;
    CFStringRef type = CGImageSourceGetType(source);
    NSData *result = nil;
    if (!type || PSIsClean(source)) {
        result = data;
    } else {
        for (NSInteger method = PSLossless; !result && method <= PSDecode; method++) {
            // The lossless copy is not supported for HEIC.
            if (method == PSLossless && (!PSIsLosslessType((__bridge NSString *)type) ||
                                         CGImageSourceGetCount(source) != 1)) continue;
            NSData *candidate = PSRewriteImage(source, type, (PSStripMethod)method);
            CGImageSourceRef check = candidate ? CGImageSourceCreateWithData((__bridge CFDataRef)candidate, NULL) : NULL;
            if (check && PSIsClean(check)) result = candidate;
            if (check) CFRelease(check);
        }
    }
    CFRelease(source);
    return result;
}

static NSError *PSStripError(void) {
    return [NSError errorWithDomain:@"com.policyshield.media" code:1
                           userInfo:@{NSLocalizedDescriptionKey: @"PolicyShield could not remove photo metadata."}];
}

static void PSLogStripped(void) {
    [PSEventLog recordRule:@"Photo metadata removed" domain:nil detail:@"Image"];
}

// Writes a clean copy to a private temporary folder. Returns url when nothing
// had to change, nil when stripping failed.
static NSURL *PSCleanCopy(NSURL *url) {
    NSData *data = [NSData dataWithContentsOfURL:url options:NSDataReadingMappedIfSafe error:NULL];
    if (!data) return nil;
    NSData *clean = PSSanitized(data);
    if (clean == data) return url;
    if (!clean) return nil;
    NSURL *folder = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
                     [@"psh-" stringByAppendingString:NSUUID.UUID.UUIDString]] isDirectory:YES];
    NSURL *copy = [folder URLByAppendingPathComponent:url.lastPathComponent];
    if (![NSFileManager.defaultManager createDirectoryAtURL:folder withIntermediateDirectories:YES
                                                 attributes:nil error:NULL] ||
        ![clean writeToURL:copy options:NSDataWritingAtomic error:NULL]) return nil;
    PSLogStripped();
    return copy;
}

// The provider's temporary file is only valid during the callback, and so is ours.
static void PSDiscard(NSURL *copy, NSURL *original) {
    if (copy && copy != original) {
        [NSFileManager.defaultManager removeItemAtURL:copy.URLByDeletingLastPathComponent error:NULL];
    }
}

%hook NSItemProvider

- (NSProgress *)loadDataRepresentationForTypeIdentifier:(NSString *)identifier
                                      completionHandler:(void (^)(NSData *, NSError *))handler {
    if (!handler || !PSStripActive() || !PSIsImageType(identifier)) return %orig;
    void (^wrapped)(NSData *, NSError *) = ^(NSData *data, NSError *error) {
        if (!data) { handler(data, error); return; }
        NSData *clean = PSSanitized(data);
        if (clean && clean != data) PSLogStripped();
        handler(clean, clean ? error : PSStripError());
    };
    return %orig(identifier, wrapped);
}

- (NSProgress *)loadFileRepresentationForTypeIdentifier:(NSString *)identifier
                                      completionHandler:(void (^)(NSURL *, NSError *))handler {
    if (!handler || !PSStripActive() || !PSIsImageType(identifier)) return %orig;
    void (^wrapped)(NSURL *, NSError *) = ^(NSURL *url, NSError *error) {
        if (!url) { handler(url, error); return; }
        NSURL *clean = PSCleanCopy(url);
        handler(clean, clean ? error : PSStripError());
        PSDiscard(clean, url);
    };
    return %orig(identifier, wrapped);
}

- (NSProgress *)loadInPlaceFileRepresentationForTypeIdentifier:(NSString *)identifier
                                             completionHandler:(void (^)(NSURL *, BOOL, NSError *))handler {
    if (!handler || !PSStripActive() || !PSIsImageType(identifier)) return %orig;
    void (^wrapped)(NSURL *, BOOL, NSError *) = ^(NSURL *url, BOOL inPlace, NSError *error) {
        if (!url) { handler(url, inPlace, error); return; }
        NSURL *clean = PSCleanCopy(url);
        handler(clean, clean == url && inPlace, clean ? error : PSStripError());
        PSDiscard(clean, url);
    };
    return %orig(identifier, wrapped);
}

%end

// A UIImage carries no GPS, so this only tidies what the encoder itself writes.
static NSData *(*orig_jpeg)(UIImage *, CGFloat);

static NSData *hook_jpeg(UIImage *image, CGFloat quality) {
    NSData *data = orig_jpeg(image, quality);
    @try {
        if (data && PSStripActive()) return PSSanitized(data) ?: data;
    } @catch (NSException *e) {
        NSLog(@"[PolicyShield] JPEG check skipped: %@", e);
    }
    return data;
}

%ctor {
    @autoreleasepool {
        // Safari (web uploads) and third-party apps. Photos and Camera are never touched.
        if (!PSHIsThirdPartyApp() && !PSHIsBundle(@"com.apple.mobilesafari")) return;
        [PSPolicy start];
        MSHookFunction((void *)UIImageJPEGRepresentation, (void *)hook_jpeg, (void **)&orig_jpeg);
        %init;
    }
}
