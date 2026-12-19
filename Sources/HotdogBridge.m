//
//  HotdogBridge.m
//  AdLock (com.muzifafa.adlock)
//
//  SPDX-License-Identifier: GPL-3.0-or-later
//
//  Original equivalent reimplementation of the hotd0g access route for
//  AdLock. Technique: hotd0g by Simon Münch (lostfnm),
//  https://github.com/lostfnm/hotd0g; reference implementation consulted as
//  text only: WQ Files (kolbicz/WQFiles) WQHotdog.h/.m, WQAccess.h/.m and
//  WQAccessSafety.h, GPL-3.0-or-later. This file is not a copy of any of
//  them: it keeps only what AdLock needs (carrier bookmark, token grant for
//  three roots, checked chmod, diagnostics) and drops automatic carrier
//  discovery, container inode scans and the rest of the file manager.
//
//  Private surface used, all resolved dynamically so no private framework
//  is linked: NSXPCConnection/NSXPCInterface (declared locally because the
//  SDK marks them unavailable on iOS), the VoiceShortcuts XPC protocol,
//  FPSandboxingURLWrapper (read by KVC), sandbox_extension_consume/release
//  and SecTask entitlement readers (dlsym). Deployment target iOS 17.0;
//  no iOS 18+ only API is used. On the simulator every grant fails with
//  AdLockGrantErrorServiceUnreachable.
//

#import "HotdogBridge.h"

#import <TargetConditionals.h>
#import <dispatch/dispatch.h>
#import <objc/message.h>

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <string.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <unistd.h>
#include <libkern/OSByteOrder.h>

#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
#define ADLOCK_ON_DEVICE 1
#else
#define ADLOCK_ON_DEVICE 0
#endif

// The daemon's reply wrapper; only ever read through KVC, never built here,
// so FileProvider.framework does not need to be linked.
@class FPSandboxingURLWrapper;

// Reply shape must match the daemon exactly (three arguments); a bare (id)
// reply block produces a misleading interrupted-connection error.
@protocol AdLockVoiceShortcuts <NSObject>
- (void)resolveBookmarkData:(NSData *)data
                 completion:(void (^)(FPSandboxingURLWrapper *wrapper, NSData *bookmark, NSError *error))completion;
@end

// NSXPCConnection exists on iOS but its interface is marked unavailable in
// the SDK. These local declarations carry no availability annotation, which
// is how the reference implementation reaches the same machinery.
@protocol AdLockXPCConnection <NSObject>
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
@property (readwrite, retain) id remoteObjectInterface;
- (void)setInterruptionHandler:(void (^)(void))handler;
- (void)setInvalidationHandler:(void (^)(void))handler;
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (void)resume;
- (void)invalidate;
@end

@protocol AdLockXPCInterface <NSObject>
+ (id)interfaceWithProtocol:(Protocol *)protocol;
- (void)setClasses:(NSSet<Class> *)classes forSelector:(SEL)sel argumentIndex:(NSUInteger)arg ofReply:(BOOL)ofReply;
- (NSSet<Class> *)classesForSelector:(SEL)sel argumentIndex:(NSUInteger)arg ofReply:(BOOL)ofReply;
@end

#pragma mark - Constants

static NSString *const kContainersRoot = @"/private/var/mobile/Containers";
static NSString *const kMediaRoot = @"/private/var/mobile/Media";
static NSString *const kLibraryRoot = @"/private/var/mobile/Library";
static NSString *const kMobileRoot = @"/private/var/mobile";

// Providers named in the forged FileProvider identifier. PhotosFileProvider
// accepts "../" item paths and can be walked out of its own tree (which sits
// four levels below Containers) into Containers/Media/Library.
// LocalStorage accepts "fid=<inode>" items and is the fallback route.
static NSString *const kPhotosProvider = @"com.apple.mobileslideshow.PhotosFileProvider";
static NSString *const kLocalStorageProvider = @"com.apple.FileProvider.LocalStorage";
static NSString *const kVoiceShortcutsService = @"com.apple.siri.VoiceShortcuts.xpc";

static NSString *const kCarrierDefaultsKey = @"AdLockHotdogCarrierBookmark.v1";

// Bookmark record keys (facts of the NSURL bookmark format).
static const uint32_t kBookmarkKeyFileProviderID = 0x2070;
static const uint32_t kBookmarkKeyExtensionRW = 0xf080;
static const uint32_t kBookmarkKeyExtensionRO = 0xf081;
static const uint32_t kBookmarkTypeString = 0x0101;
static const uint32_t kBookmarkTypeArray = 0x0601;

static const NSTimeInterval kConnectRetryDelay = 5.0;
static const NSTimeInterval kPathFailureRetryDelay = 6.0;
static const NSTimeInterval kProbeTimeout = 3.0;
static const NSTimeInterval kResolveTimeout = 8.0;

#pragma mark - Shared state

static NSRecursiveLock *adlock_lock(void)
{
    static NSRecursiveLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSRecursiveLock new]; });
    return lock;
}

// All guarded by adlock_lock().
static NSString *gStatus = @"尚未探测";
static NSData *gCarrierBookmark;      // validated carrier bookmark, if any
static NSString *gCarrierBlob;        // opaque prefix from its identifier
static BOOL gCarrierStale;            // stored bookmark failed validation
static BOOL gXPCRejected;             // service refused the connection
static BOOL gConnected;
static CFAbsoluteTime gLastConnectFailure;
static NSString *gLastConnectDetail;
static uint64_t gConnectGeneration;   // bumped when state is reset
static NSMutableDictionary<NSString *, NSArray<NSNumber *> *> *gFailedPaths; // path -> [time, code]
static NSMutableDictionary<NSString *, NSNumber *> *gKnownInodes;
static id gConnection;                // id<AdLockXPCConnection>

static void adlock_set_status(NSString *status)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    gStatus = [status copy] ?: @"未知";
    [lock unlock];
}

static NSString *adlock_current_status(void)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    NSString *status = [gStatus copy] ?: @"未知";
    [lock unlock];
    return status;
}

static void adlock_clear_failure_caches(void)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    [gFailedPaths removeAllObjects];
    gLastConnectFailure = 0;
    [lock unlock];
}

#pragma mark - Sandbox extension primitives (dynamic)

#if ADLOCK_ON_DEVICE
static int64_t adlock_consume_token(const char *token)
{
    typedef int64_t (*consume_fn)(const char *);
    static consume_fn consume;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ consume = (consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume"); });
    return consume ? consume(token) : -1;
}

static int64_t adlock_consume_scope(NSData *scope)
{
    if (!scope.length) return -1;
    NSMutableData *z = [scope mutableCopy];
    char nul = 0;
    [z appendBytes:&nul length:1];
    return adlock_consume_token((const char *)z.bytes);
}
#endif

void adlock_release_handle(int64_t handle)
{
    if (handle < 0) return;
#if ADLOCK_ON_DEVICE
    typedef int (*release_fn)(int64_t);
    static release_fn release;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ release = (release_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_release"); });
    if (release) release(handle);
#else
    (void)handle;
#endif
}

#if ADLOCK_ON_DEVICE
// Replies can carry extra extensions (promised file / original document).
// They must be consumed for the grant to be complete, but the kernel caps
// how many extensions a process may hold, so keep only the newest few and
// release the rest instead of leaking one per grant.
static void adlock_hold_extra_extension(int64_t handle)
{
    if (handle < 0) return;
    static NSMutableArray<NSNumber *> *held;
    static NSLock *heldLock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ held = [NSMutableArray new]; heldLock = [NSLock new]; });
    NSMutableArray<NSNumber *> *evicted = [NSMutableArray new];
    [heldLock lock];
    [held addObject:@(handle)];
    while (held.count > 32) {
        [evicted addObject:held.firstObject];
        [held removeObjectAtIndex:0];
    }
    [heldLock unlock];
    for (NSNumber *h in evicted) adlock_release_handle(h.longLongValue);
}

// A granted path counts as usable when it can be opened or listed. The
// daemon may resolve to a parent of what was asked, so the request itself
// is tested rather than trusting the reply's URL spelling.
static BOOL adlock_path_openable(NSString *path)
{
    const char *p = path.fileSystemRepresentation;
    if (!p) return NO;
    DIR *d = opendir(p);
    if (d) { closedir(d); return YES; }
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd >= 0) { close(fd); return YES; }
    return NO;
}
#endif

#pragma mark - Path policy

static NSString *adlock_standardized(NSString *path)
{
    // Standardize first, then add /private: stringByStandardizingPath may
    // return the /var/... spelling, and prefixing first would corrupt it.
    NSString *p = (path ?: @"").stringByStandardizingPath;
    if ([p hasPrefix:@"/var/"]) p = [@"/private" stringByAppendingString:p];
    else if ([p isEqualToString:@"/var"]) p = @"/private/var";
    return p;
}

static BOOL adlock_is_at_or_below(NSString *path, NSString *root)
{
    return [path isEqualToString:root] ||
           [path hasPrefix:[root stringByAppendingString:@"/"]];
}

NSString *adlock_normalized_supported_path(NSString *path)
{
    if (![path isKindOfClass:NSString.class] || !path.length) return nil;
    if ([path rangeOfString:@"\0"].location != NSNotFound) return nil;
    NSString *canonical = adlock_standardized(path);
    if (adlock_is_at_or_below(canonical, kContainersRoot) ||
        adlock_is_at_or_below(canonical, kMediaRoot) ||
        adlock_is_at_or_below(canonical, kLibraryRoot)) {
        return canonical;
    }
    return nil;
}

BOOL adlock_path_supported(NSString *path)
{
    return adlock_normalized_supported_path(path) != nil;
}

// Item path that walks PhotosFileProvider out of its tree to `canonical`.
// Its tree sits four levels below Containers, so Containers is four ".."
// up, and the mobile home (hence Media/Library) is five.
static NSString *adlock_photos_item(NSString *canonical)
{
    if ([canonical isEqualToString:kContainersRoot]) return @"../../../..";
    if ([canonical hasPrefix:[kContainersRoot stringByAppendingString:@"/"]])
        return [@"../../../../" stringByAppendingString:[canonical substringFromIndex:kContainersRoot.length + 1]];
    if ([canonical isEqualToString:kMediaRoot]) return @"../../../../../Media";
    if ([canonical hasPrefix:[kMediaRoot stringByAppendingString:@"/"]])
        return [@"../../../../../Media" stringByAppendingString:[canonical substringFromIndex:kMediaRoot.length]];
    if ([canonical isEqualToString:kLibraryRoot]) return @"../../../../../Library";
    if ([canonical hasPrefix:[kLibraryRoot stringByAppendingString:@"/"]])
        return [@"../../../../../Library" stringByAppendingString:[canonical substringFromIndex:kLibraryRoot.length]];
    return nil;
}

#pragma mark - Bookmark record surgery

// An NSURL bookmark is a header, a body of length/type records, and a chain
// of tables of contents mapping keys to record offsets (all offsets from
// the end of the header, all integers little-endian). Forging means
// rebuilding the blob with exactly one record — the FileProvider
// identifier, key 0x2070 — replaced, preserving everything else. The same
// rebuild, dropping keys instead of replacing, strips sandbox-extension
// records (see adlock_outgoing_bookmark).

static uint32_t adlock_bm_u32(NSData *d, NSUInteger off, BOOL *ok)
{
    if (off + 4 > d.length) { *ok = NO; return 0; }
    uint32_t v = 0;
    [d getBytes:&v range:NSMakeRange(off, 4)];
    return OSSwapLittleToHostInt32(v);
}

static void adlock_bm_put_u32(NSMutableData *d, uint32_t v)
{
    uint32_t le = OSSwapHostToLittleInt32(v);
    [d appendBytes:&le length:4];
}

static void adlock_bm_pad4(NSMutableData *d)
{
    while (d.length % 4) { uint8_t z = 0; [d appendBytes:&z length:1]; }
}

// Header size, or 0 when the blob cannot be a bookmark we understand.
static uint32_t adlock_bm_header_size(NSData *bm)
{
    BOOL ok = YES;
    uint32_t hdr = adlock_bm_u32(bm, 12, &ok);
    if (!ok || hdr < 16 || hdr > bm.length) return 0;
    return hdr;
}

// Record offset for a TOC key, walking the whole chain; UINT32_MAX if absent.
static uint32_t adlock_bm_offset_for_key(NSData *bm, uint32_t hdr, uint32_t key)
{
    BOOL ok = YES;
    uint32_t toc = adlock_bm_u32(bm, hdr, &ok);
    for (int guard = 0; toc && ok && guard < 8; guard++) {
        NSUInteger t = hdr + toc;
        uint32_t next = adlock_bm_u32(bm, t + 12, &ok);
        uint32_t count = adlock_bm_u32(bm, t + 16, &ok);
        if (!ok || count > 256) break;
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + (NSUInteger)i * 12;
            uint32_t k = adlock_bm_u32(bm, e, &ok);
            uint32_t o = adlock_bm_u32(bm, e + 4, &ok);
            if (!ok) break;
            if (k == key) return o;
        }
        toc = next;
    }
    return UINT32_MAX;
}

// Raw payload bytes of the record a key points at; nil when absent/invalid.
static NSData *adlock_bm_record(NSData *bm, uint32_t key)
{
    uint32_t hdr = adlock_bm_header_size(bm);
    if (!hdr) return nil;
    uint32_t off = adlock_bm_offset_for_key(bm, hdr, key);
    if (off == UINT32_MAX) return nil;
    BOOL ok = YES;
    NSUInteger base = hdr + off;
    uint32_t len = adlock_bm_u32(bm, base, &ok);
    if (!ok || base + 8 + len > bm.length) return nil;
    return [bm subdataWithRange:NSMakeRange(base + 8, len)];
}

// Appends one aligned record; returns its offset from the header end.
static uint32_t adlock_bm_append_record(NSMutableData *body, uint32_t type, const void *bytes, uint32_t len)
{
    adlock_bm_pad4(body);
    uint32_t off = (uint32_t)body.length;
    adlock_bm_put_u32(body, len);
    adlock_bm_put_u32(body, type);
    if (len) [body appendBytes:bytes length:len];
    adlock_bm_pad4(body);
    return off;
}

// Re-emits the record at oldOff into the new body. Array records (0x0601)
// hold child offsets and are rebuilt bottom-up; the record at replaceOff
// is substituted with the replacement payload. Memoized so shared records
// stay shared; depth-capped so a cyclic blob fails instead of recursing.
static uint32_t adlock_bm_emit(NSData *src, uint32_t hdr, uint32_t oldOff,
                               NSMutableData *body, NSMutableDictionary<NSNumber *, NSNumber *> *memo,
                               uint32_t replaceOff, NSData *replacement, uint32_t replacementType,
                               int depth, BOOL *bad)
{
    if (*bad) return 0;
    if (depth > 32) { *bad = YES; return 0; }
    if (replacement && oldOff == replaceOff)
        return adlock_bm_append_record(body, replacementType, replacement.bytes, (uint32_t)replacement.length);
    NSNumber *seen = memo[@(oldOff)];
    if (seen) return seen.unsignedIntValue;

    BOOL ok = YES;
    NSUInteger base = hdr + oldOff;
    uint32_t len = adlock_bm_u32(src, base, &ok);
    uint32_t type = adlock_bm_u32(src, base + 4, &ok);
    if (!ok || base + 8 + len > src.length) { *bad = YES; return 0; }

    uint32_t newOff;
    if (type == kBookmarkTypeArray) {
        NSMutableData *childOffsets = [NSMutableData data];
        for (uint32_t i = 0; i + 4 <= len; i += 4) {
            uint32_t child = adlock_bm_u32(src, base + 8 + i, &ok);
            if (!ok) { *bad = YES; return 0; }
            uint32_t emitted = adlock_bm_emit(src, hdr, child, body, memo,
                                               replaceOff, replacement, replacementType,
                                               depth + 1, bad);
            if (*bad) return 0;
            adlock_bm_put_u32(childOffsets, emitted);
        }
        newOff = adlock_bm_append_record(body, kBookmarkTypeArray,
                                         childOffsets.bytes, (uint32_t)childOffsets.length);
    } else {
        newOff = adlock_bm_append_record(body, type,
                                         (const uint8_t *)src.bytes + base + 8, len);
    }
    memo[@(oldOff)] = @(newOff);
    return newOff;
}

// Rebuilds the bookmark, optionally replacing one key's record and/or
// dropping keys. Returns nil on any structural surprise; callers must treat
// nil as "do not send", never as "send the original".
static NSData *adlock_bm_rebuild(NSData *src, uint32_t replaceKey, NSData *replacement,
                                 uint32_t replacementType, NSSet<NSNumber *> *dropKeys)
{
    uint32_t hdr = adlock_bm_header_size(src);
    if (!hdr) return nil;
    uint32_t replaceOff = UINT32_MAX;
    if (replacement) {
        replaceOff = adlock_bm_offset_for_key(src, hdr, replaceKey);
        if (replaceOff == UINT32_MAX) return nil; // only replace existing keys
    }

    // Read every TOC: its id and its (key, offset) entries, minus drops.
    NSMutableArray<NSNumber *> *tocIDs = [NSMutableArray array];
    NSMutableArray<NSArray<NSArray<NSNumber *> *> *> *tocEntries = [NSMutableArray array];
    BOOL ok = YES;
    uint32_t toc = adlock_bm_u32(src, hdr, &ok);
    for (int guard = 0; toc && ok && guard < 8; guard++) {
        NSUInteger t = hdr + toc;
        uint32_t tid = adlock_bm_u32(src, t + 8, &ok);
        uint32_t next = adlock_bm_u32(src, t + 12, &ok);
        uint32_t count = adlock_bm_u32(src, t + 16, &ok);
        if (!ok || count > 256) return nil;
        NSMutableArray<NSArray<NSNumber *> *> *entries = [NSMutableArray array];
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + (NSUInteger)i * 12;
            uint32_t k = adlock_bm_u32(src, e, &ok);
            uint32_t o = adlock_bm_u32(src, e + 4, &ok);
            if (!ok) return nil;
            if ([dropKeys containsObject:@(k)]) continue;
            [entries addObject:@[@(k), @(o)]];
        }
        [tocIDs addObject:@(tid)];
        [tocEntries addObject:entries];
        toc = next;
    }
    if (!tocIDs.count) return nil;

    // Emit all records first; offset 0 of the body holds the first TOC.
    NSMutableData *body = [NSMutableData data];
    adlock_bm_put_u32(body, 0);
    NSMutableDictionary<NSNumber *, NSNumber *> *memo = [NSMutableDictionary dictionary];
    BOOL bad = NO;
    NSMutableArray<NSArray<NSArray<NSNumber *> *> *> *newEntries = [NSMutableArray array];
    for (NSArray<NSArray<NSNumber *> *> *entries in tocEntries) {
        NSMutableArray<NSArray<NSNumber *> *> *mapped = [NSMutableArray array];
        for (NSArray<NSNumber *> *kv in entries) {
            uint32_t emitted = adlock_bm_emit(src, hdr, kv[1].unsignedIntValue, body, memo,
                                              replaceOff, replacement, replacementType, 0, &bad);
            if (bad) return nil;
            [mapped addObject:@[kv[0], @(emitted)]];
        }
        [newEntries addObject:mapped];
    }

    // Then the TOCs themselves, chained by their "next" fields.
    NSMutableArray<NSNumber *> *tocOffsets = [NSMutableArray array];
    for (NSUInteger i = 0; i < newEntries.count; i++) {
        adlock_bm_pad4(body);
        [tocOffsets addObject:@(body.length)];
        NSArray<NSArray<NSNumber *> *> *entries = newEntries[i];
        uint32_t count = (uint32_t)entries.count;
        adlock_bm_put_u32(body, 12 + count * 12);   // TOC size field
        adlock_bm_put_u32(body, 0xfffffffe);        // TOC magic
        adlock_bm_put_u32(body, tocIDs[i].unsignedIntValue);
        adlock_bm_put_u32(body, 0);                 // next, patched below
        adlock_bm_put_u32(body, count);
        for (NSArray<NSNumber *> *kv in entries) {
            adlock_bm_put_u32(body, kv[0].unsignedIntValue);
            adlock_bm_put_u32(body, kv[1].unsignedIntValue);
            adlock_bm_put_u32(body, 0);
        }
    }
    for (NSUInteger i = 0; i + 1 < tocOffsets.count; i++) {
        uint32_t next = OSSwapHostToLittleInt32(tocOffsets[i + 1].unsignedIntValue);
        [body replaceBytesInRange:NSMakeRange(tocOffsets[i].unsignedIntValue + 12, 4)
                        withBytes:&next length:4];
    }
    uint32_t first = OSSwapHostToLittleInt32(tocOffsets[0].unsignedIntValue);
    [body replaceBytesInRange:NSMakeRange(0, 4) withBytes:&first length:4];

    NSMutableData *out = [NSMutableData dataWithBytes:src.bytes length:hdr];
    [out appendData:body];
    uint32_t total = OSSwapHostToLittleInt32((uint32_t)out.length);
    [out replaceBytesInRange:NSMakeRange(4, 4) withBytes:&total length:4];
    return out;
}

// The bookmark with its sandbox-extension records removed. siriactionsd
// consumes extensions embedded in bookmarks it resolves and does not
// release them; after a few hundred the daemon exhausts its extension
// budget and refuses everything until restart (observed by WQ Files on
// iOS 16/17/18). The daemon needs no embedded extension to resolve a
// FileProvider item, so outgoing grant bookmarks are stripped. The
// connection probe keeps its extension: on some releases the daemon reads
// through it and an EPERM there must unambiguously mean "service stuck".
static NSData *adlock_outgoing_bookmark(NSData *bm, BOOL isProbe)
{
    if (isProbe || !bm.length) return bm;
    uint32_t hdr = adlock_bm_header_size(bm);
    if (!hdr) return bm;
    if (adlock_bm_offset_for_key(bm, hdr, kBookmarkKeyExtensionRW) == UINT32_MAX &&
        adlock_bm_offset_for_key(bm, hdr, kBookmarkKeyExtensionRO) == UINT32_MAX) {
        return bm;
    }
    NSData *stripped = adlock_bm_rebuild(bm, 0, nil, 0,
                                         [NSSet setWithObjects:@(kBookmarkKeyExtensionRW),
                                                               @(kBookmarkKeyExtensionRO), nil]);
    return stripped ?: bm;
}

#pragma mark - Carrier bookmark

// Extracts the opaque prefix ("blob") from a FileProvider identifier of the
// form fp:/<blob>/<provider>/<domain>/<item>. The blob is base64 and may
// contain "/", so the split is at the "/com." that starts the provider ID.
static BOOL adlock_parse_fp_blob(NSString *identifier, NSString **outBlob)
{
    if (![identifier isKindOfClass:NSString.class] || ![identifier hasPrefix:@"fp:/"]) return NO;
    NSRange provider = [identifier rangeOfString:@"/com." options:0
                                           range:NSMakeRange(4, identifier.length - 4)];
    if (provider.location != NSNotFound && provider.location > 4) {
        NSString *blob = [identifier substringWithRange:NSMakeRange(4, provider.location - 4)];
        if (blob.length) { if (outBlob) *outBlob = blob; return YES; }
    }
    NSArray<NSString *> *parts = [identifier componentsSeparatedByString:@"/"];
    if (parts.count >= 4 && parts[1].length) {
        if (outBlob) *outBlob = parts[1];
        return YES;
    }
    return NO;
}

// Validates that a bookmark is a genuine FileProvider bookmark and extracts
// its blob. The resolve path does not re-check the blob against the
// provider/domain/item we substitute, which is the whole mechanism — and
// why a LocalStorage ("On My iPhone") carrier works without iCloud Drive.
static BOOL adlock_carrier_from_bookmark(NSData *bm, NSString **outBlob)
{
    if (!bm.length) return NO;
    NSData *record = adlock_bm_record(bm, kBookmarkKeyFileProviderID);
    NSString *identifier = record ? [[NSString alloc] initWithData:record
                                                           encoding:NSUTF8StringEncoding] : nil;
    return adlock_parse_fp_blob(identifier, outBlob);
}

static NSData *adlock_bookmark_for_path(NSString *path, NSError **outError)
{
    NSError *error = nil;
    // Options 0, matching the reference implementation: what matters is the
    // FileProvider identifier record, not a security scope of our own (any
    // embedded extension is stripped before sending anyway).
    NSData *bm = [[NSURL fileURLWithPath:path] bookmarkDataWithOptions:0
                                        includingResourceValuesForKeys:nil
                                                         relativeToURL:nil
                                                                 error:&error];
    if (outError) *outError = error;
    return bm.length ? bm : nil;
}

static void adlock_install_carrier(NSData *bm, NSString *blob)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    gCarrierBookmark = bm;
    gCarrierBlob = blob;
    gCarrierStale = NO;
    [NSUserDefaults.standardUserDefaults setObject:bm forKey:kCarrierDefaultsKey];
    [lock unlock];
    adlock_clear_failure_caches();
}

BOOL adlock_set_carrier_url(NSURL *url, NSString **errorText)
{
    if (!url.isFileURL) {
        if (errorText) *errorText = @"所选项目不是本地文件或文件夹。";
        return NO;
    }
    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSError *error = nil;
    NSData *bm = adlock_bookmark_for_path(url.path, &error);
    if (scoped) [url stopAccessingSecurityScopedResource];
    if (!bm) {
        if (errorText) *errorText = [NSString stringWithFormat:@"无法为所选文件夹创建书签（%@ %ld）。",
                                     error.domain ?: @"未知错误", (long)error.code];
        return NO;
    }
    NSString *blob = nil;
    if (!adlock_carrier_from_bookmark(bm, &blob)) {
        if (errorText) *errorText = @"所选文件夹的书签不含 FileProvider 标识，无法作为 carrier。"
                                     "请在文档选择器中选择“我的 iPhone”下或 iCloud Drive 中的文件夹。";
        return NO;
    }
    adlock_install_carrier(bm, blob);
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    gXPCRejected = NO;
    [lock unlock];
    adlock_set_status(@"carrier 已保存，等待首次授权验证");
    return YES;
}

void adlock_clear_carrier(void)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    gCarrierBookmark = nil;
    gCarrierBlob = nil;
    gCarrierStale = NO;
    gXPCRejected = NO;
    gConnectGeneration++;
    [NSUserDefaults.standardUserDefaults removeObjectForKey:kCarrierDefaultsKey];
    [lock unlock];
    adlock_clear_failure_caches();
    adlock_set_status(@"carrier 未设置");
}

// Automatic carrier discovery (WQ Files route): the picker is unreliable
// under some signing tools (tap Open does nothing), so first try bookmarks
// we can make ourselves: own Documents (shared in Files), Mobile Documents
// and its provider children, File Provider Storage folders.
static BOOL adlock_try_carrier_path(NSString *path)
{
    NSData *bm = adlock_bookmark_for_path(path, NULL);
    NSString *blob = nil;
    if (!bm || !adlock_carrier_from_bookmark(bm, &blob)) return NO;
    adlock_install_carrier(bm, blob);
    adlock_set_status([NSString stringWithFormat:@"carrier 已自动获取（%@）", path.lastPathComponent]);
    return YES;
}
static BOOL adlock_scan_carrier_dir(NSString *dir, NSUInteger depth)
{
    if (adlock_try_carrier_path(dir)) return YES;
    if (!depth) return NO;
    NSArray *entries = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:NULL]
                        sortedArrayUsingSelector:@selector(compare:)];
    NSUInteger checked = 0;
    for (NSString *e in entries) {
        if ([e hasPrefix:@"."]) continue;
        NSString *child = [dir stringByAppendingPathComponent:e];
        if (adlock_try_carrier_path(child)) return YES;
        if (depth > 1 && adlock_scan_carrier_dir(child, depth - 1)) return YES;
        if (++checked >= 16) break;
    }
    return NO;
}
static BOOL adlock_find_automatic_carrier(void)
{
    NSString *ownDocs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (ownDocs.length && adlock_try_carrier_path(ownDocs)) return YES;
    NSString *docs = @"/private/var/mobile/Library/Mobile Documents";
    if (adlock_try_carrier_path(docs)) return YES;
    if (adlock_try_carrier_path([docs stringByAppendingPathComponent:@"com~apple~CloudDocs"])) return YES;
    if (adlock_scan_carrier_dir(docs, 2)) return YES;
    NSString *root = @"/private/var/mobile/Containers/Shared/AppGroup";
    for (NSString *child in [NSFileManager.defaultManager contentsOfDirectoryAtPath:root error:NULL]) {
        NSString *storage = [[root stringByAppendingPathComponent:child]
                             stringByAppendingPathComponent:@"File Provider Storage"];
        if (adlock_scan_carrier_dir(storage, 2)) return YES;
    }
    return NO;
}

BOOL adlock_restore_carrier(void)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    BOOL have = gCarrierBookmark.length && gCarrierBlob.length;
    [lock unlock];
    if (have) return YES;

    NSData *saved = [NSUserDefaults.standardUserDefaults dataForKey:kCarrierDefaultsKey];
    if (!saved.length) {
        if (adlock_find_automatic_carrier()) return YES;
        [lock lock];
        gCarrierStale = NO;
        [lock unlock];
        return NO;
    }
    NSString *blob = nil;
    if (!adlock_carrier_from_bookmark(saved, &blob)) {
        // Keep the stored bytes: state reports StaleBookmark so the UI can
        // ask the user to pick again instead of silently starting over.
        [lock lock];
        gCarrierBookmark = nil;
        gCarrierBlob = nil;
        gCarrierStale = YES;
        [lock unlock];
        adlock_set_status(@"carrier 书签已失效，请重新选择文件夹");
        return NO;
    }
    adlock_install_carrier(saved, blob);
    return YES;
}

// Carrier for a grant attempt, restoring from defaults on first use.
static BOOL adlock_current_carrier(NSData **outBM, NSString **outBlob)
{
    if (!adlock_restore_carrier()) return NO;
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    if (outBM) *outBM = gCarrierBookmark;
    if (outBlob) *outBlob = gCarrierBlob;
    BOOL ok = gCarrierBookmark.length && gCarrierBlob.length;
    [lock unlock];
    return ok;
}

AdLockCarrierState adlock_carrier_state(void)
{
    (void)adlock_restore_carrier();
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    BOOL have = gCarrierBookmark.length && gCarrierBlob.length;
    BOOL stale = gCarrierStale;
    BOOL rejected = gXPCRejected;
    [lock unlock];
    if (!have) return stale ? AdLockCarrierStateStaleBookmark : AdLockCarrierStateNotSet;
    return rejected ? AdLockCarrierStateXPCRejected : AdLockCarrierStateReady;
}

BOOL adlock_carrier_ready(void)
{
    return adlock_carrier_state() == AdLockCarrierStateReady;
}

#pragma mark - Signing identity diagnostics (dynamic, best-effort)

// SecTask lives in Security.framework; resolve it dynamically so this file
// links nothing beyond Foundation. Diagnostics only: a missing symbol just
// means "unknown", never a failed grant.
typedef struct __SecTask *AdLockTaskRef;

static void *adlock_security_symbol(const char *name)
{
    static void *handle;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        handle = dlopen("/System/Library/Frameworks/Security.framework/Security",
                        RTLD_NOW | RTLD_LOCAL);
    });
    return handle ? dlsym(handle, name) : NULL;
}

static id adlock_entitlement_value(NSString *key)
{
    typedef AdLockTaskRef (*create_fn)(CFAllocatorRef);
    typedef CFTypeRef (*copy_fn)(AdLockTaskRef, CFStringRef, CFErrorRef *);
    create_fn create = (create_fn)adlock_security_symbol("SecTaskCreateFromSelf");
    copy_fn copy = (copy_fn)adlock_security_symbol("SecTaskCopyValueForEntitlement");
    if (!create || !copy) return nil;
    AdLockTaskRef task = create(kCFAllocatorDefault);
    if (!task) return nil;
    CFTypeRef value = copy(task, (__bridge CFStringRef)key, NULL);
    CFRelease(task);
    return value ? CFBridgingRelease(value) : nil;
}

static BOOL adlock_bool_entitlement(NSString *key)
{
    id value = adlock_entitlement_value(key);
    return [value isKindOfClass:NSNumber.class] && [value boolValue];
}

static NSString *adlock_signing_identifier(void)
{
    typedef AdLockTaskRef (*create_fn)(CFAllocatorRef);
    typedef CFStringRef (*copy_id_fn)(AdLockTaskRef, CFErrorRef *);
    create_fn create = (create_fn)adlock_security_symbol("SecTaskCreateFromSelf");
    copy_id_fn copyID = (copy_id_fn)adlock_security_symbol("SecTaskCopySigningIdentifier");
    if (!create || !copyID) return nil;
    AdLockTaskRef task = create(kCFAllocatorDefault);
    if (!task) return nil;
    CFStringRef identifier = copyID(task, NULL);
    CFRelease(task);
    return identifier ? CFBridgingRelease(identifier) : nil;
}

// The bundle ID siriactionsd identifies this client by: the part after the
// team ID in application-identifier, else the signing identifier. The
// service refuses clients LaunchServices has no record of under that ID
// (connection cut, XPC 4097), so a signer that rewrites one ID but not the
// other breaks hotd0g while the app otherwise looks fine.
static NSString *adlock_service_seen_bundle_id(NSString **outSource)
{
    id appID = adlock_entitlement_value(@"application-identifier");
    if ([appID isKindOfClass:NSString.class] && [appID length]) {
        if (outSource) *outSource = [NSString stringWithFormat:@"application-identifier %@", appID];
        NSRange dot = [appID rangeOfString:@"."];
        if (dot.location == NSNotFound) return appID;
        NSString *bundle = [appID substringFromIndex:NSMaxRange(dot)];
        return bundle.length ? bundle : nil;
    }
    NSString *signing = adlock_signing_identifier();
    if (signing.length) {
        if (outSource) *outSource = @"signing identifier";
        return signing;
    }
    if (outSource) *outSource = @"无 application-identifier 也无 signing identifier";
    return nil;
}

// 1 = LaunchServices has a record for the current process under bundleID,
// 0 = it does not (or under a different ID), -1 = could not ask. Lookups by
// ID are sandbox-refused even for our own app, hence "current process".
static int adlock_ls_record_state(NSString *bundleID)
{
    Class recordClass = NSClassFromString(@"LSBundleRecord");
    SEL current = NSSelectorFromString(@"bundleRecordForCurrentProcess");
    if ([recordClass respondsToSelector:current]) {
        id record = ((id (*)(id, SEL))objc_msgSend)(recordClass, current);
        if (!record) return 0;
        SEL identifier = NSSelectorFromString(@"bundleIdentifier");
        if (![record respondsToSelector:identifier]) return -1;
        id recorded = ((id (*)(id, SEL))objc_msgSend)(record, identifier);
        return [recorded isKindOfClass:NSString.class] && [recorded isEqualToString:bundleID] ? 1 : 0;
    }
    Class proxyClass = NSClassFromString(@"LSApplicationProxy");
    SEL forIdentifier = NSSelectorFromString(@"applicationProxyForIdentifier:");
    SEL installed = NSSelectorFromString(@"isInstalled");
    if ([proxyClass respondsToSelector:forIdentifier]) {
        id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyClass, forIdentifier, bundleID);
        if (![proxy respondsToSelector:installed]) return -1;
        return ((BOOL (*)(id, SEL))objc_msgSend)(proxy, installed) ? 1 : 0;
    }
    return -1;
}

static NSString *adlock_identity_summary(void)
{
    NSString *source = nil;
    NSString *seen = adlock_service_seen_bundle_id(&source);
    NSString *installed = NSBundle.mainBundle.bundleIdentifier ?: @"";
    int record = (seen.length && [seen isEqualToString:installed])
        ? adlock_ls_record_state(seen) : -1;
    return [NSString stringWithFormat:
            @"服务识别的 Bundle ID：%@（来源：%@）；安装的 Bundle ID：%@；LaunchServices 记录：%@",
            seen ?: @"（无）", source ?: @"未知",
            installed.length ? installed : @"（无）",
            record == 1 ? @"有" : record == 0 ? @"无" : @"未知"];
}

NSString *adlock_status_text(void)
{
    switch (adlock_carrier_state()) {
        case AdLockCarrierStateNotSet:
            return @"carrier 未设置：请选择“我的 iPhone”下或 iCloud Drive 中的文件夹";
        case AdLockCarrierStateStaleBookmark:
            return @"carrier 书签已失效：请重新选择文件夹";
        case AdLockCarrierStateXPCRejected:
            return [NSString stringWithFormat:@"VoiceShortcuts 服务拒绝连接：%@", adlock_current_status()];
        case AdLockCarrierStateReady:
            return adlock_current_status();
    }
    return adlock_current_status();
}

NSString *adlock_diagnostics_text(void)
{
    NSOperatingSystemVersion v = NSProcessInfo.processInfo.operatingSystemVersion;
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    NSUInteger bookmarkBytes = gCarrierBookmark.length;
    BOOL connected = gConnected;
    NSString *detail = gLastConnectDetail;
    [lock unlock];
    AdLockCarrierState state = adlock_carrier_state();
    NSString *stateName = state == AdLockCarrierStateReady ? @"Ready"
        : state == AdLockCarrierStateXPCRejected ? @"XPCRejected"
        : state == AdLockCarrierStateStaleBookmark ? @"StaleBookmark" : @"NotSet";
    return [NSString stringWithFormat:
            @"AdLock hotd0g 诊断\n"
            "系统：iOS %ld.%ld.%ld%@\n"
            "carrier 状态：%@（书签 %lu 字节）\n"
            "VoiceShortcuts 连接：%@\n"
            "最近状态：%@\n"
            "最近连接错误：%@\n"
            "%@\n"
            "entitlements：siri=%d get-task-allow=%d（诊断用，未证必需）",
            (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion,
            ADLOCK_ON_DEVICE ? @"" : @"（模拟器，授权不可用）",
            stateName, (unsigned long)bookmarkBytes,
            connected ? @"已连接" : @"未连接",
            adlock_current_status(),
            detail ?: @"无",
            adlock_identity_summary(),
            adlock_bool_entitlement(@"com.apple.developer.siri") ? 1 : 0,
            adlock_bool_entitlement(@"get-task-allow") ? 1 : 0];
}

#pragma mark - VoiceShortcuts XPC connection

#if ADLOCK_ON_DEVICE

// Loading the real protocol definitions keeps the wire signature from being
// ours to get wrong; failures are harmless (local declaration is fallback).
static void adlock_load_frameworks(void)
{
    static const char *const frameworks[] = {
        "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
        "/System/Library/PrivateFrameworks/LinkServices.framework/LinkServices",
        "/System/Library/PrivateFrameworks/LinkMetadata.framework/LinkMetadata",
        "/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit",
        "/System/Library/Frameworks/FileProvider.framework/FileProvider",
    };
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (size_t i = 0; i < sizeof(frameworks) / sizeof(frameworks[0]); i++)
            (void)dlopen(frameworks[i], RTLD_NOW | RTLD_LOCAL);
    });
}

static void adlock_close_connection(id connection)
{
    if (connection) [(id<AdLockXPCConnection>)connection invalidate];
}

// One probe: open a connection and prove the daemon answers by resolving a
// bookmark of our own temporary folder. A proxy object alone proves
// nothing. On success the live connection is handed out; on failure it is
// invalidated here. *outCode carries the XPC/POSIX error code when known
// (-1001 = our own timeout marker).
static BOOL adlock_probe_connection(BOOL useLocalProtocol, NSData *selfBookmark,
                                    id *outConnection, NSString **outError, NSInteger *outCode)
{
    Class connClass = NSClassFromString(@"NSXPCConnection");
    Class ifaceClass = NSClassFromString(@"NSXPCInterface");
    if (!connClass || !ifaceClass) {
        if (outError) *outError = @"NSXPCConnection 不可用";
        return NO;
    }
    id<AdLockXPCConnection> conn = [(id<AdLockXPCConnection>)[connClass alloc]
        initWithMachServiceName:kVoiceShortcutsService options:0];
    if (!conn) {
        if (outError) *outError = @"无法打开 com.apple.siri.VoiceShortcuts.xpc";
        return NO;
    }
    Protocol *real = useLocalProtocol ? nil
        : NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface");
    id<AdLockXPCInterface> iface = [(id<AdLockXPCInterface>)ifaceClass
        interfaceWithProtocol:real ?: @protocol(AdLockVoiceShortcuts)];
    if (!real) {
        // With our own protocol declaration the reply class must be
        // allow-listed explicitly, or decoding the wrapper fails.
        Class wrapper = NSClassFromString(@"FPSandboxingURLWrapper");
        SEL resolve = @selector(resolveBookmarkData:completion:);
        if (wrapper) {
            NSSet *existing = [iface classesForSelector:resolve argumentIndex:0 ofReply:YES];
            NSMutableSet *allowed = existing ? [existing mutableCopy] : [NSMutableSet set];
            [allowed addObject:wrapper];
            [iface setClasses:allowed forSelector:resolve argumentIndex:0 ofReply:YES];
        }
    }
    conn.remoteObjectInterface = iface;
    const void *identity = (__bridge const void *)(id)conn;
    [conn setInterruptionHandler:^{}];
    [conn setInvalidationHandler:^{
        NSRecursiveLock *lock = adlock_lock();
        [lock lock];
        if ((__bridge const void *)gConnection == identity) {
            gConnection = nil;
            gConnected = NO;
        }
        [lock unlock];
    }];
    [conn resume];

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL replied = NO;
    __block NSError *xpcError = nil;
    id<AdLockVoiceShortcuts> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *error) {
        if (!xpcError) xpcError = error;
        dispatch_semaphore_signal(sem);
    }];
    @try {
        [proxy resolveBookmarkData:adlock_outgoing_bookmark(selfBookmark, YES)
                        completion:^(FPSandboxingURLWrapper *__unused wrapper,
                                     NSData *__unused reply, NSError *error) {
            replied = YES;
            if (error && !xpcError) xpcError = error;
            dispatch_semaphore_signal(sem);
        }];
    } @catch (NSException *ex) {
        if (outError) *outError = [NSString stringWithFormat:@"resolveBookmarkData 异常：%@",
                                   ex.reason ?: ex.name];
        [conn invalidate];
        return NO;
    }
    BOOL timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
                                            (int64_t)(kProbeTimeout * NSEC_PER_SEC))) != 0;
    if (timedOut || !replied || xpcError) {
        if (outCode) *outCode = xpcError ? xpcError.code : (timedOut ? -1001 : -1);
        if (outError) {
            *outError = timedOut ? @"VoiceShortcuts XPC 超时（3 秒）"
                : xpcError ? [NSString stringWithFormat:@"%@ (%ld)", xpcError.domain, (long)xpcError.code]
                           : @"VoiceShortcuts XPC 无回复";
        }
        [conn invalidate];
        return NO;
    }
    if (outConnection) *outConnection = (id)conn;
    return YES;
}

// Single-flight connect: concurrent grants wait for the attempt in flight
// instead of each probing (and a late failure must not mark us
// disconnected after another caller succeeded).
static BOOL adlock_connect(NSString **outError);

static BOOL adlock_connect_attempt(NSString **outError)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    uint64_t generation = gConnectGeneration;
    [lock unlock];

    adlock_load_frameworks();
    NSString *tmp = NSTemporaryDirectory() ?: NSHomeDirectory();
    NSData *selfBookmark = adlock_bookmark_for_path(tmp, NULL);
    if (!selfBookmark.length) {
        adlock_set_status(@"连接失败：无法为 App 自身目录创建书签");
        if (outError) *outError = @"self bookmark failed";
        return NO;
    }

    id conn = nil;
    NSString *error = nil;
    NSInteger code = 0;
    BOOL ok = adlock_probe_connection(NO, selfBookmark, &conn, &error, &code);
    if (!ok) {
        // A cold siriactionsd can cut the first connection; retry once,
        // then once with the local protocol declaration.
        usleep(code == 4097 ? 150000 : 300000);
        ok = adlock_probe_connection(NO, selfBookmark, &conn, &error, &code);
        if (!ok) ok = adlock_probe_connection(YES, selfBookmark, &conn, &error, &code);
    }

    if (!ok) {
        BOOL refused = [error hasPrefix:@"NSCocoaErrorDomain"] && code == 4097;
        BOOL eperm = [error hasPrefix:@"NSPOSIXErrorDomain"] && code == EPERM;
        NSString *hint = @"";
        if (refused) {
            NSString *source = nil;
            NSString *seen = adlock_service_seen_bundle_id(&source);
            NSString *installed = NSBundle.mainBundle.bundleIdentifier ?: @"";
            hint = (seen.length && ![seen isEqualToString:installed])
                ? [NSString stringWithFormat:@"；签名识别为 %@，与安装的 %@ 不一致，请用保持 Bundle ID 一致的方式重签",
                   seen, installed]
                : @"；签名与安装一致时多为 siriactionsd 卡住，重启设备后再试";
        } else if (eperm) {
            hint = @"；服务拒绝自身目录，多为 siriactionsd 卡住，重启设备后再试";
        }
        NSString *detail = [NSString stringWithFormat:@"%@ [siri=%d dev=%d%@]",
                            error ?: @"VoiceShortcuts XPC 失败",
                            adlock_bool_entitlement(@"com.apple.developer.siri") ? 1 : 0,
                            adlock_bool_entitlement(@"get-task-allow") ? 1 : 0, hint];
        adlock_set_status([@"连接失败：" stringByAppendingString:detail]);
        if (outError) *outError = detail;
        [lock lock];
        if (gConnectGeneration == generation) {
            gLastConnectFailure = CFAbsoluteTimeGetCurrent();
            gLastConnectDetail = detail;
            gConnected = NO;
            if (refused || eperm) gXPCRejected = YES;
        }
        [lock unlock];
        return NO;
    }

    [lock lock];
    BOOL current = gConnectGeneration == generation;
    id replaced = nil;
    if (current) {
        if (gConnection != conn) replaced = gConnection;
        gConnection = conn;
        gConnected = YES;
        gXPCRejected = NO;
        gLastConnectFailure = 0;
        gLastConnectDetail = nil;
    }
    [lock unlock];
    if (!current) {
        adlock_close_connection(conn);
        if (outError) *outError = @"连接期间状态被重置";
        return NO;
    }
    adlock_close_connection(replaced);
    return YES;
}

static BOOL adlock_connect(NSString **outError)
{
    static NSCondition *gate;
    static BOOL connecting;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gate = [NSCondition new]; });

    [gate lock];
    while (connecting) [gate wait];
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    BOOL known = NO, knownOK = NO;
    NSString *knownError = nil;
    if (gConnected && gConnection) {
        known = YES; knownOK = YES;
    } else if (gLastConnectFailure &&
               CFAbsoluteTimeGetCurrent() - gLastConnectFailure < kConnectRetryDelay) {
        known = YES; knownOK = NO; knownError = gLastConnectDetail;
    }
    [lock unlock];
    if (known) {
        [gate unlock];
        if (!knownOK && outError) *outError = knownError ?: @"VoiceShortcuts XPC 不可用";
        return knownOK;
    }
    connecting = YES;
    [gate unlock];

    NSString *error = nil;
    BOOL ok = NO;
    @try {
        ok = adlock_connect_attempt(&error);
    } @finally {
        [gate lock];
        connecting = NO;
        [gate broadcast];
        [gate unlock];
    }
    if (!ok && outError) *outError = error ?: @"VoiceShortcuts XPC 不可用";
    return ok;
}

// One synchronous resolveBookmarkData round trip. Returns the scope token
// (sandbox extension bytes) and the path the daemon resolved to.
static BOOL adlock_resolve_bookmark(NSData *bm, NSString **outPath, NSData **outScope,
                                    NSString **outError)
{
    if (outPath) *outPath = nil;
    if (outScope) *outScope = nil;
    if (!bm.length) {
        if (outError) *outError = @"空书签";
        return NO;
    }
    if (!adlock_connect(outError)) return NO;
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    id<AdLockXPCConnection> connection = gConnection;
    [lock unlock];
    if (!connection) {
        if (outError) *outError = @"无 VoiceShortcuts 连接";
        return NO;
    }

    __block NSData *scope = nil;
    __block NSString *path = nil;
    __block NSData *promiseScope = nil;
    __block NSData *originalScope = nil;
    __block NSError *resolveError = nil;
    __block NSString *kvcError = nil;
    __block NSError *connectionError = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    // A proxy of its own, so a service dying mid-call is noticed at once
    // instead of only by timeout.
    id<AdLockVoiceShortcuts> proxy = [connection remoteObjectProxyWithErrorHandler:^(NSError *error) {
        connectionError = error;
        dispatch_semaphore_signal(sem);
    }];
    @try {
        [proxy resolveBookmarkData:adlock_outgoing_bookmark(bm, NO)
                        completion:^(FPSandboxingURLWrapper *wrapper, NSData *__unused reply, NSError *error) {
            id w = (id)wrapper;
            if (w) {
                // Reply comes from another process: type-check everything,
                // and read optional keys separately so a missing one on an
                // older release cannot throw away the token itself.
                @try {
                    id t = [w valueForKey:@"scope"];
                    if ([t isKindOfClass:NSData.class]) scope = t;
                    id u = [w valueForKey:@"url"];
                    if ([u isKindOfClass:NSURL.class]) path = [u path];
                } @catch (NSException *ex) {
                    kvcError = ex.reason;
                }
                @try {
                    id p = [w valueForKey:@"promiseScope"];
                    if ([p isKindOfClass:NSData.class]) promiseScope = p;
                } @catch (NSException *__unused ex) {}
                @try {
                    id o = [[w valueForKey:@"originalDocumentURLWrapper"] valueForKey:@"scope"];
                    if ([o isKindOfClass:NSData.class]) originalScope = o;
                } @catch (NSException *__unused ex) {}
            }
            if (error) resolveError = error;
            dispatch_semaphore_signal(sem);
        }];
    } @catch (NSException *ex) {
        if (outError) *outError = [NSString stringWithFormat:@"resolveBookmarkData 异常：%@",
                                   ex.reason ?: ex.name];
        return NO;
    }
    BOOL timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
                                            (int64_t)(kResolveTimeout * NSEC_PER_SEC))) != 0;
    if (timedOut || connectionError) {
        NSString *reason = timedOut
            ? [NSString stringWithFormat:@"%.0f 秒无回复", kResolveTimeout]
            : [NSString stringWithFormat:@"%@ %ld", connectionError.domain, (long)connectionError.code];
        [lock lock];
        if ((id)gConnection == (id)connection) gConnection = nil;
        gConnected = NO;
        gLastConnectFailure = CFAbsoluteTimeGetCurrent();
        gLastConnectDetail = [@"连接丢失：" stringByAppendingString:reason];
        if ([connectionError.domain isEqualToString:NSCocoaErrorDomain] && connectionError.code == 4097)
            gXPCRejected = YES;
        [lock unlock];
        [connection invalidate];
        adlock_set_status([@"连接丢失：" stringByAppendingString:reason]);
        if (outError) *outError = reason;
        return NO;
    }
    if (promiseScope.length) adlock_hold_extra_extension(adlock_consume_scope(promiseScope));
    if (originalScope.length) adlock_hold_extra_extension(adlock_consume_scope(originalScope));
    if (!scope.length) {
        if (outError) {
            *outError = kvcError.length ? kvcError
                : resolveError ? [NSString stringWithFormat:@"%@ %ld", resolveError.domain, (long)resolveError.code]
                               : @"回复中无 scope token";
        }
        return NO;
    }
    if (outPath) *outPath = path;
    if (outScope) *outScope = scope;
    return YES;
}
#endif // ADLOCK_ON_DEVICE

#pragma mark - Grant routes

#if ADLOCK_ON_DEVICE

// Forges fp:/<blob>/<provider>//<item> into the carrier bookmark, resolves
// it and consumes the token. Domain is empty for both providers used here.
static int64_t adlock_resolve_item(NSString *provider, NSString *item,
                                   NSString **outPath, NSString **outError)
{
    if (outPath) *outPath = nil;
    NSData *carrier = nil;
    NSString *blob = nil;
    if (!adlock_current_carrier(&carrier, &blob)) {
        if (outError) *outError = @"no carrier";
        return AdLockGrantErrorNoToken;
    }
    NSString *identifier = [NSString stringWithFormat:@"fp:/%@/%@//%@", blob, provider, item];
    NSData *forged = adlock_bm_rebuild(carrier, kBookmarkKeyFileProviderID,
                                       [identifier dataUsingEncoding:NSUTF8StringEncoding],
                                       kBookmarkTypeString, nil);
    if (!forged) {
        if (outError) *outError = @"bookmark rebuild failed";
        return AdLockGrantErrorNoToken;
    }
    NSString *resolved = nil;
    NSData *scope = nil;
    if (!adlock_resolve_bookmark(forged, &resolved, &scope, outError))
        return AdLockGrantErrorNoToken;
    int64_t handle = adlock_consume_scope(scope);
    if (handle < 0) {
        if (outError) *outError = @"token could not be consumed";
        return AdLockGrantErrorTokenUnusable;
    }
    if (outPath) *outPath = resolved;
    return handle;
}

static int64_t adlock_try_photos(NSString *canonical, NSString **outError)
{
    NSString *item = adlock_photos_item(canonical);
    if (!item) {
        if (outError) *outError = @"photos: unsupported";
        return AdLockGrantErrorUnsupportedPath;
    }
    int64_t handle = adlock_resolve_item(kPhotosProvider, item, NULL, outError);
    if (handle < 0) {
        if (outError && !*outError) *outError = @"photos: refused";
        return handle;
    }
    if (!adlock_path_openable(canonical)) {
        adlock_release_handle(handle);
        if (outError) *outError = @"photos: token did not open the path";
        return AdLockGrantErrorTokenUnusable;
    }
    return handle;
}

// Inode for the LocalStorage fid route. lstat first; when metadata is not
// readable, walk down from /private/var/mobile granting each parent so the
// next component can be listed. The boot inode itself is found by probing
// fid=1..512 under a wall-clock budget, as in the reference implementation.
static unsigned long long adlock_inode_for_path(NSString *canonical)
{
    struct stat st;
    if (lstat(canonical.fileSystemRepresentation, &st) == 0 && st.st_ino)
        return (unsigned long long)st.st_ino;

    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    if (!gKnownInodes) gKnownInodes = [NSMutableDictionary new];
    NSNumber *known = gKnownInodes[canonical];
    [lock unlock];
    if (known.unsignedLongLongValue) return known.unsignedLongLongValue;

    unsigned long long currentInode = 0;
    NSString *currentPath = nil;
    struct stat bootStat;
    if (lstat(kMobileRoot.fileSystemRepresentation, &bootStat) == 0 && bootStat.st_ino) {
        currentInode = (unsigned long long)bootStat.st_ino;
        currentPath = kMobileRoot;
    } else {
        [lock lock];
        NSNumber *bootKnown = gKnownInodes[kMobileRoot];
        [lock unlock];
        if (bootKnown.unsignedLongLongValue) {
            currentInode = bootKnown.unsignedLongLongValue;
            currentPath = kMobileRoot;
        }
    }
    if (!currentPath) {
        CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + kResolveTimeout;
        for (unsigned long long i = 1; i <= 512; i++) {
            if (CFAbsoluteTimeGetCurrent() > deadline) break;
            NSString *resolved = nil;
            int64_t handle = adlock_resolve_item(kLocalStorageProvider,
                                                 [NSString stringWithFormat:@"fid=%llu", i],
                                                 &resolved, NULL);
            if (handle < 0) continue;
            BOOL match = [adlock_standardized(resolved ?: @"") isEqualToString:kMobileRoot];
            adlock_release_handle(handle);
            if (match) {
                currentInode = i;
                currentPath = kMobileRoot;
                break;
            }
        }
        if (!currentPath) return 0;
        [lock lock];
        gKnownInodes[kMobileRoot] = @(currentInode);
        [lock unlock];
    }

    NSArray<NSString *> *components = canonical.pathComponents;
    NSUInteger start = currentPath.pathComponents.count;
    for (NSUInteger i = start; i < components.count; i++) {
        NSString *want = components[i];
        NSString *nextPath = [currentPath stringByAppendingPathComponent:want];
        [lock lock];
        NSNumber *step = gKnownInodes[nextPath];
        [lock unlock];
        unsigned long long nextInode = step.unsignedLongLongValue;
        if (!nextInode) {
            struct stat child;
            if (lstat(nextPath.fileSystemRepresentation, &child) == 0 && child.st_ino)
                nextInode = (unsigned long long)child.st_ino;
        }
        if (!nextInode) {
            int64_t parent = adlock_resolve_item(kLocalStorageProvider,
                                                 [NSString stringWithFormat:@"fid=%llu", currentInode],
                                                 NULL, NULL);
            if (parent < 0) return 0;
            DIR *dir = opendir(currentPath.fileSystemRepresentation);
            if (!dir) { adlock_release_handle(parent); return 0; }
            struct dirent *entry;
            while ((entry = readdir(dir))) {
                if (!strcmp(entry->d_name, want.fileSystemRepresentation)) {
                    nextInode = (unsigned long long)entry->d_ino;
                    break;
                }
            }
            closedir(dir);
            adlock_release_handle(parent);
            if (!nextInode) return 0;
        }
        [lock lock];
        gKnownInodes[nextPath] = @(nextInode);
        [lock unlock];
        currentInode = nextInode;
        currentPath = nextPath;
    }
    return currentInode;
}

static int64_t adlock_try_fid(NSString *canonical, NSString **outError)
{
    unsigned long long inode = adlock_inode_for_path(canonical);
    if (!inode) {
        if (outError) *outError = @"fid: inode unknown";
        return AdLockGrantErrorTargetNotLocated;
    }
    int64_t handle = adlock_resolve_item(kLocalStorageProvider,
                                         [NSString stringWithFormat:@"fid=%llu", inode],
                                         NULL, outError);
    if (handle < 0) {
        if (outError && !*outError)
            *outError = [NSString stringWithFormat:@"fid=%llu refused", inode];
        return handle;
    }
    if (!adlock_path_openable(canonical)) {
        adlock_release_handle(handle);
        if (outError) *outError = [NSString stringWithFormat:@"fid=%llu token did not open the path", inode];
        return AdLockGrantErrorTokenUnusable;
    }
    return handle;
}

// Plain bookmark of the target itself. Needs no carrier and works on
// iOS 15–17; from iOS 18 the daemon refuses it for container paths, so on
// the iOS 27.3 target it is only a last resort after the forged routes.
static int64_t adlock_try_plain(NSString *canonical, NSString **outError)
{
    NSError *error = nil;
    NSData *bm = adlock_bookmark_for_path(canonical, &error);
    if (!bm) {
        if (outError) *outError = [NSString stringWithFormat:@"plain: bookmark failed (%@ %ld)",
                                   error.domain ?: @"?", (long)error.code];
        return AdLockGrantErrorNoToken;
    }
    NSData *scope = nil;
    if (!adlock_resolve_bookmark(bm, NULL, &scope, outError))
        return AdLockGrantErrorNoToken;
    int64_t handle = adlock_consume_scope(scope);
    if (handle < 0) {
        if (outError) *outError = @"plain: token could not be consumed";
        return AdLockGrantErrorTokenUnusable;
    }
    if (!adlock_path_openable(canonical)) {
        adlock_release_handle(handle);
        if (outError) *outError = @"plain: token did not open the path";
        return AdLockGrantErrorTokenUnusable;
    }
    return handle;
}

static BOOL adlock_path_recently_failed(NSString *path, int64_t *outCode)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    NSArray<NSNumber *> *record = gFailedPaths[path];
    BOOL recent = record &&
        CFAbsoluteTimeGetCurrent() - record[0].doubleValue < kPathFailureRetryDelay;
    if (recent && outCode) *outCode = record[1].longLongValue;
    [lock unlock];
    return recent;
}

static void adlock_note_path_failure(NSString *path, int64_t code)
{
    NSRecursiveLock *lock = adlock_lock();
    [lock lock];
    if (!gFailedPaths) gFailedPaths = [NSMutableDictionary new];
    if (gFailedPaths.count > 2048) [gFailedPaths removeAllObjects];
    gFailedPaths[path] = @[@(CFAbsoluteTimeGetCurrent()), @(code)];
    [lock unlock];
}

#endif // ADLOCK_ON_DEVICE

int64_t adlock_grant_path(NSString *path, BOOL write)
{
    (void)write; // intent only; see header
    NSString *canonical = adlock_normalized_supported_path(path);
    if (!canonical) {
        adlock_set_status([NSString stringWithFormat:@"路径不在允许范围内：%@", path ?: @"(nil)"]);
        return AdLockGrantErrorUnsupportedPath;
    }
#if !ADLOCK_ON_DEVICE
    adlock_set_status(@"模拟器上无法使用 hotd0g 授权");
    return AdLockGrantErrorServiceUnreachable;
#else
    int64_t cachedCode = AdLockGrantErrorNoToken;
    if (adlock_path_recently_failed(canonical, &cachedCode)) return cachedCode;

    NSString *connectError = nil;
    if (!adlock_connect(&connectError)) {
        adlock_note_path_failure(canonical, AdLockGrantErrorServiceUnreachable);
        return AdLockGrantErrorServiceUnreachable;
    }

    BOOL haveCarrier = adlock_current_carrier(NULL, NULL);
    NSString *photosError = nil, *fidError = nil, *plainError = nil;
    int64_t handle = AdLockGrantErrorNoToken;
    if (haveCarrier) {
        handle = adlock_try_photos(canonical, &photosError);
        if (handle < 0) handle = adlock_try_fid(canonical, &fidError);
    } else {
        photosError = fidError = @"no carrier";
    }
    if (handle < 0) handle = adlock_try_plain(canonical, &plainError);

    if (handle >= 0) {
        adlock_set_status([NSString stringWithFormat:@"已授权（%@）",
                           canonical.lastPathComponent ?: canonical]);
        return handle;
    }
    int64_t code = handle < 0 ? handle : AdLockGrantErrorNoToken;
    adlock_note_path_failure(canonical, code);
    if (!haveCarrier &&
        NSProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 18) {
        adlock_set_status(@"无 FileProvider carrier，且当前系统拒绝 plain bookmark 路由；"
                          "请选择“我的 iPhone”下或 iCloud Drive 中的文件夹");
    } else {
        adlock_set_status([NSString stringWithFormat:@"授权失败 %@（photos=%@，fid=%@，plain=%@）",
                           canonical, photosError ?: @"跳过",
                           fidError ?: @"跳过", plainError ?: @"跳过"]);
    }
    return code;
#endif
}

#pragma mark - Checked chmod

static BOOL adlock_chmod_fail(NSString **errorText, NSString *format, ...)
{
    if (errorText) {
        va_list args;
        va_start(args, format);
        *errorText = [[NSString alloc] initWithFormat:format arguments:args];
        va_end(args);
    }
    return NO;
}

// Opens a directory in one call and proves no symlink was followed: the
// opened directory's own path (F_GETPATH) must equal the requested one.
static int adlock_open_directory_checked(NSString *path)
{
    int fd = open(path.fileSystemRepresentation,
                  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    char real[MAXPATHLEN];
    if (fcntl(fd, F_GETPATH, real) != 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    NSString *got = [NSFileManager.defaultManager
        stringWithFileSystemRepresentation:real length:strlen(real)];
    if (!got || ![got.precomposedStringWithCanonicalMapping
                     isEqualToString:path.precomposedStringWithCanonicalMapping]) {
        close(fd);
        errno = ELOOP;
        return -1;
    }
    return fd;
}

// Opens the parent directory without following any symlink component:
// walk from "/" with O_SEARCH|O_NOFOLLOW per component. Ancestors of a
// container may refuse stepwise traversal even when a token covers the
// target, so a permission refusal falls back to the single checked open
// above (which still detects a symlinked ancestor via F_GETPATH). A
// symlink component itself yields ELOOP and is never fallen back over.
static int adlock_open_parent_no_links(NSString *parent)
{
    int fd = open("/", O_SEARCH | O_CLOEXEC);
    if (fd < 0) return -1;
    for (NSString *part in [parent componentsSeparatedByString:@"/"]) {
        if (!part.length) continue;
        if ([part isEqualToString:@"."] || [part isEqualToString:@".."]) {
            close(fd);
            errno = EINVAL;
            return -1;
        }
        int next = openat(fd, part.fileSystemRepresentation,
                          O_SEARCH | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        int err = errno;
        close(fd);
        if (next < 0) {
            if (err == EPERM || err == EACCES || err == EINVAL) {
                int single = adlock_open_directory_checked(parent);
                if (single >= 0) return single;
                errno = err;
                return -1;
            }
            errno = err;
            return -1;
        }
        fd = next;
    }
    // Reopen for reading through "." so the descriptor is a plain directory
    // descriptor usable with fstatat/openat on every release.
    int result = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int err = errno;
    close(fd);
    if (result < 0 && (err == EPERM || err == EACCES)) {
        int single = adlock_open_directory_checked(parent);
        if (single >= 0) return single;
    }
    if (result < 0) errno = err;
    return result;
}

BOOL adlock_checked_chmod(NSString *path, mode_t mode, NSString **errorText)
{
    NSString *canonical = adlock_normalized_supported_path(path);
    if (!canonical)
        return adlock_chmod_fail(errorText, @"路径不在允许范围内：%@", path ?: @"(nil)");
    if ([canonical isEqualToString:kContainersRoot] ||
        [canonical isEqualToString:kMediaRoot] ||
        [canonical isEqualToString:kLibraryRoot]) {
        return adlock_chmod_fail(errorText, @"拒绝修改根目录本身的权限：%@", canonical);
    }
    mode &= 0777;

    struct stat first;
    if (lstat(canonical.fileSystemRepresentation, &first) != 0)
        return adlock_chmod_fail(errorText, @"lstat 失败 %@：%s", canonical, strerror(errno));
    if (S_ISLNK(first.st_mode))
        return adlock_chmod_fail(errorText, @"拒绝符号链接：%@", canonical);
    if (!S_ISDIR(first.st_mode) && !S_ISREG(first.st_mode))
        return adlock_chmod_fail(errorText, @"只允许普通文件或目录：%@", canonical);
    if (first.st_uid != getuid())
        return adlock_chmod_fail(errorText, @"所有者 uid %u 不是当前用户 %u，无法改权限：%@",
                                 (unsigned)first.st_uid, (unsigned)getuid(), canonical);

    NSString *parent = canonical.stringByDeletingLastPathComponent;
    NSString *name = canonical.lastPathComponent;
    int parentFD = adlock_open_parent_no_links(parent);
    if (parentFD < 0)
        return adlock_chmod_fail(errorText, @"打开父目录失败 %@：%s", parent, strerror(errno));

    BOOL ok = NO;
    int fd = -1;
    struct stat atParent;
    if (fstatat(parentFD, name.fileSystemRepresentation, &atParent, AT_SYMLINK_NOFOLLOW) != 0) {
        adlock_chmod_fail(errorText, @"父目录中找不到目标 %@：%s", canonical, strerror(errno));
        goto done;
    }
    if (S_ISLNK(atParent.st_mode) ||
        atParent.st_dev != first.st_dev || atParent.st_ino != first.st_ino ||
        (atParent.st_mode & S_IFMT) != (first.st_mode & S_IFMT)) {
        adlock_chmod_fail(errorText, @"目标在检查期间被替换，拒绝操作：%@", canonical);
        goto done;
    }

    int flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    if (S_ISDIR(first.st_mode)) flags |= O_DIRECTORY;
    fd = openat(parentFD, name.fileSystemRepresentation, flags);
    if (fd < 0) {
        adlock_chmod_fail(errorText, @"打开目标失败 %@：%s", canonical, strerror(errno));
        goto done;
    }
    struct stat pinned;
    if (fstat(fd, &pinned) != 0 ||
        pinned.st_dev != first.st_dev || pinned.st_ino != first.st_ino ||
        (pinned.st_mode & S_IFMT) != (first.st_mode & S_IFMT)) {
        adlock_chmod_fail(errorText, @"打开的目标与检查的目标不一致，拒绝操作：%@", canonical);
        goto done;
    }

    // Preserve setuid/setgid/sticky; only rwx bits are ours to set.
    mode_t newMode = (mode_t)((pinned.st_mode & 07000) | mode);
    if (fchmod(fd, newMode) != 0) {
        adlock_chmod_fail(errorText, @"fchmod 失败 %@：%s", canonical, strerror(errno));
        goto done;
    }
    struct stat after;
    if (fstat(fd, &after) != 0 || (after.st_mode & 0777) != mode) {
        adlock_chmod_fail(errorText, @"权限修改后校验不一致 %@（期望 %03o，实际 %03o）",
                          canonical, (unsigned)mode,
                          (unsigned)(after.st_mode & 0777));
        goto done;
    }
    ok = YES;

done:
    if (fd >= 0) close(fd);
    close(parentFD);
    return ok;
}
