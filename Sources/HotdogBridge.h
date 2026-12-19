//
//  HotdogBridge.h
//  AdLock (com.muzifafa.adlock)
//
//  SPDX-License-Identifier: GPL-3.0-or-later
//
//  Original, equivalent reimplementation written for AdLock's single purpose
//  (locking splash-ad caches). The technique is hotd0g by Simon Münch
//  (lostfnm), https://github.com/lostfnm/hotd0g, as implemented for file
//  access in WQ Files (kolbicz/WQFiles, WQHotdog.h/.m and WQAccess.h/.m,
//  GPL-3.0-or-later). No upstream file is copied here; the bookmark format
//  constants and provider identifiers below are facts of the mechanism that
//  any equivalent implementation must match byte-for-byte. See
//  docs/HOTDOG_BRIDGE_NOTES.md for provenance and unverified points.
//
//  Mechanism in one paragraph: siriactionsd vends
//  com.apple.siri.VoiceShortcuts.xpc, whose -resolveBookmarkData: converts a
//  caller-supplied bookmark into a sandbox extension without re-checking the
//  bookmark's FileProvider signature. Rewriting the FileProvider identifier
//  (bookmark record key 0x2070) of a genuine FileProvider "carrier" bookmark
//  to name a different provider/domain/item makes that provider resolve a
//  path outside its own tree. The daemon returns a sandbox-extension token;
//  consuming it yields a handle released with sandbox_extension_release.
//
//  Scope of this bridge is deliberately narrower than WQ Files: only paths
//  under /private/var/mobile/{Containers,Media,Library} are accepted, and
//  there is no automatic carrier discovery, no inode scan of containers, and
//  no MobileGestalt anything. Directory listing is left to Swift
//  FileManager once a grant is held.
//

#ifndef HotdogBridge_h
#define HotdogBridge_h

#import <Foundation/Foundation.h>
#include <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

/// Lifecycle state of the FileProvider carrier bookmark.
///
/// On iOS 18 and later (including the iOS 27.3 target) the forged-provider
/// routes need a carrier: any genuine FileProvider bookmark, for example a
/// folder picked under "On My iPhone" (LocalStorage) or in iCloud Drive
/// (CloudDocs). iCloud Drive is one possible source, not a requirement.
typedef NS_ENUM(NSInteger, AdLockCarrierState) {
    /// No carrier bookmark has been stored yet.
    AdLockCarrierStateNotSet = 0,
    /// A stored bookmark exists but no longer parses as a FileProvider
    /// bookmark (truncated, replaced, or its identifier record is gone).
    /// The user should pick the folder again.
    AdLockCarrierStateStaleBookmark = 1,
    /// A carrier is stored, but the VoiceShortcuts service refused the
    /// connection (XPC 4097 / EPERM). Common causes: the signing
    /// application-identifier does not match the installed bundle ID, iOS
    /// has not registered the app yet, or siriactionsd is stuck and needs a
    /// device restart. Cleared by the next successful connection or by
    /// setting a carrier again.
    AdLockCarrierStateXPCRejected = 2,
    /// A valid carrier bookmark is stored and the service has not refused
    /// us. This does not prove a grant will succeed; it means grants may be
    /// attempted.
    AdLockCarrierStateReady = 3,
};

/// Result of adlock_grant_path(). Non-negative values are consumed
/// sandbox-extension handles. Negative values are these codes.
typedef NS_ENUM(NSInteger, AdLockGrantError) {
    AdLockGrantErrorUnsupportedPath = -1, ///< Outside the three allowed roots.
    AdLockGrantErrorServiceUnreachable = -2, ///< VoiceShortcuts XPC unreachable/refused.
    AdLockGrantErrorTargetNotLocated = -3, ///< No inode could be found for the fid route.
    AdLockGrantErrorNoToken = -4, ///< No carrier, or the daemon returned no token.
    AdLockGrantErrorTokenUnusable = -5, ///< Token would not consume, or did not open the path.
};

/// Normalizes `path` to /private/var/... form (standardizing first, then
/// adding the /private prefix, so neither spelling is mangled) and returns
/// it if it is one of the allowed roots or below one; otherwise nil.
/// Allowed: /private/var/mobile/Containers, .../Media, .../Library.
/// Note /private/var/mobile itself is NOT allowed in AdLock.
NSString *_Nullable adlock_normalized_supported_path(NSString *path);

/// YES when adlock_normalized_supported_path() would return non-nil.
BOOL adlock_path_supported(NSString *path);

/// Stores the bookmark of a user-picked FileProvider folder/file as the
/// carrier. `url` is expected to come from UIDocumentPicker and may be
/// security-scoped; access is started for the duration of bookmark creation.
/// Only the bookmark data is persisted (UserDefaults); the picked item is
/// never read. Returns NO with a human-readable *errorText when the picked
/// item's bookmark carries no FileProvider identifier (pick a folder under
/// "On My iPhone" or iCloud Drive, not a plain local path).
BOOL adlock_set_carrier_url(NSURL *url, NSString *_Nullable *_Nullable errorText);

/// Forgets the stored carrier (memory and UserDefaults) and clears the
/// XPC-rejected flag and failure caches.
void adlock_clear_carrier(void);

/// Reloads the persisted carrier bookmark into memory and validates its
/// FileProvider identifier. Call once at launch; also done lazily on first
/// use. Returns YES when a valid carrier is available afterwards. A stored
/// bookmark that no longer validates is reported as
/// AdLockCarrierStateStaleBookmark and is NOT silently deleted, so the UI
/// can tell the user to pick again (adlock_clear_carrier removes it).
BOOL adlock_restore_carrier(void);

/// Current carrier state; local checks only, never an XPC round trip.
AdLockCarrierState adlock_carrier_state(void);

/// adlock_carrier_state() == AdLockCarrierStateReady.
BOOL adlock_carrier_ready(void);

/// Requests a sandbox extension covering `path` and consumes it.
/// Returns a handle >= 0, or a negative AdLockGrantError. Release the handle
/// with adlock_release_handle(). Blocking (XPC round trips, up to ~8 s per
/// attempt): call off the main thread.
///
/// `write` records caller intent only. The token the daemon vends is not
/// split into read/write variants by this mechanism, and a directory AdLock
/// itself locked to 0555 must still be grantable so it can be restored, so
/// writability of the mode bits is deliberately not enforced here; the
/// checked-chmod and file operations surface real permission errors.
int64_t adlock_grant_path(NSString *path, BOOL write);

/// Releases a handle from adlock_grant_path() via sandbox_extension_release
/// (resolved dynamically; no private framework is linked). Negative handles
/// are ignored.
void adlock_release_handle(int64_t handle);

/// Short user-facing status: carrier state plus the last failure detail.
/// Never nil.
NSString *adlock_status_text(void);

/// Multi-line diagnostic snapshot for a "copy diagnostics" UI: OS version,
/// bundle ID, carrier state, bookmark size (never its contents), last XPC
/// detail, signing-identity comparison, entitlement flags when readable.
/// Never nil. Local checks only.
NSString *adlock_diagnostics_text(void);

/// Changes the rwx bits of a regular file or directory under the allowed
/// roots, refusing to follow symlinks or act on a replaced path:
///   - the target is lstat()ed and must be a regular file or directory
///     owned by this process's uid;
///   - the parent directory is opened component-by-component with
///     O_SEARCH|O_NOFOLLOW (falling back to a single checked open whose
///     F_GETPATH must match exactly, for ancestors the sandbox will not let
///     us traverse stepwise);
///   - the final component is re-stat()ed through the parent descriptor
///     and opened with openat(O_NOFOLLOW); device/inode/type must match the
///     first lstat at every step;
///   - fchmod() is applied to that pinned descriptor, preserving
///     setuid/setgid/sticky bits, and the result is verified with fstat().
/// The three roots themselves are refused. `mode` is masked to 0777.
/// Returns NO with *errorText describing the refusal. The caller must
/// already hold a grant covering the path (or its parent).
BOOL adlock_checked_chmod(NSString *path, mode_t mode, NSString *_Nullable *_Nullable errorText);

NS_ASSUME_NONNULL_END

#endif /* HotdogBridge_h */
