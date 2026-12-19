// SPDX-License-Identifier: GPL-3.0-or-later
//
//  AccessProvider.swift
//  AdLock (com.muzifafa.adlock, App Group group.com.muzifafa.adlock)
//
//  Swift face of the hotd0g bridge (HotdogBridge.h/.m). The technique is
//  hotd0g by Simon Münch (lostfnm); see docs/HOTDOG_BRIDGE_NOTES.md for
//  provenance. This file assumes the app target's bridging header imports
//  HotdogBridge.h.
//
//  Threading: grant/listDirectory/checkedChmod block on XPC and filesystem
//  work — call them off the main thread. The handle cache is lock-guarded
//  and reference-counted, so concurrent grants of one path share a single
//  sandbox-extension handle and it is released only when the last grant is
//  released.

import Foundation

/// One held sandbox-extension grant. Release it through
/// `HotdogAccessProvider.release(_:)` exactly once.
struct AccessGrant: Equatable {
    /// Normalized /private/var/... path the grant covers.
    let path: String
    /// Consumed sandbox-extension handle (>= 0). Owned by the provider's
    /// cache; do not release it directly.
    let handle: Int64
    /// Caller intent recorded at grant time. The underlying token is not
    /// split into read/write variants (see HotdogBridge.h).
    let write: Bool
}

enum AccessError: LocalizedError, Equatable {
    case unsupportedPath(String)
    case carrierNotSet
    case carrierStale
    case serviceUnreachable(String)
    case targetNotLocated(String)
    case noToken(String)
    case tokenUnusable(String)
    case listFailed(path: String, message: String)
    case chmodFailed(path: String, message: String)
    case carrierRejected(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedPath(let path):
            return "路径不在 hotd0g 允许范围内（仅 Containers/Media/Library）：\(path)"
        case .carrierNotSet:
            return "carrier 未设置：请选择“我的 iPhone”下或 iCloud Drive 中的文件夹"
        case .carrierStale:
            return "carrier 书签已失效：请重新选择文件夹"
        case .serviceUnreachable(let detail):
            return "VoiceShortcuts 服务不可达：\(detail)"
        case .targetNotLocated(let path):
            return "无法定位目标（inode 未知）：\(path)"
        case .noToken(let detail):
            return "未获得授权 token：\(detail)"
        case .tokenUnusable(let detail):
            return "授权 token 不可用：\(detail)"
        case .listFailed(let path, let message):
            return "列目录失败 \(path)：\(message)"
        case .chmodFailed(let path, let message):
            return "改权限失败 \(path)：\(message)"
        case .carrierRejected(let message):
            return message
        }
    }
}

final class HotdogAccessProvider {
    static let shared = HotdogAccessProvider()

    private struct CacheEntry {
        var handle: Int64
        var write: Bool
        var refCount: Int
    }

    private let lock = NSLock()
    private var cache: [String: CacheEntry] = [:]

    init() {
        // Restore the persisted carrier bookmark at launch; validation is
        // local (no XPC), so this is safe on the main thread.
        _ = adlock_restore_carrier()
    }

    deinit {
        lock.lock()
        let handles = cache.values.map(\.handle)
        cache.removeAll()
        lock.unlock()
        handles.forEach { adlock_release_handle($0) }
    }

    // MARK: - Carrier

    /// True when grants may be attempted: a valid carrier is stored and the
    /// service has not refused us. Before iOS 18 the plain-bookmark route
    /// needs no carrier, so that counts as ready too. The iOS 27.3 target
    /// always needs the carrier. iCloud Drive is only one possible carrier
    /// source; a folder under "On My iPhone" works the same.
    var carrierReady: Bool {
        if adlock_carrier_ready() { return true }
        return ProcessInfo.processInfo.operatingSystemVersion.majorVersion < 18
    }

    /// Raw carrier state for UI that distinguishes the failure modes.
    var carrierState: AdLockCarrierState {
        adlock_carrier_state()
    }

    var statusText: String {
        adlock_status_text()
    }

    var diagnosticsText: String {
        adlock_diagnostics_text()
    }

    /// Stores the document-picker folder as the FileProvider carrier.
    /// `url` may be security-scoped; the bridge starts access while making
    /// the bookmark and persists only the bookmark data.
    func setCarrier(url: URL) throws {
        var errorText: NSString?
        guard adlock_set_carrier_url(url, &errorText) else {
            throw AccessError.carrierRejected(errorText as String? ?? "carrier 设置失败")
        }
    }

    func clearCarrier() {
        adlock_clear_carrier()
    }

    // MARK: - Grants

    /// Requests (or reuses) a sandbox extension covering `path`.
    /// Blocking: call off the main thread.
    func grant(path: String, write: Bool) -> Result<AccessGrant, Error> {
        guard let canonical = adlock_normalized_supported_path(path) else {
            return .failure(AccessError.unsupportedPath(path))
        }

        lock.lock()
        if var entry = cache[canonical] {
            entry.refCount += 1
            entry.write = entry.write || write
            cache[canonical] = entry
            lock.unlock()
            return .success(AccessGrant(path: canonical, handle: entry.handle, write: write))
        }
        lock.unlock()

        // XPC happens outside the lock so other paths are not stalled.
        let handle = adlock_grant_path(canonical, write)
        guard handle >= 0 else {
            return .failure(Self.mapGrantError(handle, path: canonical))
        }

        lock.lock()
        if var entry = cache[canonical] {
            // Another caller won the race; keep its handle, drop ours.
            entry.refCount += 1
            entry.write = entry.write || write
            cache[canonical] = entry
            lock.unlock()
            adlock_release_handle(handle)
            return .success(AccessGrant(path: canonical, handle: entry.handle, write: write))
        }
        cache[canonical] = CacheEntry(handle: handle, write: write, refCount: 1)
        lock.unlock()
        return .success(AccessGrant(path: canonical, handle: handle, write: write))
    }

    /// Releases one grant. The underlying handle is returned to the kernel
    /// only when the last grant for that path is released. Releasing a
    /// grant twice, or one from another provider, is a no-op beyond the
    /// first matching release.
    func release(_ grant: AccessGrant) {
        lock.lock()
        guard var entry = cache[grant.path], entry.handle == grant.handle else {
            lock.unlock()
            return
        }
        entry.refCount -= 1
        if entry.refCount > 0 {
            cache[grant.path] = entry
            lock.unlock()
            return
        }
        cache.removeValue(forKey: grant.path)
        lock.unlock()
        adlock_release_handle(entry.handle)
    }

    /// Lists a directory after granting it, via FileManager. Returns full
    /// child paths, sorted. Blocking: call off the main thread.
    func listDirectory(path: String) -> Result<[String], Error> {
        switch grant(path: path, write: false) {
        case .failure(let error):
            return .failure(error)
        case .success(let grant):
            defer { release(grant) }
            do {
                let names = try FileManager.default.contentsOfDirectory(atPath: grant.path)
                let children = names
                    .map { (grant.path as NSString).appendingPathComponent($0) }
                    .sorted()
                return .success(children)
            } catch {
                return .failure(AccessError.listFailed(path: grant.path,
                                                       message: error.localizedDescription))
            }
        }
    }

    /// Checked chmod (no symlink following, no acting on a replaced path;
    /// see HotdogBridge.h). Holds a grant for the path while chmod runs.
    /// `mode` is masked to 0o777 by the bridge.
    func checkedChmod(path: String, mode: mode_t) throws {
        switch grant(path: path, write: true) {
        case .failure(let error):
            throw error
        case .success(let grant):
            defer { release(grant) }
            var errorText: NSString?
            guard adlock_checked_chmod(grant.path, mode, &errorText) else {
                throw AccessError.chmodFailed(path: grant.path,
                                              message: errorText as String? ?? "未知错误")
            }
        }
    }

    // MARK: - Error mapping

    private static func mapGrantError(_ code: Int64, path: String) -> AccessError {
        switch AdLockGrantError(rawValue: Int(code)) {
        case .unsupportedPath:
            return .unsupportedPath(path)
        case .serviceUnreachable:
            return .serviceUnreachable(adlock_status_text())
        case .targetNotLocated:
            return .targetNotLocated(path)
        case .tokenUnusable:
            return .tokenUnusable(adlock_status_text())
        case .noToken, .none:
            // Distinguish "pick a carrier" from a daemon refusal so the UI
            // can route the user to setup instead of showing a dead end.
            switch adlock_carrier_state() {
            case .notSet:
                return .carrierNotSet
            case .staleBookmark:
                return .carrierStale
            case .xpcRejected:
                return .serviceUnreachable(adlock_status_text())
            case .ready:
                return .noToken(adlock_status_text())
            @unknown default:
                return .noToken(adlock_status_text())
            }
        }
    }
}
