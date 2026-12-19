// SPDX-License-Identifier: GPL-3.0-or-later
// AdLock (com.muzifafa.adlock) — splash-ad scan + lock/restore engine.
//
// Provenance: locking model (clear contents, 0444 sentinel, directory 0555,
// single config file minimal payload + 0444, restore 0755/0644) derived
// from Erosion-CN's AdCacheBlockerView.swift (GPL-3.0); original
// re-implementation for AdLock. All filesystem work happens while
// HotdogAccessProvider grants for the container (and target) are alive.

import Darwin
import Foundation

// MARK: - Models

struct AdTarget: Identifiable, Sendable, Equatable {
    var id: String { path }
    /// Canonical absolute path of the directory/file to lock.
    let path: String
    let containerRoot: String
    let containerIdentifier: String?
    let isAppGroup: Bool
    /// Path relative to the container root, for display.
    let relativePath: String
    let label: String
    let isDirectory: Bool
    var isCustom: Bool
    var isWhitelisted: Bool
    var sizeBytes: Int64
    /// POSIX permission bits (0o777 mask) at last inspection.
    var mode: Int
    var hasSentinel: Bool

    var isReadOnly: Bool { (mode & 0o222) == 0 }
    /// Fully locked: read-only, and directories also carry the sentinel.
    var isFullyLocked: Bool { isReadOnly && (!isDirectory || hasSentinel) }
    /// Needs a lock (or sentinel hardening) action, ignoring whitelist.
    var needsLockAction: Bool { !isFullyLocked }
    var modeText: String { String(format: "%04o", mode) }
}

struct AdContainerEntry: Identifiable, Sendable, Equatable {
    var id: String { container.rootPath }
    let container: ContainerInfo
    var isWhitelisted: Bool
    var items: [AdTarget]

    var displayName: String { container.displayName }
    var identifier: String? { container.identifier }
}

struct AdOpResult: Sendable {
    let path: String
    let label: String
    let locked: Bool
    let success: Bool
    let message: String
    /// Post-operation state when known.
    let mode: Int?
    let sizeBytes: Int64?
    let hasSentinel: Bool?
}

enum AdLockError: LocalizedError {
    case unsafePath(String)
    case notFound(String)
    case unsupportedType(String)
    case ownerMismatch(String)
    case grantFailed(String)
    case message(String)
    case posixFailed(String, Int32)

    var errorDescription: String? {
        switch self {
        case .unsafePath(let m): return "安全拦截：\(m)"
        case .notFound(let p): return "路径不存在或无法读取：\(p)"
        case .unsupportedType(let p): return "不支持的条目类型（符号链接/特殊文件已拦截）：\(p)"
        case .ownerMismatch(let m): return "所有者检查未通过：\(m)"
        case .grantFailed(let m): return "沙盒授权失败：\(m)"
        case .message(let m): return m
        case .posixFailed(let what, let code):
            return "\(what) 失败：\(String(cString: strerror(code))) (errno \(code))"
        }
    }
}

// MARK: - Engine

enum AdLockEngine {

    // MARK: Safety validation (pure path rules)

    /// Validates that a path may be locked/restored at all. Pure string
    /// checks; existence/type/owner are checked separately under a grant.
    /// Returns the canonical path and its container reference.
    static func validateTargetPath(_ raw: String,
                                   knownIdentifier: String?) throws
        -> (canonical: String, ref: AdPath.ContainerRef) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("/") else {
            throw AdLockError.unsafePath("必须是绝对路径：\(raw)")
        }
        let canon = AdPath.canonical(trimmed)
        guard let ref = AdPath.containerRef(forPath: canon) else {
            throw AdLockError.unsafePath("不在应用/AppGroup 容器内：\(canon)")
        }
        guard !ref.relativePath.isEmpty else {
            throw AdLockError.unsafePath("不能锁定容器根目录本身：\(canon)")
        }
        let relLower = ref.relativePath.lowercased()
        if AdRules.forbiddenRelativeRoots.contains(relLower) {
            throw AdLockError.unsafePath("危险根目录，禁止整目录锁定：\(ref.relativePath)")
        }
        let nameLower = AdPath.lastComponent(canon).lowercased()
        if AdRules.forbiddenTargetNames.contains(nameLower) {
            throw AdLockError.unsafePath("受保护目录名，禁止锁定：\(AdPath.lastComponent(canon))")
        }
        if nameLower.hasPrefix(".com.apple.") {
            throw AdLockError.unsafePath("系统元数据文件，禁止锁定：\(AdPath.lastComponent(canon))")
        }
        if nameLower == AdRules.sentinelName {
            throw AdLockError.unsafePath("不能直接锁定 sentinel 文件本身")
        }
        // Main preferences plist protection: inside Library/Preferences only
        // clearly ad/splash/launch-named files may ever be targets, and
        // never the app's own <BundleID>.plist.
        let parentName = AdPath.lastComponent(AdPath.parentPath(canon)).lowercased()
        if parentName == "preferences" {
            if let knownIdentifier,
               nameLower == knownIdentifier.lowercased() + ".plist" {
                throw AdLockError.unsafePath("主偏好配置 plist，禁止锁定：\(AdPath.lastComponent(canon))")
            }
            let looksAdRelated = nameLower.contains("ad")
                || nameLower.contains("splash") || nameLower.contains("launch")
            if !looksAdRelated {
                throw AdLockError.unsafePath("Preferences 内非广告文件，禁止锁定：\(AdPath.lastComponent(canon))")
            }
        }
        if let knownIdentifier {
            let selfBundleID = Bundle.main.bundleIdentifier ?? "com.muzifafa.adlock"
            if AdRules.shouldSkipContainer(identifier: knownIdentifier,
                                           isAppGroup: ref.isAppGroup,
                                           selfBundleID: selfBundleID) {
                throw AdLockError.unsafePath("系统/受保护容器，禁止修改：\(knownIdentifier)")
            }
        }
        return (canon, ref)
    }

    struct TargetStat: Sendable {
        let isDirectory: Bool
        let mode: Int
        let sizeBytes: Int64
        let ownerUID: uid_t
    }

    /// lstat-based checks: must exist, must be a regular file or directory
    /// (symlinks rejected), no symlinked intermediate component between the
    /// container root and the target, and owner must look like `mobile`
    /// (best effort: uid 501 or our own uid; root/system owners rejected).
    static func statTarget(canonical: String, ref: AdPath.ContainerRef) throws -> TargetStat {
        // Intermediate components must not be symlinks (escape prevention).
        var cursor = ref.rootPath
        for component in ref.relativePath.split(separator: "/").dropLast() {
            cursor = AdPath.joining(cursor, String(component))
            var st = stat()
            guard lstat(cursor, &st) == 0 else {
                throw AdLockError.notFound(cursor)
            }
            if (st.st_mode & S_IFMT) == S_IFLNK {
                throw AdLockError.unsafePath("路径中存在符号链接组件：\(cursor)")
            }
        }
        var st = stat()
        guard lstat(canonical, &st) == 0 else {
            throw AdLockError.notFound(canonical)
        }
        let fmt = st.st_mode & S_IFMT
        guard fmt == S_IFDIR || fmt == S_IFREG else {
            throw AdLockError.unsupportedType(canonical)
        }
        let uid = st.st_uid
        if uid != 501 && uid != getuid() {
            let ownerName = getpwuid(uid).map { String(cString: $0.pointee.pw_name) }
                ?? "uid \(uid)"
            throw AdLockError.ownerMismatch("\(canonical) 所有者为 \(ownerName)，不是 mobile")
        }
        return TargetStat(isDirectory: fmt == S_IFDIR,
                          mode: Int(st.st_mode) & 0o777,
                          sizeBytes: fmt == S_IFREG ? max(0, Int64(st.st_size)) : 0,
                          ownerUID: uid)
    }

    // MARK: Grant handling

    /// Runs `body` while grants for the container root (and, best effort,
    /// the target itself) are alive. The container grant is mandatory;
    /// a target-grant failure is tolerated because the container grant
    /// covers the subtree, and is reported via the returned note.
    private static func withGrants<T>(provider: HotdogAccessProvider,
                                      containerRoot: String,
                                      targetPath: String?,
                                      write: Bool,
                                      body: () throws -> T) throws -> T {
        let containerGrant: AccessGrant
        switch provider.grant(path: containerRoot, write: write) {
        case .success(let grant):
            containerGrant = grant
        case .failure(let error):
            throw AdLockError.grantFailed("\(containerRoot) — \(error.localizedDescription)")
        }
        defer { provider.release(containerGrant) }

        var targetGrant: AccessGrant?
        if let targetPath, targetPath != containerRoot {
            if case .success(let grant) = provider.grant(path: targetPath, write: write) {
                targetGrant = grant
            }
        }
        defer {
            if let targetGrant { provider.release(targetGrant) }
        }
        return try body()
    }

    // MARK: Scanning

    /// Full scan: enumerate containers, then shallow-scan each one and merge
    /// custom-path rules. Synchronous; call off the main thread.
    /// `progress(done, total)` is invoked from the calling queue.
    static func scan(provider: HotdogAccessProvider,
                     whitelist: WhitelistStore,
                     customRules: [CustomPathRule],
                     progress: @escaping (Int, Int) -> Void,
                     log: @escaping (String) -> Void) -> [AdContainerEntry] {
        let containers = ContainerCatalog.enumerate(provider: provider, log: log)
        progress(0, containers.count)
        var entries: [AdContainerEntry] = []
        entries.reserveCapacity(containers.count)

        for (index, container) in containers.enumerated() {
            let entry = scanContainer(provider: provider, container: container,
                                      whitelist: whitelist, log: log)
            entries.append(entry)
            progress(index + 1, containers.count)
        }

        mergeCustomRules(provider: provider, rules: customRules,
                         whitelist: whitelist, into: &entries, log: log)
        return sortedEntries(entries)
    }

    private static func sortedEntries(_ entries: [AdContainerEntry]) -> [AdContainerEntry] {
        entries.sorted { a, b in
            if a.items.isEmpty != b.items.isEmpty { return !a.items.isEmpty }
            if a.isWhitelisted != b.isWhitelisted { return !a.isWhitelisted }
            if a.items.count != b.items.count { return a.items.count > b.items.count }
            if a.container.isAppGroup != b.container.isAppGroup { return !a.container.isAppGroup }
            return a.displayName.localizedCaseInsensitiveCompare(b.displayName) == .orderedAscending
        }
    }

    private static func scanContainer(provider: HotdogAccessProvider,
                                      container: ContainerInfo,
                                      whitelist: WhitelistStore,
                                      log: @escaping (String) -> Void) -> AdContainerEntry {
        let containerWhitelisted = whitelist.isContainerWhitelisted(
            identifier: container.identifier, isAppGroup: container.isAppGroup)
        var items: [AdTarget] = []
        var seen = Set<String>()

        do {
            try withGrants(provider: provider, containerRoot: container.rootPath,
                           targetPath: nil, write: false) {
                // Per-app built-in paths (app containers with known ID only).
                if !container.isAppGroup, let identifier = container.identifier,
                   let specs = AdRules.perAppPaths[identifier]
                       ?? AdRules.perAppPaths.first(where: {
                           $0.key.caseInsensitiveCompare(identifier) == .orderedSame
                       })?.value {
                    for spec in specs {
                        let candidate = AdPath.canonical(
                            AdPath.joining(container.rootPath, spec.relativePath))
                        guard seen.insert(candidate).inserted else { continue }
                        if let target = inspectTarget(path: candidate, container: container,
                                                      label: spec.label, isCustom: false,
                                                      containerWhitelisted: containerWhitelisted,
                                                      whitelist: whitelist) {
                            items.append(target)
                        }
                    }
                }

                // AppGroup roots: shallow scan of the root itself, skipping
                // standard subdirectories (scanned separately below).
                if container.isAppGroup {
                    scanDirectory(dirPath: container.rootPath, container: container,
                                  depth: 1, maxDepth: AdRules.appGroupRootScanMaxDepth,
                                  skipStandardTopSubdirs: true,
                                  containerWhitelisted: containerWhitelisted,
                                  whitelist: whitelist, seen: &seen, into: &items)
                }

                // Standard shallow roots.
                for rootRel in AdRules.shallowScanRoots {
                    let rootPath = AdPath.joining(container.rootPath, rootRel)
                    var st = stat()
                    guard lstat(rootPath, &st) == 0,
                          (st.st_mode & S_IFMT) == S_IFDIR else { continue }
                    scanDirectory(dirPath: rootPath, container: container,
                                  depth: 1, maxDepth: AdRules.shallowScanMaxDepth,
                                  skipStandardTopSubdirs: false,
                                  containerWhitelisted: containerWhitelisted,
                                  whitelist: whitelist, seen: &seen, into: &items)
                }
            }
        } catch {
            log("扫描容器失败：\(container.displayName) — \(error.localizedDescription)")
        }

        items.sort {
            if $0.isCustom != $1.isCustom { return $0.isCustom }
            if $0.needsLockAction != $1.needsLockAction { return $0.needsLockAction }
            if $0.sizeBytes != $1.sizeBytes { return $0.sizeBytes > $1.sizeBytes }
            return $0.relativePath < $1.relativePath
        }
        return AdContainerEntry(container: container,
                                isWhitelisted: containerWhitelisted,
                                items: items)
    }

    /// Recursive shallow scan. Matched directories are recorded and not
    /// descended into; protected names are neither matched nor descended.
    private static func scanDirectory(dirPath: String,
                                      container: ContainerInfo,
                                      depth: Int,
                                      maxDepth: Int,
                                      skipStandardTopSubdirs: Bool,
                                      containerWhitelisted: Bool,
                                      whitelist: WhitelistStore,
                                      seen: inout Set<String>,
                                      into items: inout [AdTarget]) {
        guard depth <= maxDepth else { return }
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dirPath) else {
            return
        }
        for name in names {
            if name.hasPrefix(".") { continue } // hidden entries incl. sentinel
            let lower = name.lowercased()
            if skipStandardTopSubdirs, depth == 1,
               ["library", "documents", "tmp", "systemdata"].contains(lower) {
                continue
            }
            if AdRules.neverTouchNames.contains(lower) { continue }

            let childPath = AdPath.canonical(AdPath.joining(dirPath, name))
            if seen.contains(childPath) { continue }
            var st = stat()
            guard lstat(childPath, &st) == 0 else { continue }
            let fmt = st.st_mode & S_IFMT

            if fmt == S_IFREG {
                if let label = AdRules.classifyConfigFile(name: name),
                   let target = inspectTarget(path: childPath, container: container,
                                              label: label, isCustom: false,
                                              containerWhitelisted: containerWhitelisted,
                                              whitelist: whitelist) {
                    seen.insert(childPath)
                    items.append(target)
                }
                continue
            }
            guard fmt == S_IFDIR else { continue } // symlinks etc. skipped

            if let label = AdRules.classifyDirectory(name: name) {
                if let target = inspectTarget(path: childPath, container: container,
                                              label: label, isCustom: false,
                                              containerWhitelisted: containerWhitelisted,
                                              whitelist: whitelist) {
                    seen.insert(childPath)
                    items.append(target)
                }
                continue // never descend into a matched ad directory
            }
            if depth < maxDepth {
                scanDirectory(dirPath: childPath, container: container,
                              depth: depth + 1, maxDepth: maxDepth,
                              skipStandardTopSubdirs: false,
                              containerWhitelisted: containerWhitelisted,
                              whitelist: whitelist, seen: &seen, into: &items)
            }
        }
    }

    /// Builds an AdTarget if the path exists and passes safety checks.
    /// Must be called while a grant covering the container is alive.
    private static func inspectTarget(path: String,
                                      container: ContainerInfo,
                                      label: String,
                                      isCustom: Bool,
                                      containerWhitelisted: Bool,
                                      whitelist: WhitelistStore) -> AdTarget? {
        guard let (canon, ref) = try? validateTargetPath(
            path, knownIdentifier: container.identifier),
              let statInfo = try? statTarget(canonical: canon, ref: ref) else {
            return nil
        }
        let size: Int64
        let sentinel: Bool
        if statInfo.isDirectory {
            size = directorySize(atPath: canon, maxDepth: 6)
            sentinel = sentinelExists(inDirectory: canon)
        } else {
            size = statInfo.sizeBytes
            sentinel = false
        }
        return AdTarget(path: canon,
                        containerRoot: container.rootPath,
                        containerIdentifier: container.identifier,
                        isAppGroup: container.isAppGroup,
                        relativePath: ref.relativePath,
                        label: label,
                        isDirectory: statInfo.isDirectory,
                        isCustom: isCustom,
                        isWhitelisted: containerWhitelisted
                            || whitelist.isPathWhitelisted(canon),
                        sizeBytes: size,
                        mode: statInfo.mode,
                        hasSentinel: sentinel)
    }

    private static func mergeCustomRules(provider: HotdogAccessProvider,
                                         rules: [CustomPathRule],
                                         whitelist: WhitelistStore,
                                         into entries: inout [AdContainerEntry],
                                         log: @escaping (String) -> Void) {
        for rule in rules {
            guard let (canon, ref) = try? validateTargetPath(rule.path, knownIdentifier: nil) else {
                log("自定义路径已失效（安全校验未通过）：\(rule.path)")
                continue
            }
            let label = rule.note.isEmpty ? "自定义广告路径" : rule.note

            if let entryIdx = entries.firstIndex(where: { $0.container.rootPath == ref.rootPath }) {
                if let itemIdx = entries[entryIdx].items.firstIndex(where: { $0.path == canon }) {
                    entries[entryIdx].items[itemIdx].isCustom = true
                    continue
                }
                let container = entries[entryIdx].container
                let whitelisted = entries[entryIdx].isWhitelisted
                let target = try? withGrants(provider: provider,
                                             containerRoot: ref.rootPath,
                                             targetPath: canon, write: false) {
                    inspectTarget(path: canon, container: container, label: label,
                                  isCustom: true, containerWhitelisted: whitelisted,
                                  whitelist: whitelist)
                }
                if let target = target ?? nil {
                    entries[entryIdx].items.insert(target, at: 0)
                } else {
                    log("自定义路径不存在或无法读取：\(canon)")
                }
            } else {
                // Container was not enumerated (e.g. grant failed earlier or
                // it is an unknown/system-looking container). Try to build a
                // standalone entry so the custom target stays manageable,
                // but never for an identified system/protected container.
                var built: AdContainerEntry?
                do {
                    built = try withGrants(provider: provider, containerRoot: ref.rootPath,
                                           targetPath: canon, write: false) {
                        let (identifier, source) = ContainerCatalog.readIdentifier(
                            containerRoot: ref.rootPath, isAppGroup: ref.isAppGroup)
                        if let identifier,
                           AdRules.shouldSkipContainer(
                               identifier: identifier, isAppGroup: ref.isAppGroup,
                               selfBundleID: Bundle.main.bundleIdentifier ?? "com.muzifafa.adlock") {
                            return nil
                        }
                        let container = ContainerInfo(rootPath: ref.rootPath,
                                                      isAppGroup: ref.isAppGroup,
                                                      identifier: identifier,
                                                      identifierSource: source)
                        let whitelisted = whitelist.isContainerWhitelisted(
                            identifier: identifier, isAppGroup: ref.isAppGroup)
                        guard let target = inspectTarget(
                            path: canon, container: container, label: label,
                            isCustom: true, containerWhitelisted: whitelisted,
                            whitelist: whitelist) else { return nil }
                        return AdContainerEntry(container: container,
                                                isWhitelisted: whitelisted,
                                                items: [target])
                    }
                } catch {
                    log("自定义路径容器授权失败：\(canon) — \(error.localizedDescription)")
                }
                if let built {
                    entries.append(built)
                } else {
                    log("自定义路径未加入结果（不存在/受保护/授权失败）：\(canon)")
                }
            }
        }
    }

    // MARK: Custom-path validation (for the add-custom UI)

    /// Validates a manually entered absolute path under live grants.
    /// Returns the canonical path on success.
    static func validateCustomPath(provider: HotdogAccessProvider,
                                   rawPath: String) -> Result<String, Error> {
        do {
            let (canon, ref) = try validateTargetPath(rawPath, knownIdentifier: nil)
            // Reject identified system/protected containers too.
            let identifier: String? = try withGrants(
                provider: provider, containerRoot: ref.rootPath,
                targetPath: canon, write: false) {
                let (id, _) = ContainerCatalog.readIdentifier(
                    containerRoot: ref.rootPath, isAppGroup: ref.isAppGroup)
                if let id {
                    _ = try validateTargetPath(canon, knownIdentifier: id)
                }
                _ = try statTarget(canonical: canon, ref: ref)
                return id
            }
            _ = identifier
            return .success(canon)
        } catch {
            return .failure(error)
        }
    }

    // MARK: Lock / restore

    /// Locks or restores one target. Never throws; failure is reported in
    /// the result so batches can continue past individual failures.
    static func setLocked(provider: HotdogAccessProvider,
                          target: AdTarget,
                          locked: Bool) -> AdOpResult {
        func failure(_ message: String) -> AdOpResult {
            AdOpResult(path: target.path, label: target.label, locked: locked,
                       success: false, message: message,
                       mode: nil, sizeBytes: nil, hasSentinel: nil)
        }
        do {
            let (canon, ref) = try validateTargetPath(
                target.path, knownIdentifier: target.containerIdentifier)
            return try withGrants(provider: provider, containerRoot: ref.rootPath,
                                  targetPath: canon, write: true) {
                let statInfo = try statTarget(canonical: canon, ref: ref)
                if statInfo.isDirectory {
                    return try lockDirectory(provider: provider, path: canon, target: target, locked: locked)
                } else {
                    return try lockFile(provider: provider, path: canon, target: target, locked: locked)
                }
            }
        } catch {
            return failure(error.localizedDescription)
        }
    }

    /// Convenience for restoring a bare path (e.g. whitelist-by-path before
    /// any scan). Builds a minimal target from the path itself.
    static func restorePath(provider: HotdogAccessProvider, rawPath: String) -> AdOpResult {
        let canon = AdPath.canonical(rawPath)
        guard let ref = AdPath.containerRef(forPath: canon), !ref.relativePath.isEmpty else {
            return AdOpResult(path: canon, label: AdPath.lastComponent(canon),
                              locked: false, success: false,
                              message: "不在应用/AppGroup 容器内", mode: nil,
                              sizeBytes: nil, hasSentinel: nil)
        }
        var isDir = false
        // Best-effort type probe under grant; setLocked re-checks anyway.
        _ = try? withGrants(provider: provider, containerRoot: ref.rootPath,
                            targetPath: canon, write: false) {
            if let info = try? statTarget(canonical: canon, ref: ref) {
                isDir = info.isDirectory
            }
        }
        let target = AdTarget(path: canon, containerRoot: ref.rootPath,
                              containerIdentifier: nil, isAppGroup: ref.isAppGroup,
                              relativePath: ref.relativePath,
                              label: AdPath.lastComponent(canon),
                              isDirectory: isDir, isCustom: false, isWhitelisted: true,
                              sizeBytes: 0, mode: 0, hasSentinel: false)
        return setLocked(provider: provider, target: target, locked: false)
    }

    /// Sequential batch; one failure never stops the rest.
    /// `progress(done, total, lastResult)` fires on the calling queue.
    static func batch(provider: HotdogAccessProvider,
                      targets: [AdTarget],
                      locked: Bool,
                      progress: @escaping (Int, Int, AdOpResult) -> Void) -> [AdOpResult] {
        var results: [AdOpResult] = []
        results.reserveCapacity(targets.count)
        for (index, target) in targets.enumerated() {
            let result = setLocked(provider: provider, target: target, locked: locked)
            results.append(result)
            progress(index + 1, targets.count, result)
        }
        return results
    }

    private static func lockDirectory(provider: HotdogAccessProvider, path: String, target: AdTarget,
                                      locked: Bool) throws -> AdOpResult {
        let sentinelPath = AdPath.joining(path, AdRules.sentinelName)
        if locked {
            try chmodOrThrow(provider: provider, path, 0o755, what: "准备清理目录（chmod 0755）")
            let purgeFailures = purgeContents(ofDirectory: path)

            // 0-byte sentinel, 0444. A pre-existing symlink is removed
            // first; O_NOFOLLOW guards the create itself.
            var sSt = stat()
            if lstat(sentinelPath, &sSt) == 0, (sSt.st_mode & S_IFMT) == S_IFLNK {
                _ = unlink(sentinelPath)
            }
            let fd = Darwin.open(sentinelPath, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW,
                                 mode_t(0o644))
            guard fd >= 0 else {
                throw AdLockError.posixFailed("创建 sentinel", errno)
            }
            Darwin.close(fd)
            try chmodOrThrow(provider: provider, sentinelPath, 0o444, what: "sentinel chmod 0444")

            try chmodOrThrow(provider: provider, path, 0o555, what: "锁定目录（chmod 0555）")
            let verified = try verifiedMode(path)
            let ok = verified == 0o555 && purgeFailures == 0
            let message: String
            if verified != 0o555 {
                message = "权限校验不一致：实际 \(String(format: "%04o", verified))，期望 0555"
            } else if purgeFailures > 0 {
                message = "已锁定 0555 + sentinel，但有 \(purgeFailures) 项内容未能清空"
            } else {
                message = "已清空并锁定 0555 + sentinel 0444"
            }
            return AdOpResult(path: path, label: target.label, locked: true,
                              success: ok, message: message, mode: verified,
                              sizeBytes: directorySize(atPath: path, maxDepth: 6),
                              hasSentinel: sentinelExists(inDirectory: path))
        } else {
            try chmodOrThrow(provider: provider, path, 0o755, what: "恢复目录（chmod 0755）")
            var sSt = stat()
            if lstat(sentinelPath, &sSt) == 0 {
                if (sSt.st_mode & S_IFMT) == S_IFREG {
                    _ = chmod(sentinelPath, 0o644)
                }
                _ = unlink(sentinelPath)
            }
            let verified = try verifiedMode(path)
            let sentinelGone = !sentinelExists(inDirectory: path)
            return AdOpResult(path: path, label: target.label, locked: false,
                              success: verified == 0o755 && sentinelGone,
                              message: sentinelGone
                                  ? "已恢复 0755 并删除 sentinel"
                                  : "已恢复 0755，但 sentinel 未能删除",
                              mode: verified,
                              sizeBytes: directorySize(atPath: path, maxDepth: 6),
                              hasSentinel: !sentinelGone)
        }
    }

    private static func lockFile(provider: HotdogAccessProvider, path: String, target: AdTarget,
                                 locked: Bool) throws -> AdOpResult {
        if locked {
            try chmodOrThrow(provider: provider, path, 0o644, what: "准备修改文件（chmod 0644）")
            let payload = AdRules.minimalPayload(forFileName: AdPath.lastComponent(path))
            let fd = Darwin.open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW)
            guard fd >= 0 else {
                throw AdLockError.posixFailed("打开配置文件清空", errno)
            }
            var writeError: Int32 = 0
            if !payload.isEmpty {
                let written = payload.withUnsafeBytes { ptr -> Int in
                    guard let base = ptr.baseAddress else { return 0 }
                    return Darwin.write(fd, base, payload.count)
                }
                if written != payload.count { writeError = errno }
            }
            _ = fcntl(fd, F_FULLFSYNC)
            Darwin.close(fd)
            if writeError != 0 {
                throw AdLockError.posixFailed("写入最小合法内容", writeError)
            }
            try chmodOrThrow(provider: provider, path, 0o444, what: "锁定文件（chmod 0444）")
            let verified = try verifiedMode(path)
            var st = stat()
            let size = lstat(path, &st) == 0 ? max(0, Int64(st.st_size)) : 0
            return AdOpResult(path: path, label: target.label, locked: true,
                              success: verified == 0o444,
                              message: verified == 0o444
                                  ? "已写入最小合法内容并锁定 0444"
                                  : "权限校验不一致：实际 \(String(format: "%04o", verified))，期望 0444",
                              mode: verified, sizeBytes: size, hasSentinel: false)
        } else {
            try chmodOrThrow(provider: provider, path, 0o644, what: "恢复文件（chmod 0644）")
            let verified = try verifiedMode(path)
            var st = stat()
            let size = lstat(path, &st) == 0 ? max(0, Int64(st.st_size)) : target.sizeBytes
            return AdOpResult(path: path, label: target.label, locked: false,
                              success: verified == 0o644,
                              message: "已恢复 0644（原广告配置内容不会自动还原，App 会自行重建）",
                              mode: verified, sizeBytes: size, hasSentinel: false)
        }
    }

    // MARK: POSIX helpers (all assume a live grant)

    private static func chmodOrThrow(provider: HotdogAccessProvider,
                                     _ path: String, _ mode: mode_t,
                                     what: String) throws {
        do {
            try provider.checkedChmod(path: path, mode: mode)
        } catch {
            throw AdLockError.message("\(what)失败：\(error.localizedDescription)")
        }
    }

    private static func verifiedMode(_ path: String) throws -> Int {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            throw AdLockError.notFound(path)
        }
        return Int(st.st_mode) & 0o777
    }

    static func sentinelExists(inDirectory dir: String) -> Bool {
        var st = stat()
        let path = AdPath.joining(dir, AdRules.sentinelName)
        return lstat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG
    }

    /// Empties a directory without removing it and without following
    /// symlinks (symlink entries are unlinked, never traversed).
    /// Returns the number of entries that could not be removed.
    @discardableResult
    private static func purgeContents(ofDirectory dir: String) -> Int {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else {
            return 1
        }
        var failures = 0
        for name in names {
            let child = AdPath.joining(dir, name)
            var st = stat()
            guard lstat(child, &st) == 0 else { continue }
            let fmt = st.st_mode & S_IFMT
            if fmt == S_IFDIR {
                _ = chmod(child, 0o755)
                failures += purgeContents(ofDirectory: child)
                if rmdir(child) != 0 { failures += 1 }
            } else {
                // Regular files, symlinks, anything else: unlink the entry
                // itself. Make regular files writable first so a previous
                // 0444 sentinel does not block removal on strict setups.
                if fmt == S_IFREG { _ = chmod(child, 0o644) }
                if unlink(child) != 0 { failures += 1 }
            }
        }
        return failures
    }

    /// Recursive size with depth and entry caps so a pathological cache
    /// cannot stall a scan. Symlinks are not followed.
    static func directorySize(atPath path: String, maxDepth: Int) -> Int64 {
        var budget = 20_000
        return directorySize(atPath: path, depth: 0, maxDepth: maxDepth, budget: &budget)
    }

    private static func directorySize(atPath path: String, depth: Int,
                                      maxDepth: Int, budget: inout Int) -> Int64 {
        guard depth <= maxDepth, budget > 0 else { return 0 }
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: path) else {
            return 0
        }
        var total: Int64 = 0
        for name in names {
            if budget <= 0 { break }
            budget -= 1
            let child = AdPath.joining(path, name)
            var st = stat()
            guard lstat(child, &st) == 0 else { continue }
            let fmt = st.st_mode & S_IFMT
            if fmt == S_IFREG {
                total += max(0, Int64(st.st_size))
            } else if fmt == S_IFDIR, depth < maxDepth {
                total += directorySize(atPath: child, depth: depth + 1,
                                       maxDepth: maxDepth, budget: &budget)
            }
        }
        return total
    }
}
