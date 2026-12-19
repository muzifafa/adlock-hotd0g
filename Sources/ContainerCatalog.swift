// SPDX-License-Identifier: GPL-3.0-or-later
// AdLock (com.muzifafa.adlock) — App/AppGroup container enumeration.
//
// Access goes through HotdogAccessProvider (subtask A): every directory read
// happens while the corresponding AccessGrant handle is alive, and grants
// are released in reverse order. Container identity is read from the
// container-manager metadata plist, with xattr and preferences-filename
// fallbacks, because the exact metadata layout varies across iOS versions.

import Darwin
import Foundation

struct ContainerInfo: Identifiable, Sendable, Equatable {
    var id: String { rootPath }
    /// Canonical container root, e.g.
    /// /private/var/mobile/Containers/Data/Application/<UUID>
    let rootPath: String
    let isAppGroup: Bool
    /// Bundle ID (app containers) or AppGroup ID (shared containers).
    /// nil when no metadata source yielded an identifier.
    let identifier: String?
    /// How the identifier was found, for diagnostics ("metadata-plist",
    /// "xattr", "preferences-name", "unknown").
    let identifierSource: String

    var displayName: String {
        if let identifier {
            return AdRules.displayName(forIdentifier: identifier, isAppGroup: isAppGroup)
        }
        let uuid = AdPath.lastComponent(rootPath)
        let short = String(uuid.prefix(8))
        return isAppGroup ? "[共享组] 未知容器 (\(short)…)" : "未知容器 (\(short)…)"
    }

    var isUnknown: Bool { identifier == nil }
}

enum ContainerCatalog {

    /// Enumerate third-party app + AppGroup containers. System containers,
    /// protected identifiers and AdLock itself are skipped when identified.
    /// Containers whose identifier cannot be read are kept but flagged
    /// unknown; the engine/UI exclude them from batch locking.
    ///
    /// Synchronous and potentially slow: call off the main thread.
    static func enumerate(provider: HotdogAccessProvider,
                          log: @escaping (String) -> Void) -> [ContainerInfo] {
        let selfBundleID = Bundle.main.bundleIdentifier ?? "com.muzifafa.adlock"
        var results: [ContainerInfo] = []
        var seenRoots = Set<String>()

        for (parent, isGroup) in [(AdRules.appContainersRoot, false),
                                  (AdRules.appGroupContainersRoot, true)] {
            let kindName = isGroup ? "AppGroup" : "应用"
            let parentGrant: AccessGrant
            switch provider.grant(path: parent, write: false) {
            case .success(let grant):
                parentGrant = grant
            case .failure(let error):
                log("授权\(kindName)容器父目录失败：\(parent) — \(error.localizedDescription)")
                continue
            }
            // Parent grant stays alive for the whole subtree walk below.
            defer { provider.release(parentGrant) }

            // provider.listDirectory returns full child paths; the
            // FileManager fallback returns bare names. Normalize both.
            let childPaths: [String]
            switch provider.listDirectory(path: parent) {
            case .success(let paths):
                childPaths = paths.map {
                    $0.hasPrefix("/") ? AdPath.canonical($0)
                                      : AdPath.canonical(AdPath.joining(parent, $0))
                }
            case .failure(let error):
                log("列举\(kindName)容器失败（provider）：\(error.localizedDescription)，改用 FileManager 重试")
                let names = (try? FileManager.default.contentsOfDirectory(atPath: parent)) ?? []
                childPaths = names.map { AdPath.canonical(AdPath.joining(parent, $0)) }
            }
            log("\(kindName)容器父目录共 \(childPaths.count) 项")

            var skippedSystem = 0
            var grantFailed = 0
            for root in childPaths.sorted() {
                if AdPath.lastComponent(root).hasPrefix(".") { continue }
                guard seenRoots.insert(root).inserted else { continue }

                // Only directories can be containers; lstat also rejects
                // symlinked entries.
                var st = stat()
                guard lstat(root, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
                    continue
                }

                let containerGrant: AccessGrant
                switch provider.grant(path: root, write: false) {
                case .success(let grant):
                    containerGrant = grant
                case .failure:
                    grantFailed += 1
                    continue
                }

                let (identifier, source) = readIdentifier(containerRoot: root,
                                                          isAppGroup: isGroup)
                provider.release(containerGrant)

                if let identifier,
                   AdRules.shouldSkipContainer(identifier: identifier,
                                               isAppGroup: isGroup,
                                               selfBundleID: selfBundleID) {
                    skippedSystem += 1
                    continue
                }
                results.append(ContainerInfo(rootPath: root,
                                             isAppGroup: isGroup,
                                             identifier: identifier,
                                             identifierSource: source))
            }
            log("\(kindName)容器：保留 \(results.filter { $0.isAppGroup == isGroup }.count) 个，"
                + "跳过系统/自身 \(skippedSystem) 个，授权失败 \(grantFailed) 个")
        }

        return results.sorted {
            if $0.isAppGroup != $1.isAppGroup { return !$0.isAppGroup }
            return $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }

    // MARK: - Identifier discovery (multi-source, best effort)

    /// Must be called while a grant for `containerRoot` is alive.
    static func readIdentifier(containerRoot: String,
                               isAppGroup: Bool) -> (identifier: String?, source: String) {
        // 0) Container-manager xattrs on the container directory (the
        //    metadata plist is usually root-only mode 600, so this and the
        //    container_query map below are the paths that actually work;
        //    same approach as WQFiles). iOS 27.2+ replaced the plain
        //    identifier attribute with a multi-line identity attribute.
        if let data = readXattr(path: containerRoot,
                                name: "com.apple.containermanager.identifier"),
           let text = String(data: data, encoding: .utf8)?
               .trimmingCharacters(in: .whitespacesAndNewlines),
           AdPath.looksLikeIdentifier(text) {
            return (text, "xattr-identifier")
        }
        if let data = readXattr(path: containerRoot,
                                name: "com.apple.containermanager.identity"),
           let id = identifierFromIdentityAttribute(data) {
            return (id, "xattr-identity")
        }
        if let id = containerQueryMap()[AdPath.canonical(containerRoot)],
           AdPath.looksLikeIdentifier(id) {
            return (id, "container-query")
        }

        // 1) Container-manager metadata plist inside the container root.
        //    Known key: MCMMetadataIdentifier. We also probe a few plausible
        //    key spellings and, failing that, search the plist recursively
        //    for an identifier-looking string.
        let metadataNames = [
            ".com.apple.mobile_container_manager.metadata.plist",
            ".com.apple.mobile_container_manager.metadata",
            "com.apple.mobile_container_manager.metadata.plist"
        ]
        for name in metadataNames {
            let path = AdPath.joining(containerRoot, name)
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
                  !data.isEmpty else { continue }
            if let id = identifierFromPlistData(data) {
                return (id, "metadata-plist")
            }
            // Some builds store a bare identifier string instead of a plist.
            if let text = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               AdPath.looksLikeIdentifier(text) {
                return (text, "metadata-plist")
            }
        }

        // 2) Extended attributes on the container directory itself.
        let xattrNames = [
            "com.apple.mobile_container_manager.metadata",
            "com.apple.container_manager.metadata",
            "com.apple.mobile_container_manager.identifier"
        ]
        for name in xattrNames {
            guard let data = readXattr(path: containerRoot, name: name), !data.isEmpty else {
                continue
            }
            if let id = identifierFromPlistData(data) {
                return (id, "xattr")
            }
            if let text = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               AdPath.looksLikeIdentifier(text) {
                return (text, "xattr")
            }
        }

        // 3) Preferences filename inference: Library/Preferences/<id>.plist.
        //    Only trusted when exactly one plausible candidate exists.
        let prefsDir = AdPath.joining(containerRoot, "Library/Preferences")
        if let names = try? FileManager.default.contentsOfDirectory(atPath: prefsDir) {
            var candidates: [String] = []
            for name in names where name.lowercased().hasSuffix(".plist") {
                let stem = (name as NSString).deletingPathExtension
                guard AdPath.looksLikeIdentifier(stem) else { continue }
                let lower = stem.lowercased()
                if lower.hasPrefix("com.apple.") || lower.hasPrefix("systemgroup.") {
                    continue
                }
                if isAppGroup {
                    if lower.hasPrefix("group.") { candidates.append(stem) }
                } else if !lower.hasPrefix("group.") {
                    candidates.append(stem)
                }
            }
            let unique = Array(Set(candidates))
            if unique.count == 1, let only = unique.first {
                return (only, "preferences-name")
            }
        }

        return (nil, "unknown")
    }

    private static let preferredMetadataKeys = [
        "MCMMetadataIdentifier",
        "MCMMetadataBundleIdentifier",
        "BundleIdentifier",
        "CFBundleIdentifier",
        "Identifier",
        "ApplicationIdentifier",
        "AppGroupIdentifier",
        "GroupIdentifier"
    ]

    private static func identifierFromPlistData(_ data: Data) -> String? {
        guard let obj = try? PropertyListSerialization.propertyList(
            from: data, options: [], format: nil) else { return nil }
        if let dict = obj as? [String: Any] {
            for key in preferredMetadataKeys {
                if let value = dict[key] as? String,
                   AdPath.looksLikeIdentifier(value) {
                    return value.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
        }
        // Recursive fallback: first identifier-looking string whose key hints
        // at identity; avoids picking up random dotted values.
        return searchIdentifier(in: obj, keyHint: "")
    }

    private static func searchIdentifier(in obj: Any, keyHint: String) -> String? {
        switch obj {
        case let dict as [String: Any]:
            for (key, value) in dict {
                if let found = searchIdentifier(in: value, keyHint: key) {
                    return found
                }
            }
            return nil
        case let array as [Any]:
            for value in array {
                if let found = searchIdentifier(in: value, keyHint: keyHint) {
                    return found
                }
            }
            return nil
        case let string as String:
            let hint = keyHint.lowercased()
            guard hint.contains("identifier") || hint.contains("bundle")
                    || hint.contains("group") else { return nil }
            let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
            return AdPath.looksLikeIdentifier(trimmed) ? trimmed : nil
        default:
            return nil
        }
    }

    /// Parse the iOS 27.2+ identity attribute: text lines such as
    /// "v: 01", "schema: 002", "uuid: …", "identifier: group.com.example".
    /// Returns nil when there is no identifier line or several.
    private static func identifierFromIdentityAttribute(_ data: Data) -> String? {
        guard !data.isEmpty, data.count <= 4096,
              let text = String(data: data, encoding: .utf8) else { return nil }
        var found: String?
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.hasPrefix("identifier:") else { continue }
            let ident = line.dropFirst("identifier:".count)
                .trimmingCharacters(in: .whitespaces)
            guard AdPath.looksLikeIdentifier(ident) else { return nil }
            if found != nil { return nil }
            found = ident
        }
        return found
    }

    // MARK: - container_query enumeration (libsystem_containermanager)

    private typealias CQCreate = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias CQSetClass = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias CQIterate = @convention(c) (
        UnsafeMutableRawPointer?,
        @convention(block) (UnsafeMutableRawPointer?) -> Bool) -> Void
    private typealias CQFree = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias COGetString = @convention(c) (
        UnsafeMutableRawPointer?) -> UnsafePointer<CChar>?

    private static var cachedQueryMap: [String: String]?
    private static var cachedQueryAt: TimeInterval = 0
    private static let queryLock = NSLock()

    /// Path → identifier for every container the container manager knows,
    /// across the classes WQFiles queries (app, AppGroup, extensions…).
    /// Cached briefly; enumeration runs per scan, not per row.
    private static func containerQueryMap() -> [String: String] {
        queryLock.lock()
        defer { queryLock.unlock() }
        let now = Date.timeIntervalSinceReferenceDate
        if let cachedQueryMap, now - cachedQueryAt < 60 {
            return cachedQueryMap
        }
        var map: [String: String] = [:]
        if let mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                            RTLD_NOW | RTLD_LOCAL) {
            defer { dlclose(mgr) }
            func sym<T>(_ name: String, as type: T.Type) -> T? {
                guard let ptr = dlsym(mgr, name) else { return nil }
                return unsafeBitCast(ptr, to: T.self)
            }
            if let create = sym("container_query_create", as: CQCreate.self),
               let setClass = sym("container_query_set_class", as: CQSetClass.self),
               let iterate = sym("container_query_iterate_results_sync", as: CQIterate.self),
               let freeQuery = sym("container_query_free", as: CQFree.self),
               let getPath = sym("container_object_get_path", as: COGetString.self) {
                let getIdentifier = sym("container_object_get_identifier", as: COGetString.self)
                    ?? sym("container_result_get_identifier", as: COGetString.self)
                if let getIdentifier {
                    for cls: UInt64 in [0, 2, 5, 7, 8, 10, 11, 13] {
                        guard let query = create() else { continue }
                        setClass(query, cls)
                        iterate(query) { object in
                            guard let object,
                                  let pathPtr = getPath(object),
                                  let idPtr = getIdentifier(object) else { return true }
                            let path = String(cString: pathPtr)
                            let ident = String(cString: idPtr)
                            if !path.isEmpty, !ident.isEmpty {
                                let key = AdPath.canonical(path)
                                if map[key] == nil { map[key] = ident }
                            }
                            return true
                        }
                        freeQuery(query)
                    }
                }
            }
        }
        cachedQueryMap = map
        cachedQueryAt = now
        return map
    }

    private static func readXattr(path: String, name: String) -> Data? {
        let size = getxattr(path, name, nil, 0, 0, 0)
        guard size > 0, size < 1_048_576 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        let read = buffer.withUnsafeMutableBytes { ptr in
            getxattr(path, name, ptr.baseAddress, size, 0, 0)
        }
        guard read > 0 else { return nil }
        return Data(buffer.prefix(read))
    }
}
