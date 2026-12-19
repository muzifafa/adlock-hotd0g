// SPDX-License-Identifier: GPL-3.0-or-later
// AdLock (com.muzifafa.adlock) — whitelist / custom-path persistence and logging.
//
// Provenance: whitelist + custom-path concepts derived from Erosion-CN's
// AdCacheBlockerView.swift (GPL-3.0); original re-implementation for AdLock.

import Foundation

// MARK: - Whitelist

enum WhitelistKind: String, Codable, Hashable, Sendable {
    case identifier   // Bundle ID or AppGroup ID
    case exactPath    // absolute path inside a container (prefix match)
}

struct WhitelistRule: Codable, Identifiable, Hashable, Sendable {
    var id: String { "\(kind.rawValue):\(target.lowercased())" }
    let kind: WhitelistKind
    let target: String
    let note: String
    let addedAt: Date
}

/// Thread-safe UserDefaults-backed whitelist. Whitelisted containers/paths
/// are skipped by batch locking; adding a rule triggers a restore attempt
/// for matching locked targets (handled by the view model).
final class WhitelistStore: @unchecked Sendable {
    static let shared = WhitelistStore()

    private static let rulesKey = "com.muzifafa.adlock.whitelistRules.v1"
    private static let seededKey = "com.muzifafa.adlock.whitelistSeeded.v1"
    /// Known to crash on launch when its splash cache is locked.
    static let defaultSeedIdentifier = "com.smzdm.client.ios"

    private let lock = NSLock()
    private var cached: [WhitelistRule]

    private init() {
        var loaded: [WhitelistRule] = []
        if let data = UserDefaults.standard.data(forKey: Self.rulesKey),
           let decoded = try? JSONDecoder().decode([WhitelistRule].self, from: data) {
            loaded = decoded
        }
        if !UserDefaults.standard.bool(forKey: Self.seededKey) {
            UserDefaults.standard.set(true, forKey: Self.seededKey)
            let already = loaded.contains {
                $0.kind == .identifier
                    && $0.target.caseInsensitiveCompare(Self.defaultSeedIdentifier) == .orderedSame
            }
            if !already {
                loaded.append(WhitelistRule(
                    kind: .identifier,
                    target: Self.defaultSeedIdentifier,
                    note: "已知锁死开屏目录会触发启动闪退（默认白名单）",
                    addedAt: Date()))
                Self.persist(loaded)
            }
        }
        cached = loaded
    }

    private static func persist(_ rules: [WhitelistRule]) {
        if let data = try? JSONEncoder().encode(rules) {
            UserDefaults.standard.set(data, forKey: rulesKey)
        }
    }

    func snapshot() -> [WhitelistRule] {
        lock.lock(); defer { lock.unlock() }
        return cached
    }

    /// True if this container (by Bundle/AppGroup identifier) is whitelisted.
    /// A bundle rule also covers that app's `group.<bundleID>.*` containers.
    func isContainerWhitelisted(identifier: String?, isAppGroup: Bool) -> Bool {
        guard let identifier, !identifier.isEmpty else { return false }
        let idLower = identifier.lowercased()
        lock.lock(); defer { lock.unlock() }
        return cached.contains { rule in
            guard rule.kind == .identifier else { return false }
            let ruleLower = rule.target.lowercased()
            if ruleLower == idLower { return true }
            if isAppGroup, idLower == "group." + ruleLower
                || idLower.hasPrefix("group." + ruleLower + ".") {
                return true
            }
            return false
        }
    }

    /// True if an exact-path rule covers `path` (itself or a parent of it).
    func isPathWhitelisted(_ path: String) -> Bool {
        let canon = AdPath.canonical(path)
        lock.lock(); defer { lock.unlock() }
        return cached.contains { rule in
            guard rule.kind == .exactPath else { return false }
            let ruleCanon = AdPath.canonical(rule.target)
            return canon == ruleCanon || canon.hasPrefix(ruleCanon + "/")
        }
    }

    @discardableResult
    func addIdentifier(_ raw: String, note: String = "") -> WhitelistRule? {
        let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard AdPath.looksLikeIdentifier(clean) else { return nil }
        let rule = WhitelistRule(kind: .identifier, target: clean,
                                 note: note.trimmingCharacters(in: .whitespacesAndNewlines),
                                 addedAt: Date())
        upsert(rule)
        return rule
    }

    @discardableResult
    func addExactPath(_ raw: String, note: String = "") -> WhitelistRule? {
        let canon = AdPath.canonical(raw)
        guard let ref = AdPath.containerRef(forPath: canon),
              !ref.relativePath.isEmpty else { return nil }
        let rule = WhitelistRule(kind: .exactPath, target: canon,
                                 note: note.trimmingCharacters(in: .whitespacesAndNewlines),
                                 addedAt: Date())
        upsert(rule)
        return rule
    }

    private func upsert(_ rule: WhitelistRule) {
        lock.lock()
        if let idx = cached.firstIndex(where: { $0.id == rule.id }) {
            cached[idx] = rule
        } else {
            cached.insert(rule, at: 0)
        }
        Self.persist(cached)
        lock.unlock()
    }

    func remove(ruleID: String) {
        lock.lock()
        cached.removeAll { $0.id == ruleID }
        Self.persist(cached)
        lock.unlock()
    }

    /// Remove identifier rules matching a container (used by "移出白名单").
    func removeMatchingContainer(identifier: String, isAppGroup: Bool) {
        let idLower = identifier.lowercased()
        lock.lock()
        cached.removeAll { rule in
            guard rule.kind == .identifier else { return false }
            let ruleLower = rule.target.lowercased()
            if ruleLower == idLower { return true }
            if isAppGroup, idLower == "group." + ruleLower
                || idLower.hasPrefix("group." + ruleLower + ".") {
                return true
            }
            return false
        }
        Self.persist(cached)
        lock.unlock()
    }

    func removeExactPath(_ path: String) {
        let canon = AdPath.canonical(path)
        lock.lock()
        cached.removeAll { rule in
            guard rule.kind == .exactPath else { return false }
            let ruleCanon = AdPath.canonical(rule.target)
            return canon == ruleCanon || canon.hasPrefix(ruleCanon + "/")
        }
        Self.persist(cached)
        lock.unlock()
    }
}

// MARK: - Custom paths

struct CustomPathRule: Codable, Identifiable, Hashable, Sendable {
    var id: String { path }
    /// Canonical absolute path inside an App/AppGroup container.
    let path: String
    let note: String
    let addedAt: Date
}

/// Thread-safe UserDefaults-backed store for manually added ad targets.
final class CustomPathStore: @unchecked Sendable {
    static let shared = CustomPathStore()
    private static let rulesKey = "com.muzifafa.adlock.customPaths.v1"

    private let lock = NSLock()
    private var cached: [CustomPathRule]

    private init() {
        if let data = UserDefaults.standard.data(forKey: Self.rulesKey),
           let decoded = try? JSONDecoder().decode([CustomPathRule].self, from: data) {
            cached = decoded
        } else {
            cached = []
        }
    }

    private static func persist(_ rules: [CustomPathRule]) {
        if let data = try? JSONEncoder().encode(rules) {
            UserDefaults.standard.set(data, forKey: rulesKey)
        }
    }

    func snapshot() -> [CustomPathRule] {
        lock.lock(); defer { lock.unlock() }
        return cached
    }

    func contains(path: String) -> Bool {
        let canon = AdPath.canonical(path)
        lock.lock(); defer { lock.unlock() }
        return cached.contains { $0.path == canon }
    }

    /// Caller must have validated the path (container membership + safety +
    /// existence) through AdLockEngine before adding.
    @discardableResult
    func addValidated(canonicalPath: String, note: String = "") -> CustomPathRule {
        let rule = CustomPathRule(path: canonicalPath,
                                  note: note.trimmingCharacters(in: .whitespacesAndNewlines),
                                  addedAt: Date())
        lock.lock()
        if let idx = cached.firstIndex(where: { $0.path == canonicalPath }) {
            cached[idx] = rule
        } else {
            cached.insert(rule, at: 0)
        }
        Self.persist(cached)
        lock.unlock()
        return rule
    }

    func remove(path: String) {
        let canon = AdPath.canonical(path)
        lock.lock()
        cached.removeAll { $0.path == canon }
        Self.persist(cached)
        lock.unlock()
    }
}

// MARK: - Log

/// In-memory, main-actor log shown in the 日志/诊断 tab. Capped so a long
/// batch cannot grow it without bound.
@MainActor
final class LogStore: ObservableObject {
    @Published private(set) var lines: [String] = []
    private let cap = 600
    private let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    func log(_ message: String) {
        let stamp = formatter.string(from: Date())
        lines.append("[\(stamp)] \(message)")
        if lines.count > cap {
            lines.removeFirst(lines.count - cap)
        }
    }

    /// Safe to call from any queue; hops to the main actor.
    nonisolated func logFromAnywhere(_ message: String) {
        Task { @MainActor in self.log(message) }
    }

    var fullText: String { lines.joined(separator: "\n") }

    func clear() { lines = [] }
}
