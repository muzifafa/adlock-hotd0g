// SPDX-License-Identifier: GPL-3.0-or-later
// AdLock (com.muzifafa.adlock) — SwiftUI interface (Simplified Chinese).
//
// Provenance: feature concepts derived from Erosion-CN's
// AdCacheBlockerView.swift (GPL-3.0); original re-implementation for AdLock.
// Deployment target iOS 17.0; no iOS 18+ exclusive APIs. All scanning and
// file operations run on a serial background queue; the UI never blocks.

import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - View model

@MainActor
final class AdLockViewModel: ObservableObject {
    let provider = HotdogAccessProvider()
    let logStore = LogStore()
    private let whitelistStore = WhitelistStore.shared
    private let customStore = CustomPathStore.shared
    /// Serial queue for every scan / lock / restore so grants never overlap.
    private let workQueue = DispatchQueue(label: "com.muzifafa.adlock.work",
                                          qos: .userInitiated)

    @Published private(set) var carrierReady = false
    @Published private(set) var carrierStatus = ""
    @Published private(set) var diagnostics = ""
    @Published private(set) var entries: [AdContainerEntry] = []
    @Published private(set) var isScanning = false
    @Published private(set) var isOperating = false
    @Published private(set) var scanDone = 0
    @Published private(set) var scanTotal = 0
    @Published private(set) var opDone = 0
    @Published private(set) var opTotal = 0
    @Published private(set) var whitelistRules: [WhitelistRule] = []
    @Published private(set) var customRules: [CustomPathRule] = []
    @Published var alertMessage: String?

    var isBusy: Bool { isScanning || isOperating }
    var hasScanned: Bool { !entries.isEmpty }

    var totalTargets: Int { entries.reduce(0) { $0 + $1.items.count } }
    var containersWithTargets: Int { entries.filter { !$0.items.isEmpty }.count }
    /// Targets eligible for 一键全锁 (known container, not whitelisted).
    var pendingLockTargets: [AdTarget] {
        entries.filter { !$0.container.isUnknown }
            .flatMap { $0.items.filter { $0.needsLockAction && !$0.isWhitelisted } }
    }
    var lockedTargets: [AdTarget] {
        entries.flatMap { $0.items.filter { $0.isReadOnly || $0.hasSentinel } }
    }
    var whitelistedTargetCount: Int {
        entries.reduce(0) { $0 + $1.items.filter { $0.isWhitelisted }.count }
    }
    var unknownContainerCount: Int { entries.filter { $0.container.isUnknown }.count }

    init() {
        whitelistRules = whitelistStore.snapshot()
        customRules = customStore.snapshot()
        refreshCarrier()
        logStore.log("AdLock 启动（\(Bundle.main.bundleIdentifier ?? "com.muzifafa.adlock")）")
        logStore.log("carrier 状态：\(carrierStatus)")
    }

    // MARK: Carrier

    func refreshCarrier() {
        carrierReady = provider.carrierReady
        carrierStatus = provider.statusText
        diagnostics = provider.diagnosticsText
    }

    func setCarrier(url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            try provider.setCarrier(url: url)
            logStore.log("已设置 carrier 文件夹：\(url.path)")
        } catch {
            logStore.log("设置 carrier 失败：\(error.localizedDescription)")
            alertMessage = "设置 carrier 失败：\(error.localizedDescription)"
        }
        refreshCarrier()
        logStore.log("carrier 状态：\(carrierStatus)")
    }

    func clearCarrier() {
        provider.clearCarrier()
        refreshCarrier()
        logStore.log("已清除 carrier。状态：\(carrierStatus)")
    }

    // MARK: Scan

    func scan() {
        guard carrierReady else {
            alertMessage = "carrier 未就绪，无法扫描。请先选择 iCloud Drive 或「我的 iPhone」中的一个文件夹作为 carrier。"
            return
        }
        guard !isBusy else { return }
        isScanning = true
        scanDone = 0
        scanTotal = 0
        logStore.log("开始扫描应用与 AppGroup 容器…")

        let provider = self.provider
        let whitelist = whitelistStore
        let custom = customStore.snapshot()
        let logStore = self.logStore
        workQueue.async { [weak self] in
            let result = AdLockEngine.scan(
                provider: provider, whitelist: whitelist, customRules: custom,
                progress: { done, total in
                    Task { @MainActor in
                        self?.scanDone = done
                        self?.scanTotal = total
                    }
                },
                log: { message in logStore.logFromAnywhere(message) })
            Task { @MainActor in
                guard let self else { return }
                self.entries = result
                self.isScanning = false
                self.refreshCarrier()
                self.logStore.log("扫描完成：\(result.count) 个容器，"
                    + "\(self.containersWithTargets) 个含广告目标，共 \(self.totalTargets) 项，"
                    + "待锁 \(self.pendingLockTargets.count) 项，白名单跳过 \(self.whitelistedTargetCount) 项")
                if self.unknownContainerCount > 0 {
                    self.logStore.log("注意：\(self.unknownContainerCount) 个容器未能识别 Bundle/AppGroup ID，"
                        + "已排除在一键全锁之外（可单项处理）")
                }
            }
        }
    }

    // MARK: Lock / restore

    func toggleTarget(_ target: AdTarget) {
        guard carrierReady, !isBusy else { return }
        if target.isWhitelisted && target.needsLockAction {
            alertMessage = "该目标已在白名单中，不会锁死。如需锁死，请先移出白名单。"
            return
        }
        runBatch(targets: [target], locked: target.needsLockAction,
                 title: target.needsLockAction ? "锁死" : "恢复")
    }

    func lockAll() {
        guard carrierReady, !isBusy else { return }
        let targets = pendingLockTargets
        guard !targets.isEmpty else { return }
        runBatch(targets: targets, locked: true, title: "一键全锁")
    }

    func restoreAll() {
        guard carrierReady, !isBusy else { return }
        let targets = lockedTargets
        guard !targets.isEmpty else { return }
        runBatch(targets: targets, locked: false, title: "一键恢复")
    }

    private func runBatch(targets: [AdTarget], locked: Bool, title: String) {
        guard !targets.isEmpty else { return }
        isOperating = true
        opDone = 0
        opTotal = targets.count
        logStore.log("\(title)：共 \(targets.count) 项…")

        let provider = self.provider
        let logStore = self.logStore
        workQueue.async { [weak self] in
            let results = AdLockEngine.batch(
                provider: provider, targets: targets, locked: locked,
                progress: { done, total, result in
                    logStore.logFromAnywhere(
                        "\(result.success ? "✓" : "✗") \(result.label) \(result.path) — \(result.message)")
                    Task { @MainActor in
                        self?.opDone = done
                        self?.opTotal = total
                        self?.applyResult(result)
                    }
                })
            Task { @MainActor in
                guard let self else { return }
                self.isOperating = false
                self.refreshCarrier()
                let ok = results.filter { $0.success }.count
                let fail = results.count - ok
                self.logStore.log("\(title)完成：成功 \(ok) 项，失败 \(fail) 项")
                if fail > 0 {
                    self.alertMessage = "\(title)完成：成功 \(ok) 项，失败 \(fail) 项。详情见日志页。"
                }
            }
        }
    }

    private func applyResult(_ result: AdOpResult) {
        for entryIdx in entries.indices {
            guard let itemIdx = entries[entryIdx].items
                .firstIndex(where: { $0.path == result.path }) else { continue }
            if let mode = result.mode { entries[entryIdx].items[itemIdx].mode = mode }
            if let size = result.sizeBytes { entries[entryIdx].items[itemIdx].sizeBytes = size }
            if let sentinel = result.hasSentinel {
                entries[entryIdx].items[itemIdx].hasSentinel = sentinel
            }
            return
        }
    }

    // MARK: Whitelist

    func isPathWhitelisted(_ target: AdTarget) -> Bool {
        whitelistStore.isPathWhitelisted(target.path)
    }

    func addWhitelistIdentifier(_ identifier: String, note: String = "") {
        guard let rule = whitelistStore.addIdentifier(identifier, note: note) else {
            alertMessage = "请输入合法的 Bundle ID / AppGroup ID（带点、无空格无斜杠）。"
            return
        }
        whitelistRules = whitelistStore.snapshot()
        recomputeWhitelistFlags()
        logStore.log("已加入白名单：\(rule.target)")
        restoreWhitelistedMatches()
    }

    func addWhitelistPath(_ path: String, note: String = "") {
        guard let rule = whitelistStore.addExactPath(path, note: note) else {
            alertMessage = "路径必须位于应用/AppGroup 容器内部（不能是容器根目录）。"
            return
        }
        whitelistRules = whitelistStore.snapshot()
        recomputeWhitelistFlags()
        logStore.log("已加入路径白名单：\(rule.target)")
        let matched = restoreWhitelistedMatches()
        if !matched {
            // Not in current scan results: try a direct restore by path.
            restoreBarePath(rule.target)
        }
    }

    func removeWhitelist(rule: WhitelistRule) {
        whitelistStore.remove(ruleID: rule.id)
        whitelistRules = whitelistStore.snapshot()
        recomputeWhitelistFlags()
        logStore.log("已移出白名单：\(rule.target)")
    }

    func removeWhitelistForEntry(_ entry: AdContainerEntry) {
        guard let identifier = entry.identifier else { return }
        whitelistStore.removeMatchingContainer(identifier: identifier,
                                               isAppGroup: entry.container.isAppGroup)
        whitelistRules = whitelistStore.snapshot()
        recomputeWhitelistFlags()
        logStore.log("已移出白名单：\(identifier)")
    }

    func removeWhitelistForTarget(_ target: AdTarget) {
        whitelistStore.removeExactPath(target.path)
        whitelistRules = whitelistStore.snapshot()
        recomputeWhitelistFlags()
        logStore.log("已取消路径加白：\(target.path)")
    }

    private func recomputeWhitelistFlags() {
        for entryIdx in entries.indices {
            let containerWhite = whitelistStore.isContainerWhitelisted(
                identifier: entries[entryIdx].identifier,
                isAppGroup: entries[entryIdx].container.isAppGroup)
            entries[entryIdx].isWhitelisted = containerWhite
            for itemIdx in entries[entryIdx].items.indices {
                entries[entryIdx].items[itemIdx].isWhitelisted = containerWhite
                    || whitelistStore.isPathWhitelisted(entries[entryIdx].items[itemIdx].path)
            }
        }
    }

    /// After adding a whitelist rule, restore any matching locked targets.
    /// Returns true if at least one scanned target matched.
    @discardableResult
    private func restoreWhitelistedMatches() -> Bool {
        let targets = entries.flatMap {
            $0.items.filter { $0.isWhitelisted && ($0.isReadOnly || $0.hasSentinel) }
        }
        guard !targets.isEmpty else { return false }
        if carrierReady && !isBusy {
            logStore.log("白名单加入后自动恢复 \(targets.count) 项已锁目标…")
            runBatch(targets: targets, locked: false, title: "白名单自动恢复")
        } else {
            logStore.log("有 \(targets.count) 项白名单目标仍处于锁定状态，carrier 就绪后请手动恢复")
        }
        return true
    }

    private func restoreBarePath(_ path: String) {
        guard carrierReady, !isBusy else {
            logStore.log("carrier 未就绪，未能自动恢复路径：\(path)")
            return
        }
        isOperating = true
        opDone = 0
        opTotal = 1
        let provider = self.provider
        let logStore = self.logStore
        workQueue.async { [weak self] in
            let result = AdLockEngine.restorePath(provider: provider, rawPath: path)
            logStore.logFromAnywhere(
                "\(result.success ? "✓" : "✗") 白名单路径恢复 \(result.path) — \(result.message)")
            Task { @MainActor in
                guard let self else { return }
                self.isOperating = false
                self.opDone = 1
                self.applyResult(result)
                self.refreshCarrier()
            }
        }
    }

    // MARK: Custom paths

    /// Validates off-main, then persists. Completion receives an error
    /// message, or nil on success. Called on the main actor.
    func addCustomPath(rawPath: String, note: String,
                       completion: @escaping (String?) -> Void) {
        guard carrierReady else {
            completion("carrier 未就绪，无法校验自定义路径。请先设置 carrier。")
            return
        }
        guard !isBusy else {
            completion("正在扫描/操作中，请稍后再添加。")
            return
        }
        isOperating = true
        let provider = self.provider
        let logStore = self.logStore
        workQueue.async { [weak self] in
            let outcome = AdLockEngine.validateCustomPath(provider: provider, rawPath: rawPath)
            Task { @MainActor in
                guard let self else { return }
                self.isOperating = false
                switch outcome {
                case .success(let canonical):
                    self.customStore.addValidated(canonicalPath: canonical, note: note)
                    self.customRules = self.customStore.snapshot()
                    logStore.log("已添加自定义路径：\(canonical)")
                    completion(nil)
                    if self.hasScanned { self.scan() }
                case .failure(let error):
                    logStore.log("自定义路径校验失败：\(rawPath) — \(error.localizedDescription)")
                    completion(error.localizedDescription)
                }
            }
        }
    }

    func removeCustomPath(rule: CustomPathRule) {
        guard !isBusy else {
            alertMessage = "正在扫描/操作中，请稍后再删除自定义路径。"
            return
        }
        // Restore first if currently locked, so removal never strands a lock.
        let lockedTarget = entries.flatMap { $0.items }
            .first { $0.path == rule.path && ($0.isReadOnly || $0.hasSentinel) }
        customStore.remove(path: rule.path)
        customRules = customStore.snapshot()
        logStore.log("已删除自定义路径：\(rule.path)")
        if let lockedTarget, carrierReady, !isBusy {
            logStore.log("删除前先恢复该自定义目标…")
            runBatch(targets: [lockedTarget], locked: false, title: "自定义路径恢复")
        } else if hasScanned && carrierReady && !isBusy {
            scan()
        }
    }
}

// MARK: - Root

struct ContentView: View {
    @StateObject private var vm = AdLockViewModel()

    var body: some View {
        TabView {
            LockTab()
                .tabItem { Label("锁死", systemImage: "lock.shield") }
            WhitelistTab()
                .tabItem { Label("白名单", systemImage: "checkmark.shield") }
            CustomPathTab()
                .tabItem { Label("自定义", systemImage: "plus.circle") }
            LogTab(logStore: vm.logStore)
                .tabItem { Label("日志", systemImage: "list.bullet.rectangle") }
        }
        .environmentObject(vm)
        .tint(.orange)
        .alert("提示", isPresented: Binding(
            get: { vm.alertMessage != nil },
            set: { if !$0 { vm.alertMessage = nil } }
        )) {
            Button("好", role: .cancel) { vm.alertMessage = nil }
        } message: {
            Text(vm.alertMessage ?? "")
        }
    }
}

// MARK: - Lock tab

private struct LockTab: View {
    @EnvironmentObject private var vm: AdLockViewModel
    @State private var searchText = ""
    @State private var showEmptyContainers = false
    @State private var showCarrierPicker = false
    @State private var confirmLockAll = false
    @State private var confirmRestoreAll = false

    private var displayedEntries: [AdContainerEntry] {
        var base = showEmptyContainers ? vm.entries : vm.entries.filter { !$0.items.isEmpty }
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            base = base.filter { entry in
                entry.displayName.localizedCaseInsensitiveContains(query)
                    || (entry.identifier ?? "").localizedCaseInsensitiveContains(query)
                    || entry.items.contains {
                        $0.relativePath.localizedCaseInsensitiveContains(query)
                            || $0.label.localizedCaseInsensitiveContains(query)
                    }
            }
        }
        return base
    }

    var body: some View {
        NavigationStack {
            List {
                carrierSection
                overviewSection
                if vm.isScanning || vm.isOperating {
                    progressSection
                }
                if displayedEntries.isEmpty && !vm.isScanning {
                    emptySection
                } else {
                    ForEach(displayedEntries) { entry in
                        entrySection(entry)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("开屏广告锁死")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $searchText, prompt: "搜索应用、Bundle ID 或广告目录")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        vm.scan()
                    } label: {
                        Label("扫描", systemImage: "arrow.clockwise")
                    }
                    .disabled(!vm.carrierReady || vm.isBusy)
                }
            }
            .sheet(isPresented: $showCarrierPicker) {
                FolderPicker { url in vm.setCarrier(url: url) }
                    .ignoresSafeArea()
            }
            .confirmationDialog("一键全锁 \(vm.pendingLockTargets.count) 项？",
                                isPresented: $confirmLockAll,
                                titleVisibility: .visible) {
                Button("立即全锁", role: .destructive) { vm.lockAll() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将清空这些广告目录/配置并锁定为只读（目录 0555 + sentinel，文件 0444）。"
                     + "白名单与未知容器自动跳过。随时可一键恢复，但已清空的广告素材不会还原。")
            }
            .confirmationDialog("一键恢复 \(vm.lockedTargets.count) 项？",
                                isPresented: $confirmRestoreAll,
                                titleVisibility: .visible) {
                Button("立即恢复") { vm.restoreAll() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将把已锁目录恢复为 0755 并删除 sentinel，文件恢复为 0644。")
            }
            .onAppear { vm.refreshCarrier() }
        }
    }

    private var carrierSection: some View {
        Section {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: vm.carrierReady ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .foregroundStyle(vm.carrierReady ? .green : .orange)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 3) {
                    Text(vm.carrierReady ? "carrier 已就绪" : "carrier 未就绪")
                        .font(.subheadline.weight(.semibold))
                    Text(vm.carrierStatus)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if !vm.carrierReady {
                        Text("未就绪时不能扫描。请选 iCloud Drive 或「我的 iPhone」里的一个文件夹作为 carrier（建议新建空文件夹，如 AdLockCarrier）。"
                             + "iOS 18 及以上需要这一步；选本地文件夹可不依赖 iCloud Drive。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            Button {
                showCarrierPicker = true
            } label: {
                Label(vm.carrierReady ? "更换 carrier 文件夹" : "选择 carrier 文件夹",
                      systemImage: "folder.badge.plus")
            }
            .disabled(vm.isBusy)
            if vm.carrierReady {
                Button(role: .destructive) {
                    vm.clearCarrier()
                } label: {
                    Label("清除 carrier", systemImage: "folder.badge.minus")
                }
                .disabled(vm.isBusy)
            }
        } header: {
            Text("授权 carrier")
        }
    }

    private var overviewSection: some View {
        Section {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("\(vm.totalTargets)")
                    .font(.system(size: 28, weight: .bold, design: .rounded))
                    .foregroundStyle(vm.totalTargets > 0 ? Color.orange : Color.secondary)
                Text("项目标 · \(vm.containersWithTargets) 个容器 · 待锁 \(vm.pendingLockTargets.count) · 已锁 \(vm.lockedTargets.count)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            if vm.whitelistedTargetCount > 0 {
                Text("白名单自动跳过 \(vm.whitelistedTargetCount) 项")
                    .font(.caption)
                    .foregroundStyle(.teal)
            }
            Button {
                vm.scan()
            } label: {
                Label(vm.hasScanned ? "重新扫描" : "开始扫描", systemImage: "magnifyingglass")
                    .fontWeight(.semibold)
            }
            .disabled(!vm.carrierReady || vm.isBusy)
            if !vm.carrierReady {
                Text("carrier 未就绪，扫描已禁用。")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            Button {
                confirmLockAll = true
            } label: {
                Label("一键全锁（\(vm.pendingLockTargets.count)）", systemImage: "lock.shield.fill")
                    .fontWeight(.semibold)
            }
            .disabled(!vm.carrierReady || vm.isBusy || vm.pendingLockTargets.isEmpty)
            Button {
                confirmRestoreAll = true
            } label: {
                Label("一键恢复（\(vm.lockedTargets.count)）", systemImage: "lock.open.fill")
            }
            .disabled(!vm.carrierReady || vm.isBusy || vm.lockedTargets.isEmpty)
            Toggle("显示未检出广告目录的容器", isOn: $showEmptyContainers)
                .font(.subheadline)
        } header: {
            Text("概览")
        } footer: {
            Text("只处理开屏广告缓存/配置：清空后目录锁 0555 + 0444 sentinel 防重建，单文件写最小合法内容后锁 0444。"
                 + "纯联网实时加载的广告需另配代理去广告规则。首次请先单项测试一个不重要的 App，确认不闪退再批量。")
        }
    }

    private var progressSection: some View {
        Section {
            HStack(spacing: 10) {
                ProgressView()
                Text(vm.isScanning
                     ? "正在扫描容器 \(vm.scanDone)/\(vm.scanTotal)…"
                     : "正在处理 \(vm.opDone)/\(vm.opTotal)…")
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
    }

    private var emptySection: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Text(vm.hasScanned ? "暂未检出开屏广告目录或配置" : "尚未扫描")
                    .font(.subheadline.weight(.medium))
                Text(vm.carrierReady
                     ? "点「开始扫描」检索应用与 AppGroup 容器；也可以在「自定义」页手动添加已知广告路径。"
                     : "先完成上方 carrier 设置，再开始扫描。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private func entrySection(_ entry: AdContainerEntry) -> some View {
        Section {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(entry.displayName)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        if entry.isWhitelisted {
                            badge("白名单", color: .teal)
                        }
                        if entry.container.isUnknown {
                            badge("未知容器", color: .orange)
                        }
                    }
                    Text(entrySubtitle(entry))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 4)
                if entry.identifier != nil {
                    Menu {
                        if entry.isWhitelisted {
                            Button(role: .destructive) {
                                vm.removeWhitelistForEntry(entry)
                            } label: {
                                Label("移出白名单", systemImage: "shield.slash")
                            }
                        } else {
                            Button {
                                if let identifier = entry.identifier {
                                    vm.addWhitelistIdentifier(identifier, note: entry.displayName)
                                }
                            } label: {
                                Label("加入白名单（防误锁）", systemImage: "checkmark.shield")
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                    }
                    .disabled(vm.isBusy)
                }
            }
            ForEach(entry.items) { target in
                TargetRow(target: target)
            }
        }
    }

    private func entrySubtitle(_ entry: AdContainerEntry) -> String {
        if entry.items.isEmpty { return "未匹配已知广告目录" }
        let locked = entry.items.filter { $0.isFullyLocked }.count
        let pending = entry.items.filter { $0.needsLockAction && !$0.isWhitelisted }.count
        var parts = ["\(entry.items.count) 项", "已锁 \(locked)"]
        if pending > 0 { parts.append("待锁 \(pending)") }
        if entry.container.isUnknown { parts.append("不参与一键全锁") }
        return parts.joined(separator: " · ")
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
            .fixedSize()
    }
}

private struct TargetRow: View {
    @EnvironmentObject private var vm: AdLockViewModel
    let target: AdTarget

    private var statusText: String {
        if target.isDirectory {
            if target.isFullyLocked { return "\(target.modeText) 防重建已锁" }
            if target.isReadOnly { return "\(target.modeText) 只读（可加固）" }
            return "\(target.modeText) 可写"
        }
        return target.isReadOnly ? "\(target.modeText) 文件已锁" : "\(target.modeText) 可写"
    }

    private var statusColor: Color {
        if target.isWhitelisted && !target.isReadOnly { return .teal }
        if target.isFullyLocked { return .green }
        if target.isReadOnly { return .yellow }
        return .orange
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Image(systemName: target.isDirectory ? "folder.fill" : "doc.text.fill")
                    .font(.caption2)
                    .foregroundStyle(target.isDirectory ? Color.orange : Color.blue)
                Text(target.relativePath)
                    .font(.system(.caption, design: .monospaced).weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 6)
                Text(ByteCountFormatter.string(fromByteCount: target.sizeBytes,
                                               countStyle: .file))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 6) {
                if target.isCustom {
                    miniBadge("自定义", color: .blue)
                }
                if target.isWhitelisted {
                    miniBadge("白名单", color: .teal)
                }
                Text(target.label)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                miniBadge(statusText, color: statusColor == .yellow ? .orange : statusColor)
            }
            HStack(spacing: 6) {
                if vm.isPathWhitelisted(target) {
                    Button {
                        vm.removeWhitelistForTarget(target)
                    } label: {
                        Label("取消加白", systemImage: "shield.slash")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(.teal)
                    .disabled(vm.isBusy)
                } else if !target.isWhitelisted {
                    Button {
                        vm.addWhitelistPath(target.path, note: target.label)
                    } label: {
                        Label("加白", systemImage: "checkmark.shield")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(.secondary)
                    .disabled(vm.isBusy)
                }
                Spacer(minLength: 4)
                lockButton
            }
        }
        .padding(.vertical, 3)
    }

    @ViewBuilder
    private var lockButton: some View {
        if target.isWhitelisted && target.needsLockAction {
            Text("自动跳过")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.teal)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color.teal.opacity(0.12), in: Capsule())
        } else if target.needsLockAction {
            Button {
                vm.toggleTarget(target)
            } label: {
                Label(target.isReadOnly ? "加固防重建" : "锁死", systemImage: "lock.fill")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .tint(.orange)
            .disabled(vm.isBusy || !vm.carrierReady)
        } else {
            Button {
                vm.toggleTarget(target)
            } label: {
                Label("恢复读写", systemImage: "lock.open.fill")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .tint(.green)
            .disabled(vm.isBusy || !vm.carrierReady)
        }
    }

    private func miniBadge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.16), in: Capsule())
            .foregroundStyle(color)
            .fixedSize()
    }
}

// MARK: - Whitelist tab

private struct WhitelistTab: View {
    @EnvironmentObject private var vm: AdLockViewModel
    @State private var kind: WhitelistKind = .identifier
    @State private var input = ""
    @State private var note = ""

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("类型", selection: $kind) {
                        Text("应用 / AppGroup").tag(WhitelistKind.identifier)
                        Text("精确路径").tag(WhitelistKind.exactPath)
                    }
                    .pickerStyle(.segmented)
                    TextField(kind == .identifier
                              ? "Bundle ID / AppGroup ID，如 com.example.app"
                              : "/private/var/mobile/Containers/…/SplashAd",
                              text: $input, axis: .vertical)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .lineLimit(1...3)
                    TextField("备注（可选）", text: $note)
                        .font(.subheadline)
                    Button {
                        submit()
                    } label: {
                        Label("加入白名单", systemImage: "checkmark.shield.fill")
                            .fontWeight(.semibold)
                    }
                    .disabled(input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                              || vm.isBusy)
                } header: {
                    Text("添加白名单")
                } footer: {
                    Text("白名单目标跳过一键全锁；加入时会尝试自动恢复已锁定的匹配项。"
                         + "默认已内置 com.smzdm.client.ios（什么值得买，锁开屏目录已知会闪退），可自行删除。")
                }

                Section {
                    if vm.whitelistRules.isEmpty {
                        Text("暂无白名单规则")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(vm.whitelistRules) { rule in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Image(systemName: rule.kind == .identifier
                                      ? "app.badge.checkmark" : "folder.badge.checkmark")
                                    .font(.caption)
                                    .foregroundStyle(.teal)
                                Text(rule.target)
                                    .font(.system(.footnote, design: .monospaced))
                                    .lineLimit(2)
                                    .truncationMode(.middle)
                            }
                            if !rule.note.isEmpty {
                                Text(rule.note)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                vm.removeWhitelist(rule: rule)
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                } header: {
                    Text("已生效规则（\(vm.whitelistRules.count)）")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("白名单")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func submit() {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return }
        switch kind {
        case .identifier:
            vm.addWhitelistIdentifier(value, note: note)
        case .exactPath:
            vm.addWhitelistPath(value, note: note)
        }
        input = ""
        note = ""
    }
}

// MARK: - Custom path tab

private struct CustomPathTab: View {
    @EnvironmentObject private var vm: AdLockViewModel
    @State private var rawPath = ""
    @State private var note = ""
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    TextField("/private/var/mobile/Containers/Data/Application/<UUID>/Library/Caches/SplashAd",
                              text: $rawPath, axis: .vertical)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .lineLimit(2...5)
                    TextField("备注（可选，如：某某开屏广告缓存）", text: $note)
                        .font(.subheadline)
                    if let errorText {
                        Label(errorText, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    Button {
                        if let clip = UIPasteboard.general.string {
                            rawPath = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    } label: {
                        Label("从剪贴板粘贴路径", systemImage: "doc.on.clipboard")
                    }
                    Button {
                        submit()
                    } label: {
                        Label("校验并加入锁死列表", systemImage: "checkmark.shield.fill")
                            .fontWeight(.semibold)
                    }
                    .disabled(rawPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                              || vm.isBusy || !vm.carrierReady)
                    if !vm.carrierReady {
                        Text("carrier 未就绪，无法校验自定义路径。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                } header: {
                    Text("添加自定义广告目录 / 文件")
                } footer: {
                    Text("路径必须位于应用或 AppGroup 容器内部且真实存在；容器根、Documents/Library/Caches/tmp/Preferences 等危险根、"
                         + "符号链接、主偏好 plist 与系统容器会被安全拦截。/var 与 /private/var 两种写法均可。")
                }

                Section {
                    if vm.customRules.isEmpty {
                        Text("暂无自定义路径")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(vm.customRules) { rule in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(AdPath.lastComponent(rule.path))
                                .font(.subheadline.weight(.medium))
                            Text(rule.path)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                            if !rule.note.isEmpty {
                                Text(rule.note)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                vm.removeCustomPath(rule: rule)
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                } header: {
                    Text("自定义路径（\(vm.customRules.count)）")
                } footer: {
                    Text("删除时若该目标处于锁定状态，会先自动恢复读写再删除规则，避免留下无主的锁。")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("自定义路径")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                if rawPath.isEmpty,
                   let clip = UIPasteboard.general.string?
                    .trimmingCharacters(in: .whitespacesAndNewlines),
                   clip.hasPrefix("/var/") || clip.hasPrefix("/private/var/") {
                    rawPath = clip
                }
            }
        }
    }

    private func submit() {
        errorText = nil
        vm.addCustomPath(rawPath: rawPath, note: note) { error in
            if let error {
                errorText = error
            } else {
                rawPath = ""
                note = ""
            }
        }
    }
}

// MARK: - Log / diagnostics tab

private struct LogTab: View {
    @EnvironmentObject private var vm: AdLockViewModel
    @ObservedObject var logStore: LogStore

    var body: some View {
        NavigationStack {
            List {
                diagnosticsSection
                logSection
                rollbackSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle("日志与诊断")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear { vm.refreshCarrier() }
        }
    }

    private var diagnosticsSection: some View {
        Section {
            LabeledContent("carrier", value: vm.carrierReady ? "已就绪" : "未就绪")
            LabeledContent("状态", value: vm.carrierStatus)
            LabeledContent("Bundle ID",
                           value: Bundle.main.bundleIdentifier ?? "com.muzifafa.adlock")
            LabeledContent("系统", value: "iOS \(UIDevice.current.systemVersion)")
            if !vm.diagnostics.isEmpty {
                Text(vm.diagnostics)
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            Button {
                UIPasteboard.general.string = diagnosticsText
                logStore.log("已复制诊断信息")
            } label: {
                Label("复制诊断信息", systemImage: "doc.on.doc")
            }
            Button {
                vm.refreshCarrier()
                logStore.log("已刷新 carrier 状态：\(vm.carrierStatus)")
            } label: {
                Label("刷新状态", systemImage: "arrow.clockwise")
            }
        } header: {
            Text("诊断")
        }
    }

    private var diagnosticsText: String {
        """
        AdLock 诊断
        Bundle ID: \(Bundle.main.bundleIdentifier ?? "com.muzifafa.adlock")
        iOS: \(UIDevice.current.systemVersion)
        carrierReady: \(vm.carrierReady)
        status: \(vm.carrierStatus)
        \(vm.diagnostics)
        """
    }

    private var logSection: some View {
        Section {
            HStack(spacing: 12) {
                Button {
                    UIPasteboard.general.string = logStore.fullText
                } label: {
                    Label("复制日志", systemImage: "doc.on.doc")
                }
                .disabled(logStore.lines.isEmpty)
                Button(role: .destructive) {
                    logStore.clear()
                } label: {
                    Label("清空", systemImage: "trash")
                }
                .disabled(logStore.lines.isEmpty)
            }
            if logStore.lines.isEmpty {
                Text("暂无日志")
                    .foregroundStyle(.secondary)
            } else {
                // Newest first for quick reading; copy keeps chronological order.
                ForEach(Array(logStore.lines.reversed().enumerated()),
                        id: \.offset) { _, line in
                    Text(line)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
        } header: {
            Text("日志（\(logStore.lines.count)）")
        }
    }

    private var rollbackSection: some View {
        Section {
            Text("锁死后目标 App 闪退：在「锁死」页对该项点「恢复读写」，或把该 App 加入白名单（加入时会自动恢复）。")
            Text("AdLock 打不开时：用 WQ Files 等工具手动把广告目录权限改回 0755，并删除目录内的 .erosion_adlock；单文件改回 0644。")
            Text("卸载 AdLock 不会自动恢复已锁目录，卸载前请先一键恢复。")
            Text("carrier/XPC 异常：先重启手机再试；仍失败时复制上方诊断信息排查签名 Bundle ID、App Group 与 Siri entitlement 组合。")
            Text("已清空的广告素材与已改写的广告配置内容不会还原，目标 App 会在恢复可写后自行重建。")
        } header: {
            Text("回滚说明")
        }
        .font(.caption)
    }
}


// MARK: - Folder picker (carrier)

private struct FolderPicker: UIViewControllerRepresentable {
    let onPick: (URL) -> Void
    @Environment(\.dismiss) private var dismiss

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick, dismiss: { dismiss() })
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: [.folder], asCopy: false)
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        picker.shouldShowFileExtensions = true
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController,
                                context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onPick: (URL) -> Void
        private let dismiss: () -> Void

        init(onPick: @escaping (URL) -> Void, dismiss: @escaping () -> Void) {
            self.onPick = onPick
            self.dismiss = dismiss
        }

        func documentPicker(_ controller: UIDocumentPickerViewController,
                            didPickDocumentsAt urls: [URL]) {
            if let url = urls.first {
                onPick(url)
            }
            dismiss()
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            dismiss()
        }
    }
}
