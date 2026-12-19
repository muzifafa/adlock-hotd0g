# AdLock App 本体说明（子任务 B）

Bundle ID `com.muzifafa.adlock`，简体中文 UI，部署目标 iOS 17.0，只做开屏广告
精准锁死，明确排除 MobileGestalt 等其他功能。

## 文件与职责

| 文件 | 职责 |
|---|---|
| `Sources/AdLockApp.swift` | SwiftUI 入口 |
| `Sources/ContentView.swift` | 四页 UI（锁死/白名单/自定义/日志）+ `AdLockViewModel`；carrier 文件夹选择（UIDocumentPicker）、扫描、单项/批量锁死与恢复、白名单与自定义路径管理、日志/诊断复制、回滚说明 |
| `Sources/AdRules.swift` | 规则表：通用广告 SDK 目录名、单文件 splash/launch 配置、per-app 内置路径、保护名单/危险根、显示名映射、目录/文件分类、最小合法 payload、路径规范化与容器数学 |
| `Sources/ContainerCatalog.swift` | 容器枚举：授权并列举 `Data/Application` 与 `Shared/AppGroup`，多来源读 Bundle/AppGroup ID |
| `Sources/AdLockEngine.swift` | 扫描（浅层 + per-app + 自定义合并）、安全校验、锁死/恢复/批量、sentinel、POSIX 清空与权限校验 |
| `Sources/Stores.swift` | 白名单与自定义路径的 UserDefaults 持久化（线程安全）、内存日志 |

访问层由子任务 A 提供（`AccessProvider.swift` / HotdogBridge），本子任务只按
约定接口调用：`AccessGrant{path,handle}`、`AccessError`、
`HotdogAccessProvider.grant(path:write:)` / `release(_:)` /
`listDirectory(path:)` / `carrierReady` / `statusText` /
`setCarrier(url:) throws` / `clearCarrier()` / `diagnosticsText`。

**接口已与 A 落盘实现核对一致**：`HotdogAccessProvider()` 无参初始化；
`setCarrier(url:)` 自行保存 bookmark（调用方在调用期间持有
security-scoped 访问）；`listDirectory(path:)` 返回**完整子路径**（容器
枚举已按此处理，FileManager 兜底的裸文件名也兼容）；grant 为引用计数
缓存，每次 grant 必须恰好 release 一次（引擎均以 defer 配对）。A 另提供
`checkedChmod`，本子任务未依赖它（约定接口之外），chmod 在容器授权
handle 存续期内用 Darwin.chmod 完成并 lstat 校验；如需更强的
防替换校验，可把目标/sentinel 的 chmod 换成 `checkedChmod`。

## 来源与许可证

规则概念（广告 SDK 目录名、per-app 开屏路径、sentinel + 0555/0444 锁死、
白名单/自定义路径模型）源自 Erosion-CN 的 `AdCacheBlockerView.swift`
（GPL-3.0）与 AUDIT.md 的审计结论；hotd0g 访问模型源自 WQFiles
（GPL-3.0-or-later）。本实现为原创等价重写，未复制上游代码；每个 Swift
文件头保留 SPDX 与来源声明。分发 IPA 时须同步提供对应源码（GPL-3.0）。

## 工作方式

1. **carrier**：iOS 18+ 的 hotd0g 需要 FileProvider carrier。App 内用文档
   选择器选 iCloud Drive 或「我的 iPhone」中的文件夹（本地文件夹可不依赖
   iCloud Drive）；未就绪时禁用扫描并说明原因，状态/诊断可在锁死页与
   日志页查看，可清除重选。
2. **容器枚举**：授权两个容器父目录后列举子目录，逐个授权容器并读标识：
   优先 `.com.apple.mobile_container_manager.metadata.plist`
   （`MCMMetadataIdentifier` 等键，含递归兜底搜索），其次容器目录 xattr，
   最后 `Library/Preferences/<id>.plist` 文件名推断（仅当候选唯一）。
   显示名查内置映射表，回退为 Bundle/AppGroup ID 本身。已识别的系统容器
   （`com.apple.*`、PosterBoard/SpringBoard 等）、系统/代理 AppGroup 与
   AdLock 自身跳过。**未能识别 ID 的容器保留显示并标记「未知容器」，但
   排除在一键全锁之外**（可单项处理），避免误锁系统容器。
3. **扫描**：每个容器浅层扫描 `Documents`、`Library/Caches`、
   `Library/Application Support`、`tmp`（深度 ≤3，匹配目录不下钻，保护
   目录名不匹配不下钻）；AppGroup 另扫容器根浅层（深度 ≤2，跳过标准
   子目录）；per-app 内置路径（淘宝/京东/知乎/腾讯视频/番茄/携程/菜鸟/
   微博/B站/小红书/美团/大众点评/闲鱼/高德/百度系/网易云/QQ音乐/
   喜马拉雅/虎扑/豆瓣/中国移动等）存在才报告；自定义路径合并进结果。
4. **锁死**：目录先恢复 0755、POSIX 清空内容（不跟随符号链接）、写
   0 字节 `.erosion_adlock` 并设 0444、目录设 0555 并 lstat 校验；
   单文件写最小合法内容（JSON `{}`、plist 空字典、XML 空根）后设 0444。
   **恢复**：目录 0755 + 删除 sentinel；文件 0644。已锁状态按
   「只读 + sentinel」识别，只读无 sentinel 显示「可加固」。
5. **白名单**：Bundle/AppGroup ID 与精确路径两种，UserDefaults 持久化，
   首次默认内置 `com.smzdm.client.ios`（什么值得买，锁开屏已知闪退）。
   白名单跳过一键全锁；加入时自动尝试恢复匹配的已锁项。Bundle 规则同时
   覆盖其 `group.<bundleID>.*` 共享容器。
6. **自定义路径**：手动输入绝对路径（`/var` 与 `/private/var` 均可），
   在授权下校验存在性与安全性后加入；删除时若处于锁定先恢复。
7. **批量**：逐项执行、逐项记日志，单项失败不中断；一键全锁/一键恢复
   均有二次确认。所有扫描与文件操作在串行后台队列执行，UI 不卡。

## 安全检查（引擎层，锁/恢复/自定义共用）

- 目标必须位于 App/AppGroup 容器内部，拒绝容器根与容器外路径；
- 拒绝危险根：`Documents`、`Library`、`Library/Caches`、
  `Library/Application Support`、`Library/Preferences`、`tmp` 等整目录，
  以及 `Preferences`/`WebKit`/`Cookies`/`Downloads`/`Databases` 等受保护
  末级目录名；
- 拒绝符号链接目标及路径中间的符号链接组件（防逃逸）；
- `Library/Preferences` 内只允许明显广告相关的文件，永不碰主偏好
  `<BundleID>.plist` 与 `.com.apple.*` 元数据；
- owner 尽力检查：uid 须为 501（mobile）或本进程 uid，root/系统所有者
  拒绝；
- 已识别为系统/受保护容器或 AdLock 自身时拒绝修改；
- 所有文件操作都在容器（及尽力而为的目标）授权 handle 存续期内完成，
  handle 按逆序释放。

## 回滚

- 目标 App 闪退：单项「恢复读写」，或加入白名单（自动恢复）。
- AdLock 打不开：用 WQ Files 手动把广告目录改回 0755 并删除
  `.erosion_adlock`；单文件改回 0644。
- 卸载 AdLock 不会自动恢复已锁目录，卸载前先一键恢复。
- carrier/XPC 异常：先重启手机；仍失败复制日志页诊断排查签名
  Bundle ID / App Group / Siri entitlement 组合。
- 已清空的广告素材与已改写的广告配置不会还原，App 恢复可写后自行重建。

## 已知风险 / 未验证

- **未编译验证**：本机为 Linux，无 Xcode/iOS SDK；代码按 Swift 5 +
  iOS 17 API 编写（避开 iOS 18+ 独占 API），但仍需在 macOS/Xcode 或
  GitHub Actions 首次构建时修正可能的编译问题（尤其与子任务 A 接口的
  对接处、Darwin POSIX 签名细节）。
- **元数据格式不确定**：容器 metadata plist 的键名与 xattr 名称按已知
  布局多路径尝试；若真机上全部落空，容器会显示为「未知容器」且不参与
  一键全锁——此时需根据真机诊断补标识来源（或接 LaunchServices 映射）。
- **授权粒度假设**：假设容器根授权覆盖其子树文件操作；引擎同时尽力
  申请目标自身授权，目标授权失败但容器授权成功时继续执行。若 hotd0g
  实际要求逐路径授权且容器授权不覆盖子树，锁死会逐项报错（日志可见），
  需在引擎 `withGrants` 处调整策略。
- **carrier 与 iOS 版本**：部署目标 17.0 只是编译下限；hotd0g 在
  iOS 18+ 需要 carrier（AUDIT.md 已核实），iOS 17 行为以 A 的实现为准。
- **锁死副作用**：个别 App 锁开屏目录会闪退（已有默认白名单一例）；
  首次务必单项测试、确认不闪退再批量。纯联网实时广告不在本工具范围。
- **清空不可逆**：锁死会清空广告目录内容、改写广告配置文件；恢复只
  恢复权限，不还原内容（广告素材本可由 App 重建）。
- 目录大小统计有深度（6）与条目（20000）上限，超大缓存显示为近似值。
