# HotdogBridge 说明（子任务 A）

范围：只做开屏广告精准锁死所需的 hotd0g 授权桥。Bundle ID
`com.muzifafa.adlock`，App Group `group.com.muzifafa.adlock`，明确排除
MobileGestalt。本子任务只写了四个文件：

- `app/Sources/HotdogBridge.h`
- `app/Sources/HotdogBridge.m`
- `app/Sources/AccessProvider.swift`
- `app/docs/HOTDOG_BRIDGE_NOTES.md`（本文件）

## 来源与许可证

- 漏洞/技术：hotd0g，Simon Münch (lostfnm)，
  https://github.com/lostfnm/hotd0g，GPL-3.0-or-later。
- 参考实现（仅纯文本阅读，未运行/构建/复制上游文件）：
  kolbicz/WQFiles 的 `WQHotdog.h/.m`、`WQAccess.h/.m`、`WQAccessSafety.h`
  与本仓 `AUDIT.md`。WQFiles 为 GPL-3.0-or-later。
- 本实现为等价重写/原创代码：保留机制必需的事实常量（bookmark 记录键
  `0x2070`/`0xf080`/`0xf081`、记录类型 `0x0101`/`0x0601`、provider ID、
  `fp:/<blob>/<provider>//<item>` 拼法、Photos 穿越层数、LocalStorage
  `fid=<inode>`），其余结构、命名、诊断与安全检查均为 AdLock 自有写法。
  三个源文件头均保留 GPL-3.0-or-later 声明；分发 IPA 时须同步提供对应
  源码（见 AUDIT.md）。

## 机制要点（与 WQ 文本核对后）

1. siriactionsd 提供 `com.apple.siri.VoiceShortcuts.xpc`，
   `-resolveBookmarkData:` 把调用方 bookmark 转成 sandbox extension，
   且不复核 bookmark 的 FileProvider 签名。把真实 FileProvider carrier
   bookmark 的标识记录（键 `0x2070`，字符串类型 `0x0101`）重写为
   `fp:/<blob>/<provider>//<item>`，即可让目标 provider 解析其目录树
   之外的路径。`<blob>` 是 carrier 标识中不透明前缀，base64 可能含
   `/`，解析时按 `/com.` 切分，不能按 `/` 分段取第二段。
2. 两条伪造路由：
   - PhotosFileProvider（`com.apple.mobileslideshow.PhotosFileProvider`）
     接受 `../` 穿越。其目录树在 Containers 下四层：Containers 为
     `../../../..`，Media/Library 为先上五层再进 `Media`/`Library`，
     子路径直接拼接。主路由。
   - LocalStorage（`com.apple.FileProvider.LocalStorage`）接受
     `fid=<inode>`。inode 先 `lstat`，读不到时从
     `/private/var/mobile` 逐层授权父目录、`readdir` 取 `d_ino` 下钻；
     boot inode 本身读不到时在 8 秒预算内探测 `fid=1..512` 并比对解析
     路径。兜底路由。
   - plain bookmark（目标自身 bookmark 直接解析）无需 carrier，
     iOS 15–17 可用，iOS 18+ 对容器路径被拒；本实现仍作最后兜底，
     iOS 27.3 上预期失败，不依赖它。
3. 回复是 `FPSandboxingURLWrapper`，用 KVC 读 `scope`（token 字节）、
   `url`，以及可选的 `promiseScope`、
   `originalDocumentURLWrapper.scope`。可选键必须分开读，老系统缺键时
   不能连 token 一起丢。额外 extension 要 consume 才完整，但内核对
   进程持有数有上限，本实现只保留最新 32 个、释放更旧的。
4. token 用动态解析的 `sandbox_extension_consume` 消费、
   `sandbox_extension_release` 释放，不链接私有框架。consume 后必须
   实测目标可打开/可列目录（daemon 可能解析到父目录），不能只信回复
   URL 的拼写。
5. 发出的 bookmark 要剥掉 sandbox extension 记录（键 `0xf080`/`0xf081`）：
   siriactionsd 会 consume 嵌入的 extension 且不释放，几百次后耗尽并
   拒绝一切（WQ 在 iOS 16/17/18 观察到）。连接探测的自身目录 bookmark
   例外保留，否则某些版本上 daemon 读不进去、EPERM 含义变模糊。
6. XPC 连接：`NSXPCConnection` 在 iOS SDK 中标 unavailable，用本地
   protocol 声明绕开；优先 dlopen VoiceShortcuts 等框架拿到真实
   protocol `VCVoiceShortcutManagerXPCInterface`，失败再退本地声明
   （此时需把 `FPSandboxingURLWrapper` 加入回复参数的允许类集）。
   回复 block 必须是三参数签名。连接要以“解析自身 tmp bookmark 并
   收到回复”证明可用，proxy 对象非空不算。连接单飞（并发 grant 等待
   同一次尝试）、失败 5 秒内不重试、单路径失败 6 秒内返回缓存错误码。
7. XPC 4097（连接被切）常见原因是签名 `application-identifier` 去掉
   team ID 后与安装 Bundle ID 不一致、或 LaunchServices 无此 App 记录；
   也可能是 siriactionsd 卡住需重启。诊断里动态读 SecTask
   entitlements/signing identifier 并与安装 ID 比对。Siri entitlement
   （`com.apple.developer.siri`）与 get-task-allow 在 WQ 的
   iPadOS 27.0.1 实测中都不是连接前置条件，本实现只作诊断展示。

## Carrier 设计（与 WQ 的差异）

- 只支持文档选择器给出的 security-scoped URL：`setCarrier(url:)` 在
  startAccessing 期间以 options 0 创建 bookmark（与 WQ 一致；起作用的
  是 FileProvider 标识记录，自身 security scope 不需要，嵌入 extension
  发送前也会剥掉），校验含 FileProvider 标识后把 bookmark 数据存
  UserDefaults（键 `AdLockHotdogCarrierBookmark.v1`）。所选文件夹内容
  从不读取。
- 启动恢复：`HotdogAccessProvider.init` 调 `adlock_restore_carrier()`，
  首次使用也会惰性恢复。存量 bookmark 校验失败时状态为
  `staleBookmark` 且不静默删除，UI 应提示重新选择；
  `clearCarrier()` 才删除。
- 状态四分：`notSet`（未设置）/ `staleBookmark`（bookmark 失效）/
  `xpcRejected`（carrier 有效但服务 4097/EPERM 拒绝，成功连接或重设
  carrier 后清除）/ `ready`（可尝试授权，不保证成功）。
- iOS 18+（含目标 iOS 27.3）伪造路由需要 FileProvider carrier；
  carrier 可以是“我的 iPhone”下文件夹（LocalStorage）或 iCloud Drive
  文件夹（CloudDocs），**iCloud Drive 不是绝对必需**。
- 砍掉了 WQ 的自动 carrier 发现（自身 Documents、Mobile Documents、
  File Provider Storage 扫描）。AdLock 首次使用必须走一次文档选择器；
  换来的是状态可解释、无后台扫描。若真机发现选择器路线不可用，再
  考虑补自动发现。

## 路径策略

- 规范化：先 `stringByStandardizingPath` 再补 `/private` 前缀，统一为
  `/private/var/...` 形式（顺序反了会把一种拼写改坏，WQ 踩过）。
- 只允许 `/private/var/mobile/Containers`、`.../Media`、`.../Library`
  本身及其下路径；`/private/var/mobile` 本身不允许（比 WQ 窄，
  AdLock 用不到）。含 NUL、相对路径一律拒绝。
- `grant(path:write:)` 的 `write` 只记录意图：该机制的 token 不分
  读写，且 AdLock 自己锁成 0555 的目录必须仍可授权以便恢复，所以
  不以 mode 位判写权限；真实权限错误由 checked chmod 与文件操作暴露。

## Checked chmod

`adlock_checked_chmod` / `checkedChmod(path:mode:)`：

- 拒绝三个根目录本身、符号链接、特殊文件、非当前 uid 所有者；
- 先 `lstat` 记录 dev/inode/类型；父目录逐组件
  `openat(O_SEARCH|O_NOFOLLOW)` 打开，祖先被沙盒拒绝逐步穿越
  （EPERM/EACCES/EINVAL）时退到单次打开 + `F_GETPATH` 精确比对
  （祖先是符号链接则路径不一致被拒；最终组件是符号链接给 ELOOP，
  不走 fallback）；
- `fstatat(AT_SYMLINK_NOFOLLOW)` 与 `openat(O_NOFOLLOW)` 后两次核对
  dev/inode/类型与首次 `lstat` 一致，防路径替换；
- 对钉住的 fd `fchmod`，保留 setuid/setgid/sticky，只改 rwx
  （mode 掩码 0777），事后 `fstat` 校验。
- 调用方须已持有覆盖该路径（或其父目录）的 grant；Swift 版
  `checkedChmod` 内部先 grant 再 chmod。

列目录不在桥内：Swift `listDirectory` 先 grant，再用 FileManager
列目录，返回排序后的完整子路径。

## Swift 接口

`HotdogAccessProvider`（`shared` 单例或自建实例）：

- `grant(path:write:) -> Result<AccessGrant, Error>`
- `release(_ grant: AccessGrant)`（引用计数，末次释放才还给内核）
- `listDirectory(path:) -> Result<[String], Error>`（完整路径）
- `carrierReady: Bool`、`carrierState`、`statusText`、`diagnosticsText`
- `setCarrier(url:) throws`、`clearCarrier()`
- `checkedChmod(path:mode:) throws`（附加便利接口）
- `AccessGrant { path, handle, write }`

handle 缓存以规范化路径为键、NSLock 保护；XPC 在锁外执行，并发同
路径 grant 竞态时保留先到 handle、释放后到者。grant/list/chmod 均
阻塞，须在后台线程调用。错误映射区分未设 carrier / 书签失效 /
服务拒绝 / 无 token，UI 可据此引导设置。

集成前提（其他子任务）：App target 的 bridging header 需
`#import "HotdogBridge.h"`；部署目标 iOS 17.0，未用 iOS 18+ 独占 API；
只依赖 Foundation（UIKit 不需要）。模拟器上 grant 返回
`serviceUnreachable`，carrier/chmod 逻辑可编译运行但路径策略会拒绝
模拟器路径。

## 已知风险与未验证点（真机验证前不要当事实）

1. **未编译、未真机验证**：本机无 Xcode/iOS SDK，以上代码只做过
   文本自查。NS_ENUM 的 Swift case 名（如 `.xpcRejected`）、
   `NSString **` 出参桥接、本地 XPC protocol 声明等需首次 macOS
   构建时核对。
2. Photos 穿越层数（Containers 下四层）来自 WQ 文本；iOS 27.3
   正式版上 WQ 可用（Felix 实测）是旁证，但 AdLock 的 Bundle ID/
   签名组合下是否同样成立未验证。签名 application-identifier 必须
   与安装的 `com.muzifafa.adlock` 一致，否则大概率 4097。
3. App Group `group.com.muzifafa.adlock` 对 hotd0g 本身按 WQ 说法不是
   必需；保留它不影响本桥（carrier 存标准 UserDefaults，未用 group
   suite）。全能签是否勾选应用程序组、是否加 Siri entitlement，
   需真机对照（AUDIT.md 有建议顺序）。
4. 文档选择器选“我的 iPhone”文件夹的 bookmark 是否一定带
   FileProvider 标识，依赖所选位置是否属于 LocalStorage domain；
   `setCarrier` 会校验并给出明确错误，但哪些位置可选需真机确认。
   bookmark 以 options 0 创建、跨启动仅靠 blob 工作，是 WQ 的做法；
   若系统版本要求 security-scoped bookmark 才能持久化，表现为
   重启后 `staleBookmark` 或授权无 token，届时再改创建选项。
5. LocalStorage fid 路由的 boot inode 探测（1..512）与逐层下钻未在
   本实现中验证；Photos 路由成功时不会走到它。`d_ino` 在 APFS 上
   与 `st_ino` 一致是假设。
6. checked chmod 的父目录逐步穿越在容器祖先上可能被沙盒拒绝，
   fallback 单次打开依赖 token 覆盖父目录查找；若 grant 只覆盖目标
   本身、父目录 `F_GETPATH` 打开仍被拒，chmod 会失败并报打开父目录
   错误——真机若出现，应改为先 grant 父目录再 chmod（引擎层可调）。
   另外目标为 0000 等不可读 mode 时 `openat(O_RDONLY)` 会失败；
   AdLock 只用 0555/0444/0755，不受影响。
7. 失败缓存（连接 5 秒、路径 6 秒）意味着刚修好 carrier/签名后
   立刻重试可能仍拿到缓存错误；重设 carrier 会清路径缓存，连接
   缓存需等 5 秒或重启 App。
8. 诊断中的 entitlement/identity 读取依赖动态符号与
   `LSBundleRecord` 私有类，任一缺失只降级为“未知”，不影响授权；
   但这些字符串会进诊断文本，分享诊断前注意其中含 Bundle ID。
9. 本桥不做容器枚举/Bundle ID 映射（子任务 B/C 范围）；列
   Containers 父目录依赖 grant 成功后 FileManager 可读，未验证
   iOS 27.3 上父目录列举完整性。
