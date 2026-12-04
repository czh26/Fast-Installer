# Fast Uninstaller 技术架构与功能规划

> [!NOTE]
> **项目定位**：追求极致速度、彻底清理与零误删安全边界的 Windows 现代卸载与文件清理工具（技术栈：**Rust Edition 2024 + `windows-rs` + Slint**）。
>
> **当前仓库骨架现状**：已实现基于 `rayon` 并行枚举 `HKLM`（64/32 位视图）与 `HKCU` 注册表卸载项、即时内存过滤、按列排序以及 `ShellExecuteW` 启动原卸载器。

## 零、现有骨架诊断与核心工程原则

在进入全面功能开发前，结合当前代码实现（`crates/core` 与 `crates/app`）识别出 **3 个必须优先修正的底层问题**：
1. **去重规则过宽导致误吞条目**（`crates/core/src/registry.rs`）：当前按 `(name.to_lowercase(), version)` 去重，会把同版本同时安装的 32 位与 64 位独立组件（如 VC++ Redistributable x86/x64）或系统级与用户级共存软件吞掉一个。
2. **底层过早丢弃隐藏/失效条目**（`crates/core/src/registry.rs`）：当前 `read_app` 在解析阶段直接过滤丢弃了 `SystemComponent == 1`、`ParentKeyName` 非空、补丁更新及无卸载命令的项，导致上层无法实现「系统组件 / 隐藏程序」标签页与「失效僵尸条目清理」。
3. **UI 表格组件扩展受限**（`crates/app/ui/app.slint` & `crates/app/src/main.rs`）：当前使用 `StandardTableView`（`[[StandardListViewItem]]`），每次按键搜索都会全量重建嵌套 `VecModel`，且不支持软件图标、多选框、颜色高亮角标与行级右键菜单。

因此，后续演进遵循 **四大核心工程原则**：
- **真秒开**：`asInvoker` 无 UAC 阻塞启动，冷启动首帧 `< 30 ms`，千条列表按键检索 `< 0.5 ms`。
- **真干净**：进程树级退出监控 + 热点/全盘文件 + 注册表 + 服务/计划任务/防火墙/`PATH` 全链路扫描。
- **零误删**：`InstallLocation` 合法性门槛 + 跨软件路径前缀树（Trie）排他校验 + 个人数据强制独立分组 + 核心白名单。
- **可反悔**：自管事务隔离区（文件与二进制注册表 Hive 快照）实现 100% 原子级一键回滚。

---

## 一、整体系统架构：权限分离与虚拟化 UI

### 1.1 为什么主程序绝不能内嵌 `requireAdministrator`

如果把主程序 manifest 直接设为 `requireAdministrator`，会在 Windows 上引发三个致命副作用：
1. **Explorer 拖放失效（UIPI 界面特权隔离）**：Windows UIPI 禁止普通完整性级别（Medium Integrity）的 `explorer.exe` 向高完整性级别（High Integrity）窗口发起 OLE 拖放，会导致「拖放桌面快捷方式定位软件」功能彻底失效。
2. **多账户下用户上下文错位（Split-Account UAC）**：当标准用户通过 UAC 输入管理员账号密码提权后，进程的 `HKCU`、`%AppData%`、`%LocalAppData%` 会变成**管理员账户**的目录与注册表视图，导致当前桌面用户安装的用户级应用（如微信、VS Code、Scoop、Electron 应用）全部漏扫或扫错残留目录。
3. **破坏高频轻量使用体验**：绝大多数日常操作（启动秒开查软件、算目录大小、跳转安装目录、卸载用户级应用）均不需要管理员权限，一启动就黑屏弹 UAC 会严重破坏“快到没感觉”的定位。

### 1.2 双进程按需提权架构（`asInvoker` UI + Elevated Worker）

采用 **普通权限前端界面 + 按需拉起提权工作守护进程** 的分离模型：

| 进程角色 | 权限级别 | 核心职责 |
|---|---|---|
| **UI 主进程**（默认入口） | `asInvoker`（Medium Integrity） | Slint 界面渲染、接收 Explorer 拖放、读取 `HKLM`/`HKCU` 卸载项（`KEY_READ` 普通用户完全可读）、枚举当前用户 `PackageManager`、热点目录浅扫、启动用户级卸载器、保存用户隔离区索引 |
| **提权守护子进程**（`uninstaller.exe --elevated-worker`） | `runas`（High Integrity） | 仅在首次需要高权限操作时拉起（卸载 `HKLM` 软件、清理 `Program Files`/`HKLM`/服务/计划任务/防火墙、读取 NTFS MFT/USN、全局内核句柄探测）；启动后按需开启 `SeBackupPrivilege`、`SeRestorePrivilege`、`SeDebugPrivilege` |

- **单次 UAC 体验**：整个会话最多弹一次 UAC；Worker 常驻监听，空闲超时（默认 10 分钟无任务）或主窗口退出时自动销毁。
- **安全命名管道 IPC**：通过随机命名管道 `\\.\pipe\FastUninstaller_<SessionId>_<Random>` 通信，创建时显式设置 DACL 仅允许当前登录用户 SID 与管理员组连接，并通过 `GetNamedPipeClientProcessId` 校验连接方确为主进程 PID；指令与流式进度采用 `postcard` 二进制序列化。

```mermaid
sequenceDiagram
    participant U as 用户 / Explorer
    participant UI as UI 主进程 (asInvoker)
    participant W as Elevated Worker (runas)
    U->>UI: 启动 / 拖放快捷方式 / 搜索
    UI-->>U: 30ms 内渲染列表 (普通权限无 UAC)
    U->>UI: 触发 HKLM 卸载 / 清理系统残留 / 深度解锁
    alt Worker 未启动
        UI->>W: ShellExecuteExW(runas, --elevated-worker --pipe=...)
        W-->>UI: UAC 授权后建立安全命名管道连接
    end
    UI->>W: 发送任务指令 (含当前用户 SID / 真实 AppData 路径)
    W-->>UI: 流式回传进度、句柄列表与清理事务日志
    UI-->>U: 刷新列表与撤销中心
```

### 1.3 Slint 虚拟化自定义列表架构

- **替换 `StandardTableView`**：改用 Slint `ListView` 自绘行组件 `AppTableRow`，彻底解决无法显示图标、多选框、角标和右键菜单的问题。
- **单层扁平模型**：Rust 侧在 UI 线程维护扁平 `VecModel<AppRowUi>`（字段：`app_id`、`checked`、`icon: slint::Image`、`name`、`publisher`、`version`、`size_text`、`install_date`、`source_badge`、`row_status` 如新安装/无效条目/无签名/已追踪），搜索与排序只计算可见索引切片，避免频繁销毁重建嵌套 `VecModel` 与重复文本拷贝。
- **异步图标流水线**：首屏用统一占位图标秒出 → 后台线程池按可见优先级解析 `DisplayIcon` / `.exe`（`PrivateExtractIconsW` / `SHGetFileInfoW`）→ 将解码后的 RGBA 图标写入本地二进制缓存 → 通过 `upgrade_in_event_loop` 增量回填行图标。

---

## 二、快速检索与多源聚合（让「找软件」快到没感觉）

### 2.1 搜索与匹配引擎升级

| 功能 | 说明 | 技术实现与避坑要点 |
|---|---|---|
| **多音字拼音 + 首字母 + 双拼** | 输 `wx` 找「微信」，输 `qqyy` 找「QQ音乐」，输 `dd` 找「钉钉」 | 弃用只转单一读音的 `pinyin` crate（遇到「乐」「长」「行」等多音字会失效），改用 **`ib-pinyin` / `ib-matcher`**（Everything 拼音插件同款底层），原生支持多音字（Heteronyms）、全拼、首字母简拼及常见双拼方案混合匹配 |
| **模糊匹配 + 多字段打分** | 拼写误差容错，最相关的排最前 | 结合 `nucleo-matcher` 对软件名称、发布者、包 ID、主可执行文件名分别打分并加权合并（精确前缀 > 首字母完整命中 > 名称模糊 > 发布者匹配） |
| **分层缓存策略（避免无效缓存）** | 冷启动瞬间出列表，后台静默校准 | **避坑**：注册表父键 `Uninstall` 的 `LastWriteTime` 在软件原地覆盖升级（子键名未变，仅修改 `DisplayVersion`）时**不会变更**，且 `rayon` 全扫注册表本就只需 `5~15 ms`。因此注册表每次启动直接后台全扫校准；磁盘持久化缓存（`rkyv` / `postcard` 存 `%LocalAppData%\FastUninstaller\cache`）聚焦于**慢数据**：**图标纹理缓存、真实目录体积缓存、数字签名校验缓存、UWP 清单快照** |
| **实时自动刷新** | 外部安装/卸载后界面自动更新 | 后台监听线程通过 `RegNotifyChangeKeyValue`（`REG_NOTIFY_CHANGE_NAME \| REG_NOTIFY_CHANGE_LAST_SET`）监控三处 `Uninstall` 根键及 `PackageCatalog` 变更，防抖 `500 ms` 后增量更新状态 |
| **补全缺失 `InstallDate`** | 解决 30%~40% 安装包不写日期的问题 | 打开子键时同步调用 `RegQueryInfoKeyW` 获取该子键自身的 `ftLastWriteTime`（`FILETIME` 转本地日期）作为兜底安装日期，在详情中注明「精确写入 / 注册表键时间推断」 |

### 2.2 数据源扩展、精准去重与分类模型

- **保留全量注册表元数据（修正 `registry.rs` 早期丢弃问题）**：
  - `core` 层不再跳过 `SystemComponent=1` 或无卸载命令的项，而是保留全部条目并附带 `AppFlags` 位标记：`SYSTEM_COMPONENT`、`UPDATE_OR_HOTFIX`（`ReleaseType` / `ParentKeyName`）、`WINDOWS_INSTALLER`、`NO_REMOVE`、`NO_MODIFY`、`NO_REPAIR`、`BROKEN_UNINSTALLER`（命令行解析后的 `.exe` 不存在且非有效 MSI）。
  - 同步采集 `ModifyPath`、`InstallSource`、`URLInfoAbout`、`HelpLink`、`Comments` 供详情抽屉和卸载器识别使用。
- **科学去重规则（修正 `(name, version)` 误吞问题）**：
  - 仅当两条记录**规范化后的 `UninstallString` 完全相同**，或明确为同一注册表子键在 `HKLM` 64/32 反射视图中的镜像时才合并；同版本但独立安装的 x64 / x86 运行库或 `Machine` / `User` 双实例保留为独立行并标注架构与作用域。
- **多来源实体归并（Entity Resolution，防止同一软件出现 2~3 行）**：
  - **权威主源**：① 注册表 Win32 ARP（`HKLM` 64/32 + `HKCU`） + ② `Windows.Management.Deployment.PackageManager`（UWP / MSIX / 商店应用）。
  - **包管理器增强源**：`winget`（直接解析本地 SQLite 源索引而非拉起慢速 CLI）、`Scoop`（扫描 `~\scoop\apps\*`）、`Chocolatey`（`C:\ProgramData\chocolatey\lib`）。若应用已存在于主源，**仅合并附加 `[winget]` / `[scoop]` 徽章与包 ID**，不重复新增行；仅将未写注册表的纯绿色包补充为独立条目。
  - **便携/绿色软件**：支持用户添加常用绿色软件根目录（如 `D:\Tools`、`%LocalAppData%\Programs`），读取主 exe 的 `GetFileVersionInfoW` 信息纳入管理。
- **列信息、分类标签与一键筛选**：
  - 展示列：图标、名称、发布者、版本、体积（先显 `EstimatedSize`，后台并行算出真实体积后回填）、安装日期、**最近使用时间**（解析 `UserAssist` ROT13 计数 + `Prefetch` `.pf` 时间戳 + `AppCompatCache`）、**数字签名**（`WinVerifyTrust` 异步验证：有效 / 无签名 / 签名异常）、来源/位数。
  - 分类标签页：`全部应用`、`系统组件`、`Windows 商店 (UWP)`、`绿色便携`、`隐藏与更新`。
  - 快捷筛选胶囊：`最近 7 天安装`、`半年未用`、`体积 > 1GB`、`无有效签名`、`失效/僵尸条目`、`已安装追踪`。

---

## 三、彻底清理残留与防误删安全边界（核心竞争力）

### 3.1 全链路残留扫描范围

- **文件系统**：
  - `InstallLocation` 及从 `UninstallString` / `DisplayIcon` 推导的真实程序根目录
  - `%AppData%`（Roaming）、`%LocalAppData%`、`%LocalAppData%Low`、`%ProgramData%`、`%Temp%`
  - `Program Files`、`Program Files (x86)`、`Common Files`、`Common Files (x86)` 下匹配目录
  - `%UserProfile%` 下的点号配置目录（`.config\<app>`、`.<app>`）及 `Documents` 子目录（归入个人数据隔离组）
  - **快捷方式**：当前用户与公共桌面、`Start Menu\Programs`、`Quick Launch`、`User Pinned\TaskBar` 中的 `.lnk` / `.url`（使用 `IShellLinkW` 或无 COM 轻量二进制 `.lnk` 解析器核验目标与工作目录是否指向被删目录）
  - 清理结束后的**空父目录**自底向上回收（仅限非系统公共目录）
- **注册表**：
  - `HKCU` / `HKLM\Software\<Publisher>\<App>` 与 `Software\<App>`（含 `WOW6432Node`）
  - `...\CurrentVersion\Uninstall\<Key>` 自身残留
  - `...\CurrentVersion\App Paths\<exe>`
  - `...\CurrentVersion\Run`、`RunOnce`、`Explorer\StartupApproved\Run`
  - `HKCR\.ext`、`HKCR\<ProgID>`、`Explorer\FileExts\...\OpenWithProgids`、`RegisteredApplications`、`ApplicationAssociationToasts`
  - `HKCR\*\shell`、`Directory\shell`、`Directory\Background\shell`、`Drive\shell`、`shellex\ContextMenuHandlers`
  - `HKCR\CLSID`、`TypeLib`、`Interface`（校验 `InprocServer32` / `LocalServer32` 路径归属被删独占目录，且目标模块已不存在或即将删除）
  - `HKLM\SOFTWARE\Classes\Installer\Products`、`Installer\Folders`、`Installer\UpgradeCodes`（注意将标准 `{GUID}` 转换为 Windows Installer 压缩 Packed GUID 后匹配）
  - 系统痕迹：`SharedDLLs`（**强制校验 DWORD 引用计数**：仅当计数值 `<= 1` 或对应 DLL 已不存在时才允许清理，绝不盲删共享库）、`MUICache`、`AppCompatFlags\Compatibility Assistant\Store`、`FeatureUsage`
- **系统级对象（防流氓软件复活重灾区）**：
  - **Windows 服务**：通过 `EnumServicesStatusExW` + `QueryServiceConfigW` 检查 `lpBinaryPathName` 是否指向目标安装目录；严格区分普通用户态服务与内核驱动服务（`SERVICE_KERNEL_DRIVER` / `SERVICE_FILE_SYSTEM_DRIVER`），驱动服务需额外高风险警示，先尝试安全停止服务再标记删除。
  - **计划任务**：通过 Task Scheduler COM（`ITaskService`）递归遍历全部任务目录，检查 `IExecAction::Path` 与 `Arguments` 是否引用目标目录。
  - **防火墙规则**：通过 `INetFwPolicy2::Rules` 匹配 `ApplicationName` 指向目标路径的入站/出站规则。
  - **环境变量 `PATH`**：
    - **关键工程避坑**：`HKCU\Environment` 与 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` 中的 `Path` 值类型通常为 **`REG_EXPAND_SZ`**（包含 `%SystemRoot%`、`%USERPROFILE%` 等未展开变量）。读取与剔除失效目录段时必须操作原始未展开字符串，并**原样以 `REG_EXPAND_SZ` 写回**（切忌展开后写成 `REG_SZ` 损坏系统环境变量），修改后广播 `SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, w!("Environment"), SMTO_ABORTIFHUNG, 1000, ...)`。
  - **浏览器扩展与驱动文件（进阶）**：识别关联的 Chromium/Edge 扩展注册表与策略项，以及软件独占安装下的第三方 `.sys` 驱动（强制二次高风险确认）。

### 3.2 `InstallLocation` 合法性与跨软件路径前缀树（Trie）排他校验

针对劣质安装包把 `InstallLocation` 误写成 `D:\`、`D:\Software`、`C:\Program Files` 或多款工具共享同一母目录的高危场景，执行 **四道硬门槛**：
1. **系统与公共目录硬黑名单**：盘符根目录（`C:\`、`D:\`）、`Windows`、`System32`、`SysWOW64`、`Program Files` 本身、`Program Files (x86)` 本身、`Common Files` 本身、`ProgramData` 本身、`Users`、`%UserProfile%` 本身、`AppData` 及其三层子根目录、`Desktop`、`Documents`、`Downloads` 本身，一律禁止整体纳入清理。
2. **目录深度与混装检测**：若非专用标准安装层级（如自定义目录 `D:\MyTools`），探测该目录下是否存在明显无关的独立 `.exe` / 独立软件子目录；一旦检测到混装特征，自动降级为仅匹配已知关联文件而非整目录勾选。
3. **跨软件路径前缀树（Path Prefix Trie）排他校验**：
   - 扫描前将当前机器**所有其他仍在安装状态的软件**的 `InstallLocation`、`UninstallString` 所在目录、`DisplayIcon` 所在目录构建成大小写不敏感的路径前缀树。
   - 若目标待删目录 `P` 是任一其他在装软件目录的**祖先目录或完全重合目录**（如同厂多款软件共用 `C:\Program Files\JetBrains` 或用户在 `D:\Apps` 下平铺了十几个工具），**严禁整目录勾选删除**！必须回退为子级专属目录或按文件名/签名精确匹配。
4. **同厂商注册表子树保护**：清理 `HKCU\Software\<Publisher>\<App>` 后，若 `<Publisher>` 下仍有其他在装软件子键（例如卸载 `QQ音乐` 时仍装有 `WeChat`），严禁向上级联删除 `<Publisher>` 键。

### 3.3 双维度残留评估模型：「证据置信度」×「数据性质」

打破传统只看关键词匹配度的单维度分类，将扫描结果按 **证据强度 × 数据性质** 四分组展示：

| 分组类别 | 判定依据 | 默认勾选状态 | 设计目的 |
|---|---|---|---|
| 🟢 **高置信度 · 程序残留/缓存** | 路径指向通过排他校验的 `InstallLocation`；直接绑定该目录的 `Uninstall` 键、服务、计划任务、失效快捷方式、程序日志/缓存 | ✅ **默认勾选** | 安全、精准移除软件本体与运行垃圾 |
| 🛡️ **个人数据 / 存档 / 用户配置（独立分组）** | 虽 100% 属于该软件，但命中个人数据特征：`Documents\My Games`、`Saved Games`、`WeChat Files`、`Tencent Files`、浏览器用户配置、IDE 配置（`.vscode`/`JetBrains`）、本地数据库/工程目录、离线授权文件 | ❌ **强制默认不勾选** | 即使置信度极高也不默认删除，杜绝卸载游戏丢存档、卸载聊天软件丢记录的不可逆事故；用户可显式勾选“连同个人数据一并删除” |
| 🟡 **中置信度 · 疑似关联项** | 键名或目录名与软件名/厂商名精确匹配，但内部无明确绝对路径指向证据 | ❌ **默认不勾选** | 展示路径与体积供用户人工复核后勾选 |
| 🔴 **低置信度 · 弱关键词命中** | 仅包含部分词根或简称缩写模糊命中 | ❌ **默认折叠隐藏** | 默认不干扰用户，仅在打开「高级/低置信度视图」时显示 |

> [!WARNING]
> **内置核心保护白名单**：`Microsoft`、`Windows`、`Windows Defender`、`.NET`、VC++ 运行库（`VCRuntime` / `msvcp*`）、WebView2、DirectX、硬件驱动核心组件（NVIDIA / AMD / Intel / Realtek 共享目录与驱动存储）、Windows Installer 共享基建。命中白名单的项一律阻断勾选。

---

## 四、卸载流程增强与进程树追踪

### 4.1 解决卸载器“自复制秒退”难题：Windows Job Object 进程树监控

NSIS、Inno Setup、Squirrel 等卸载器位于软件安装目录内，由于 Windows 锁定运行中 `.exe` 文件不允许自删，它们启动后通常在 `100 ms` 内把自己复制到 `%Temp%` 拉起子进程，然后原卸载进程立即退出（`ExitCode = 0`）。若仅等待原进程句柄，残留扫描会在用户刚打开卸载界面时就提前抢跑。

**工程解决方案**：
1. 创建 `JobObject`（`CreateJobObjectW`），绑定 `AssociateCompletionPortInformation` 完成端口（注意**不设置** `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，避免主程序意外退出时误杀正在收尾的卸载器）。
2. 以 `CREATE_SUSPENDED` 创建卸载进程（需提权则由 Elevated Worker 执行），通过 `AssignProcessToJobObject` 绑定后再 `ResumeThread`。
3. 在后台等待完成端口收到 **`JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`**——这代表原卸载器及其派生的**全部子孙进程树均已彻底退出**。
4. **脱离进程树的异步安装器兜底**：对于少数通过 COM 服务或 `msiexec` 系统服务后台执行导致主进程提前退出的场景，辅以「目标 `Uninstall` 键消失 + 安装目录文件写入静默期（`1.5s` 无变化）」复合判定完成状态。

### 4.2 安装包类型指纹识别与批量静默卸载队列

通过检查 PE 资源 `VersionInfo`、内嵌 XML Manifest 与 PE Overlay 特征识别安装器类型：

| 安装器类型 | 识别指纹 | 静默参数与关键工程细节 |
|---|---|---|
| **MSI (Windows Installer)** | `WindowsInstaller=1` 或 `{GUID}` | `msiexec.exe /x {GUID} /qn /norestart`；启动前先探测全局互斥量 **`Global\_MSIExecute`**，若系统正有其他安装/更新占用则排队等待，避免直接报 `1618` 失败 |
| **NSIS** | Manifest `Nullsoft.NSIS` / Overlay 特征 | `"<uninst.exe>" /S _?=<InstallLocation>`（**关键细节**：`_?=` 必须位于命令行末尾且**路径不加引号**！它会阻止 NSIS 自复制到 `%Temp%` 并强制前台同步运行，退出后由我们清理遗留的 `uninst.exe`） |
| **Inno Setup** | Manifest `JR.Inno.Setup` / `unins000.dat` | `"<unins000.exe>" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART` |
| **WiX Burn / Bootstrapper** | PE 资源 `WixBundle` / Package Cache | `"<bundle.exe>" /uninstall /quiet /norestart` |
| **InstallShield** | `InstallShield` VersionInfo | `/s`（MSI 包装器则追加 `/v"/qn"`） |
| **Electron Squirrel** | `Update.exe --uninstall` | `"<Update.exe>" --uninstall -s` |
| **未知 / 国产自绘卸载器** | DuiLib / Qt / 无特征自定义 exe | **严禁盲传 `/S`**（易引起崩溃或直接报错）；批量卸载时标记为「交互卸载」，在串行队列中依次弹出界面并等待其 Job Object 归零 |

- **卸载前进程占用预检**：启动卸载前自动调用内部 `unlock::rm`（Restart Manager `RmGetList`）列出正在占用目标目录的进程与托盘常驻服务，提供「一键结束占用进程并继续卸载」，大幅减少卸载报错与强制重启提示。
- **批量卸载流水线**：多选软件 → 统一预检占用进程 → 串行排队执行各自卸载器（防止磁盘 I/O 争抢与 MSI 锁冲突）→ 全部完成后**合并生成一份按软件分组的统一残留清理清单** → 用户一次勾选、统一清理。
- **双入口强制卸载**：
  1. 列表条目卸载器失效/损坏时：直接跳过原卸载器，进入残留扫描与清理；
  2. **按任意文件夹 / `.exe` 强制清理**：针对未写入注册表的绿色软件或半截安装残骸，选取目录或拖入主 `.exe`，提取 PE 厂商/产品名/路径特征反查全盘快捷方式、注册表与系统任务。
- **修复与修改**：对提供 `ModifyPath` 或 MSI 包的应用支持右键一键「修复 / 修改」。

```mermaid
flowchart LR
    A["选择单个 / 批量软件"] --> B["卸载前预检: 检测占用进程 (RM)"]
    B --> C{"原卸载器存在且非强制模式?"}
    C -->|"是"| D["按指纹构造参数 + JobObject 等待进程树归零"]
    C -->|"否 (强制/僵尸条目)"| E["直接走深度扫描"]
    D --> F["全链路扫描 (热点文件/注册表/服务/任务/PATH)"]
    E --> F
    F --> G["Trie 排他校验 + 置信度/个人数据分级展示"]
    G --> H["用户确认勾选"]
    H --> I["创建事务隔离区备份 + 移除残留"]
    I --> J["写入撤销中心 (可随时一键回滚)"]
```

---

## 五、安全兜底：自管事务隔离区（Transactional Quarantine）与一键回滚

### 5.1 为什么用「事务隔离区」取代系统回收站作为撤销核心

- **系统回收站（`$Recycle.Bin`）的缺陷**：文件移入回收站后会被重命名为 `$Rxxxxxx`，遇到超长路径或超出磁盘配额时会**静默退化为永久删除**；用户日常清理回收站也会使软件的撤销记录瞬间失效；更无法保存注册表项、服务定义和环境变量。
- **自管事务隔离区设计**：
  ```text
  %LocalAppData%\FastUninstaller\Quarantine\
  └─ 20261204_030512_WeChat_a8f3c1\
     ├─ manifest.json               # 事务清单：应用元数据、时间戳、文件原路径映射、服务/任务/PATH 变更快照
     ├─ reg_backup\
     │  ├─ 001_hkcu_software.hiv    # RegSaveKeyExW 导出的无损二进制 Hive（完整保留 ACL、二进制值与特殊字符）
     │  └─ readable_export.reg      # 同步生成的文本 .reg 备份，便于用户直观查阅或离线导入
     └─ files\
        └─ payload_0001 ...         # 隔离的残留文件与目录（同卷优先 MoveFileExW 零拷贝瞬间移动，跨卷流式迁移）
  ```
- **撤销中心（Undo Center）**：
  - 列出所有历史卸载与清理事务（时间、软件名、释放体积、文件数、注册表项数）。
  - 支持**整单原子级一键还原**（文件原位还原 + `RegRestoreKeyW`/键值恢复 + `PATH` 恢复），也支持展开单笔事务**按需勾选恢复个别文件**（如事后发现误删了某份配置文件）。
  - **自动配额与清理**：默认保留最近 `14 天` 或总容量上限 `5 GB`（支持设置调整），超限自动清理最早记录，并提供「清空隔离区」入口；支持可选偏好「无备份需求时直接送入系统回收站、永久删除或文件粉碎（覆写后删除）」。

### 5.2 系统还原点（异步辅助防线）

Windows 10/11 家庭/专业版默认常关闭系统保护，且 `SRSetRestorePointW` 内置 **24 小时（1440 分钟）创建冷却期**（24 小时内重复调用会被静默忽略），单次成功创建耗时约 **5~15 秒**。因此：
- 常规单软件卸载**不等待系统还原点**，由毫秒级事务隔离区承担 100% 回滚责任；
- 仅当用户开启选项、执行大批量卸载或清理内核驱动/系统服务时，在后台异步触发 `SRSetRestorePointW`，失败或冷却跳过仅记录状态日志，绝不阻塞卸载主流程。

---

## 六、对标 CrystalIdea Uninstall Tool 与进阶功能矩阵

> [!NOTE]
> 前期对参考目标安装包（第三方 7z 便携重打包，无官方 CrystalIdea 数字签名，内含 `UninstallToolPortable.exe`）仅做了静态结构核查，未实际运行。结合 Uninstall Tool 公开特性与 Revo Uninstaller 特色设计，整理以下对标升级矩阵。

### 6.1 Install & Trace（安装并追踪）—— 混合式高精度追踪引擎

- **纯进程树 ETW 监控的盲区**：Windows 上 `.msi` 安装包实际是由常驻系统后台的 `Windows Installer` 服务（`msiexec.exe /V`，`SYSTEM` 权限独立进程）代写文件与注册表；MSIX / Winget 也经常由系统服务落盘。如果只监控安装包派生的进程树，会**漏掉全部 MSI 写入的文件**；而如果无过滤开启全系统内核 ETW，浏览器与系统服务每秒上万条杂音事件会让追踪库极度膨胀。
- **「轻量快照 + NTFS USN 增量游标 + 进程树归因」混合方案**：
  1. **安装前（`< 80 ms`）**：记录各 NTFS 卷当前 USN 日志尾指针（`FSCTL_QUERY_USN_JOURNAL` → `NextUsn`）+ 拍下关键注册表子树（`Uninstall`、`Run`、`Services`、`App Paths`、`Software` 一二级子键）状态快照。
  2. **安装中**：在 `JobObject` 中运行安装包，记录参与安装过程的进程名称，监听新增 `Uninstall` 键并等待整棵安装进程树结束。
  3. **安装后（`< 200 ms`）**：从记录的 `NextUsn` 游标读取安装窗口期间的内核 USN 变更流（`FSCTL_READ_USN_JOURNAL`，**天然捕获 `msiexec` 系统服务及其他后台安装代理写入的全部文件**），与注册表 Diff 合并并过滤浏览器缓存/`Windows\Prefetch` 等高频系统噪音，生成精确的 `TraceLog`（落盘到 `traces/<app_id>.json`）。
  4. 后续卸载被追踪软件时，优先按 `TraceLog` 执行 **近 100% 精准回滚卸载**。

### 6.2 对标完善与差异化超越功能全表

| 功能模块 | 竞品能力参考 | 我们的实现与超越点 |
|---|---|---|
| **安装并追踪（Install & Trace）** | 启动安装包并记录文件/注册表 | 升级为 **USN 游标 + 注册表快照**混合追踪，完美覆盖 MSI 系统服务代写；后续支持后台静默追踪新安装 |
| **分类标签页与高亮** | 应用 / 系统组件 / 隐藏 / 商店；新装高亮 | 不在底层丢弃数据，分 5 个标签页完整呈现；最近 7 天安装、被追踪、无签名、僵尸条目分别提供高亮色与角标 |
| **启动项管理 + 启动监控** | 统一禁用启动项 + 新增自启动弹通知 | 统一管理 `Run`、启动文件夹、计划任务、服务（遵循 `StartupApproved` 无损禁用）；可选轻量托盘常驻监听 `RegNotifyChangeKeyValue`，新自启动项立即弹窗阻断 |
| **右键集成与拖放定位** | 右键 `.exe`/`.lnk` 卸载；拖放进窗口定位 | 静态右键菜单快速反查定位；因 `asInvoker` 架构，Explorer 拖放桌面快捷方式进窗口原生丝滑可用 |
| **按文件夹/`.exe` 强制清理** | 选中未入库软件的目录直接强力扫尾 | 独立入口 + 提取目标 PE 厂商/版本信息反查全盘注册表、快捷方式与服务 |
| **无效/僵尸条目清理** | 一键只删除失效卸载记录 | 自动检测「卸载程序不存在且安装目录缺失」的条目并标红支持一键移除 |
| **猎人模式（Hunter Mode）** | 借鉴 Revo：准星拖到任意弹窗定位来源 | 拖出悬浮准星 → `WindowFromPoint` → `GetWindowThreadProcessId` → `QueryFullProcessImageNameW` → 反查对应软件，一键定位卸载或结束进程 |
| **详情面板与快捷工具** | 显示安装目录/注册表/官网/在线搜索 | 侧边/底部可展开详情抽屉：全部字段支持一键复制、一键打开目录、写入 `Regedit\LastKey` 一键定位注册表、一键在线搜索甄别流氓捆绑软件 |
| **右键菜单管理器** | — | 集中查看、启用/禁用或清理 Explorer 静态 `shell` 与失效 COM `ContextMenuHandlers` |
| **命令行模式（CLI）与导出** | 常见商业版缺失或较弱 | 基于 `clap` 提供 `fu list [--json\|--csv]`、`fu remove "xxx" --silent --deep`、`fu unlock <path>`；支持导出 CSV / JSON / **带内嵌图标的可打印 HTML 报告** |
| **便携模式与外观** | `portable.flag` 单文件便携 | 同目录存在 `portable.flag` 时所有配置/缓存/日志/本盘隔离区收敛至 `./data/`；内置深色/浅色主题跟随与中英文切换 |

---

## 七、性能工程细节：如何做到极致之“快”

| 场景 | 目标耗时 | 核心技术路径与边界说明 |
|---|---|---|
| **冷启动首帧渲染** | `< 30 ms` | `asInvoker` 免 UAC 启动；窗口骨架优先绘制，并行读取本地 `rkyv`/`postcard` 缓存先亮出图标与体积占位，后台同步校准 |
| **注册表全量枚举** | `5 ~ 15 ms` | `rayon` 分片并行读；减少每个值的字符串重复分配，一次打开子键读全字段与 `ftLastWriteTime` |
| **按键即时搜索** | `< 0.5 ms` | 预构建小写检索文本与拼音元数据索引；`ListView` 扁平 `VecModel` 差量刷新不重建图标纹理 |
| **常规残留文件扫描（Tier 1 默认）** | `5 ~ 20 ms` | **热点目录并行定向浅扫**（`AppData` 三层、`ProgramData`、`Program Files` x2、`Common Files` x2、快捷方式目录），使用 `FindFirstFileExW` + `FindExInfoBasic`（跳过 8.3 短文件名）+ `FIND_FIRST_EX_LARGE_FETCH`；无需管理员权限且**原生兼容 Win11 Dev Drive（ReFS）** |
| **全盘深度扫描 / 绿色软件搜寻（Tier 2 按需）** | `0.8 ~ 1.8 s`（百万级文件） | 仅在用户点选「全盘深度扫描」或「搜寻便携软件」时由 Elevated Worker 读取 **NTFS MFT / `FSCTL_ENUM_USN_DATA`** 构建内存文件索引并复用至会话结束，避免每次卸小软件都强行全盘建索引导致耗时倒退 |
| **目录真实体积计算** | 后台低优流式回填 | 线程池低 I/O 优先级遍历，遇到 `FILE_ATTRIBUTE_REPARSE_POINT`（符号链接/目录联接）**严禁递归跟随**以防死循环；检测 `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` 避免把 OneDrive 云端未下载占位符算入本地占用 |

---

## 八、右键「解除文件占用」模块设计（LockHunter 级体验 + 卸载联动）

在 Explorer 中右键任意被锁定的文件或文件夹 →「解除占用」→ `< 30 ms` 弹出轻量独立小窗口，清晰列出占用进程、PID、路径、锁类型（文件句柄 / 加载 DLL / 内存映射），提供安全处置按钮。

### 8.1 三通道占用探测流水线（快、准、绝不卡死）

1. **通道 A：Restart Manager（`RmStartSession` + `RmRegisterResources` + `RmGetList`）**
   - 官方稳定 API，**无需管理员权限**即可毫秒级获取大部分占用进程与 Windows 服务作为首屏结果（对目录需先浅层展开枚举文件列表）。
2. **通道 B：全局内核句柄枚举（`NtQuerySystemInformation(SystemExtendedHandleInformation)`，需 Elevated Worker）**
   - **防内核态永久挂起设计（核心改进）**：对同步命名管道（Named Pipe）或设备句柄直接调 `GetFinalPathNameByHandleW` / `NtQueryObject` 会在内核挂起且无法安全销毁线程。因此严格执行 **三级前置过滤**：
     1. 运行期初始化时探测一次内核中 `File` 对象的 `ObjectTypeIndex`，遍历系统句柄表时**直接跳过非 File 类型的所有句柄**（瞬间过滤 85%+ 的互斥量/事件/注册表/ALPC 句柄）；
     2. `DuplicateHandle` 拷贝句柄后，第一时间调用无阻塞的 **`GetFileType(hDup)`**，若返回值 `!= FILE_TYPE_DISK`（直接排除 `FILE_TYPE_PIPE` 与 `FILE_TYPE_CHAR`），立即关闭跳过；
     3. 仅对纯磁盘文件句柄在**单个常驻可复用的探测线程**中执行 `GetFinalPathNameByHandleW`（设置 `150 ms` 超时兜底断网 SMB 共享盘卡顿）。
3. **通道 C：已加载 DLL 与内存映射文件（Section）检测**
   - 通过 `EnumProcessModulesEx` 检测被进程以模块加载的 `.dll` / `.ocx` / `.ime`；
   - **补齐隐形占用盲区**：许多 `.ttf` 字体、索引文件通过 `CreateFileMapping` + `MapViewOfFile` 映射进进程虚拟内存后**立即关闭了文件句柄**，句柄表里完全查不到。通过 `NtQueryVirtualMemory(..., MemoryMappedFilenameInformation, ...)` 扫描进程映射视图补齐此类占用。

### 8.2 分级安全解除策略（严防系统蓝屏 BSOD）

> [!CAUTION]
> **系统关键进程绝对禁区**：对于 `System (PID 4)`、`Registry`、`smss.exe`、`csrss.exe`、`wininit.exe`、`services.exe`、`lsass.exe`、`winlogon.exe`、`fontdrvhost.exe`、`dwm.exe` 等系统核心进程，**不仅严禁结束进程，也严禁对其调用 `DuplicateHandle(DUPLICATE_CLOSE_SOURCE)` 远程强关句柄**（强关 `csrss` / `lsass` / 内核关键句柄极易直接引发系统蓝屏或会话崩毁）。命中这类进程时，界面自动禁用“关句柄/杀进程”，仅保留 **「重启后删除/重命名（`MoveFileExW` + `MOVEFILE_DELAY_UNTIL_REBOOT`）」**。

- **Explorer（`explorer.exe`）占用**：若因外壳扩展或文件夹句柄锁死，支持通过 Restart Manager 平滑重启资源管理器并恢复已打开的目录窗口。
- **普通第三方进程占用**：
  - **平滑退出 / 强制结束**：优先尝试 `RmShutdown` / `WM_CLOSE` 让程序保存退出，无响应再由用户确认执行 `TerminateProcess`；
  - **远程关闭句柄**：`DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)`（明确提示可能导致目标程序异常或未保存数据丢失）；
  - **解锁后连带原子操作**：在点击“解锁并删除 / 解锁并重命名 / 解锁并移动”时，句柄断开瞬间立即执行目标文件操作（直接移入隔离区或系统回收站），防止流氓守护进程在几毫秒内重新抢占文件锁！

### 8.3 Explorer 右键集成与主流程深度复用

```mermaid
flowchart LR
    A["Explorer 右键: 解除占用"] --> B["单实例 250ms 命名管道合并多选路径"]
    B --> C["独立轻量解锁窗 (<30ms 弹出)"]
    C --> D["通道A: Restart Manager (即时)"]
    C --> E["通道B/C: 全局句柄(三级过滤) + DLL + 内存映射"]
    D --> F["聚合占用进程 / 锁类型列表"]
    E --> F
    F --> G{"是否为系统关键进程?"}
    G -->|"是"| H["仅允许: 重启后删除/移动"]
    G -->|"否"| I["关闭句柄 / 结束进程 / 重启删除"]
    I --> J["可选联动: 解锁瞬间立即 删除 / 重命名 / 移动"]
```

- **极速独立模式**：命令行入口 `uninstaller.exe unlock <path1> [path2...]` **只加载极简解锁小窗口**，跳过软件扫描与图标缓存；Explorer 多选 20 个文件启动 20 次进程时，由首实例创建命名管道聚合 `250 ms` 内的全部路径到同一窗口。
- **右键菜单演化**：先提供稳定零依赖的静态注册表菜单（`HKCR\*\shell\FastUnlock`、`HKCR\Directory\shell\FastUnlock`，带 `HasLUAShield` 图标按需触发提权）；后期在 `crates/shell` 实现 `IExplorerCommand` COM `cdylib` 配合稀疏包（Sparse Package）接入 **Win11 原生一级右键菜单**。
- **与卸载功能闭环联动**：主流程卸载前预检占用进程、清理残留文件遇到 `ERROR_SHARING_VIOLATION (32)` 时，无缝复用同一 `unlock` 内核组件直接弹窗/自动处理。

---

## 九、建议的 Workspace 与模块目录结构

```text
uninstall/
├─ Cargo.toml
├─ PLAN.md
└─ crates/
   ├─ core/                     # 纯核心库（无 UI 依赖，供 GUI、Worker 与 CLI 共用，可完整单测）
   │  └─ src/
   │     ├─ model.rs            # InstalledApp, AppFlags, Scope, SourceKind, LeftoverItem 等模型
   │     ├─ sources/            # 数据源：registry.rs / uwp.rs / winget.rs / scoop.rs / portable.rs / merge.rs
   │     ├─ search/             # ib-pinyin 多音字匹配 + nucleo 打分排序
   │     ├─ cache/              # 图标纹理缓存、目录体积缓存、签名与 UWP 快照 (rkyv / postcard)
   │     ├─ enrich/             # 后台富化：icons.rs / dir_size.rs / wintrust.rs / last_used.rs
   │     ├─ uninstall/          # detector.rs (指纹识别) / runner.rs (JobObject) / queue.rs (批量队列)
   │     ├─ leftovers/          # files.rs / registry.rs / services.rs / tasks.rs / firewall.rs / shortcuts.rs / env_path.rs / mft.rs
   │     ├─ safety/             # path_trie.rs (独占校验) / classifier.rs (置信度×个人数据) / whitelist.rs
   │     ├─ quarantine/         # tx.rs (事务隔离区) / reg_hive.rs (RegSaveKeyExW + .reg) / undo.rs / restore_point.rs
   │     ├─ unlock/             # rm.rs / handles.rs (三级防死锁) / mmap.rs (DLL与内存映射) / actions.rs
   │     ├─ trace/              # snapshot.rs / usn_journal.rs / tracker.rs (Install & Trace)
   │     └─ ipc/                # UI 与 Elevated Worker 安全命名管道协议 (postcard)
   ├─ app/                      # Slint 桌面程序（GUI 主界面、独立解锁小窗、--elevated-worker 模式、CLI 子命令）
   │  ├─ build.rs               # 编译 .slint + embed-resource 嵌入图标与 asInvoker manifest
   │  ├─ ui/                    # app.slint / custom_table.slint / leftover_dialog.slint / undo_drawer.slint / unlock_window.slint
   │  └─ src/
   └─ shell/                    # (P3) Win11 IExplorerCommand 原生一级右键菜单扩展 DLL (cdylib)
```

---

## 十、分阶段落地路线图（P0 → P1 → P2 → P3）与验收标准

| 阶段 | 阶段定位 | 核心交付任务 | 关键验收指标 |
|---|---|---|---|
| **P0：地基重构与高频秒开体验** | 打开第 1 秒就觉得「快、准、全、顺眼」 | 1. 修正 `registry.rs` 规范化卸载命令去重规则，保留全量 `AppFlags` + 子键 `ftLastWriteTime` 兜底安装日期<br>2. Slint `ListView` 自定义虚拟化表格替换 `StandardTableView`（支持图标、复选框、高亮状态角标、行右键菜单）<br>3. 接入 `ib-pinyin`（多音字全拼/简拼）+ `nucleo-matcher` 打分搜索<br>4. 异步图标提取与磁盘缓存 + 后台真实目录体积计算（跳过 Reparse Point 与 OneDrive 云端占位符）<br>5. 分类标签页（应用 / 系统组件 / 隐藏与更新）+ 详情面板（一键打开目录、跳转 `regedit`、复制字段）+ 僵尸条目一键清理 | 冷启动首帧 `< 30 ms`；搜 `qqyy`/`wx` 毫秒级命中；列表滚动流畅无卡顿；同版本 x86/x64 组件不再被误吞 |
| **P1：核心卸载闭环与零误删安全引擎** | 删得彻底、等得准确、100% 可后悔 | 1. 落地 `asInvoker` 主进程 + 按需提权 `--elevated-worker` 安全命名管道 IPC<br>2. 实现 `JobObject` 卸载器进程树归零等待 + Restart Manager 卸载前占用进程预检<br>3. 热点目录 + 注册表残留扫描引擎<br>4. 跨软件路径前缀树（Trie）独占校验 +「程序残留 vs 个人数据/存档」分离展示 + 保护白名单<br>5. 自管「事务隔离区（Quarantine）」文件移动 + `RegSaveKeyExW`/`.reg` 双备份 + 撤销中心原子一键回滚 | NSIS/Inno 卸载器不再提前抢跑扫残留；共享母目录（如 `D:\Tools`）测试绝不误勾整目录；卸载清理后可在撤销中心 100% 恢复文件与注册表 |
| **P2：深度系统清理与批量自动化** | 专治流氓复活与装机批量卸载 | 1. 安装包指纹识别 + 批量串行静默卸载队列（含 NSIS `_?=`、`Global\_MSIExecute` 锁等待、未知卸载器串行交互）<br>2. Windows 服务、计划任务、防火墙规则、`PATH`（保持 `REG_EXPAND_SZ` 原样写回）清理<br>3. 「按任意文件夹 / `.exe` 强制清理」+ Explorer 拖放快捷方式定位软件<br>4. 接入 UWP/MSIX（`PackageManager`）、Scoop、Winget 实体归并去重 + 数字签名与最近使用时间列<br>5. CLI 命令行模式（`fu list/remove`）+ CSV / JSON / 带图标 HTML 报告导出 + `portable.flag` 便携模式 | 批量勾选多种安装包软件依次排队卸载并统一扫尾；清理 `PATH` 后不破坏 `%SystemRoot%` 等系统变量 |
| **P3：独立工具套件与高阶护航** | 对标顶级商业软件的杀手锏套件 | 1. **Install & Trace（安装追踪）**：轻量快照 + NTFS USN 增量游标 + 进程树归因（覆盖 MSI 服务代写）<br>2. **右键「解除文件占用」独立极速小窗**：静态菜单 + 多选管道合并 + 三通道探测（RM + 三级过滤句柄 + DLL/内存映射）+ 系统核心进程禁强关防 BSOD<br>3. 启动项管理与托盘实时自启动拦截监控 + 右键菜单管理<br>4. 按需 Tier 2 NTFS MFT 全盘极速引擎 + 悬浮准星「猎人模式」+ Win11 `IExplorerCommand` 一级右键菜单扩展 | 追踪 MSI 与 exe 安装包零遗漏记录新增文件；解锁器遇到同步命名管道句柄 0 卡死，遇到系统关键进程句柄锁定禁碰防蓝屏 |

---

## 十一、实现变更记录

以下记录 P0–P3 实际工程落地与 `99-B`/`99-C` 审计加固阶段相对于初版规划的具体技术调整：

1. **Windows 依赖版本锁定与兼容边界**：工作区 `crates/core` 与 `crates/app` 显式统一锁定 `windows = "0.101.0"` 与 `windows-registry = "0.101.0"`（`0.62.2` 仅由 `slint` 内部传递引入）；`crates/core` 的 Windows 11 Sparse Package 注册模块封装 `PackageManager` + `AddPackageOptions::SetExternalLocationUri` WinRT 调用。
2. **UI 框架版本与无阻塞事件循环**：采用 `slint = "1.19.1"`（配合自定义 `ListView` 虚拟化表格、拖放 `SetWindowSubclass + WM_DROPFILES` 桥接）；针对图标、`WinVerifyTrust`、WinRT 注册表查询、残留扫描与设置切换（Win11 菜单同步、托盘守护进程启停、失效条目预检、档案刷新），全部沉降到工作线程通过 `Weak::upgrade_in_event_loop` 回填，非测试代码零 `weak.unwrap()`。
3. **Win11 外壳扩展 DLL 隔离配置**：根目录 `Cargo.toml` 独立定义了 `[profile.release-shell]`（继承 `release` 并强制 `panic = "unwind"`），结合 `crates/shell` 全部 COM/`DllGetClassObject` 入口的 `catch_unwind -> E_FAIL` 边界防火墙，满足永不拖垮 `explorer.exe` 宿主的要求；缺失受信任签名稀疏包时自动平滑回退到免管理员 HKCU 经典静态右键菜单。
4. **安全引擎类型封闭与高危告警解耦（`99-C` 审计加固）**：
   - `Verdict` 增加私有 `_seal: VerdictSeal` 密封字段，并将 `SafetyApproved::try_from_verdict` 收窄为 `pub(crate)`；外部调用者必须通过 `evaluate_and_approve` 或 `approve_user_selected_unlock_target` 获取已审批凭据，附带 `compile_fail` 文档测试固化编译期约束。
   - 新增 `Verdict.danger_warning: bool`，将驱动服务（BSOD 风险）的红字高危告警与普通风险提示（`evidence_full`）彻底解耦，避免在 `LeftoverDialog` / `BatchQueueDialog` / `ForceCleanDialog` 界面中被一般条目稀释。
5. **隔离区/Worker 边界与重解析点二次防线**：
   - Worker IPC 为 `ContextMenuSetLegacyDisable` 透传 `RegistryView`，并与 `worker_exec_startup_set_approved` 共同强制校验 `RegistryHive::Hkcu` 请求的用户 SID（`validate_sid_str`）。
   - `crates/core/src/quarantine/tx.rs` 在元数据采集、跨卷复制与覆写粉碎链路打开句柄时均启用 `FILE_FLAG_OPEN_REPARSE_POINT` 并调用 `GetFileInformationByHandle` 二次核验 `FILE_ATTRIBUTE_REPARSE_POINT`，封堵并发符号链接/联接置换（TOCTOU）。
6. **便携配置模型分层**：将按需 MFT 全盘索引与便携扫描目录设置独立为 `MftPortableSettings`，与 `AppSettings` 的基础主题/语言/保留策略分离保存，支持实时切换与独立持久化。

