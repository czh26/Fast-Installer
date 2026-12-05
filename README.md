# Fast Uninstaller

高速、安全、可逆的 Windows 软件卸载与系统深度清理工具，基于 **Rust（2024 Edition）+ `windows` 0.101.0 / `windows-registry` 0.101.0 + Slint 1.19.1** 构建，支持桌面图形界面与命令行（CLI）双模式，遵循「**普通权限启动（`asInvoker`）+ 按需独立提权（`--elevated-worker`）+ 事务隔离区原子可撤销**」原则。

---

## 工作区架构

```text
Cargo.toml                  # workspace + release (fat LTO) + release-shell (panic="unwind") 配置
crates/
├─ core/                    # 纯核心业务库（uninstaller-core，无 UI 依赖，供 GUI/Worker/CLI 复用）
│  └─ src/
│     ├─ model.rs           # InstalledApp / AppFlags / Scope / SourceKind / LeftoverItem 模型
│     ├─ sources/           # registry / uwp / winget / scoop / portable / merge 多来源聚合去重
│     ├─ search/            # ib-pinyin 多音字匹配 + nucleo 模糊打分与高亮
│     ├─ cache/             # 图标、目录体积、数字签名与 UWP 快照二进制持久化缓存
│     ├─ enrich/            # 异步图标提取、体积遍历（跳过联接/云占位）、WinTrust 签名、最近使用时间
│     ├─ uninstall/         # 安装包指纹识别(pelite)、JobObject 进程树跟踪、批量串行队列
│     ├─ leftovers/         # 文件/目录/注册表/服务驱动/计划任务/防火墙/PATH/COM/关联/MSI/SharedDLLs/MFT 扫描
│     ├─ safety/            # PathPrefixTrie 独占校验、封闭 Verdict/SafetyApproved<T>、白名单与红字高危预警
│     ├─ quarantine/        # 事务隔离区移动、RegSaveKeyExW + .reg 双备份、系统还原点、撤销中心与逐项恢复
│     ├─ unlock/            # Restart Manager + 三级防死锁全局句柄 + DLL/Section 解锁与延迟删除
│     ├─ trace/             # Install & Trace 安装快照、NTFS USN 增量日志、ReadDirectoryChangesW 与进程归因
│     ├─ startup/           # 启动项(Run/Folder/Task/Service + StartupApproved)、后台监控、右键菜单管理
│     ├─ shell_reg.rs       # Windows 11 原生一级右键菜单 Sparse Package 注册与 HKCU 经典菜单回退
│     ├─ force_clean.rs     # 任意目录/可执行文件/快捷方式强制清理锚点定位
│     ├─ ipc/               # 命名管道提权协议（postcard + SID/HMAC/Token 隔离）
│     ├─ report.rs          # UTF-8 BOM CSV / JSON / 内嵌图标单文件离线 HTML 报告导出
│     ├─ settings.rs        # 主题/语言/便携模式(portable.flag)/MFT与隔离区保留策略
│     ├─ logger.rs          # 10MB×5 轮转结构化操作日志
│     └─ workflow.rs        # 完整卸载→等待进程树→扫残留→安全审计→隔离清理事务编排
├─ app/                     # 桌面 GUI、CLI 与专用子进程模式（uninstaller.exe）
│  ├─ build.rs              # Slint 编译 + 图标与 asInvoker 清单资源嵌入
│  ├─ ui/                   # 主窗口、虚拟化表格、残留审查、批量队列、强制清理、追踪、解锁、启动项、猎人浮窗
│  └─ src/                  # main.rs / cli.rs / worker.rs / tray_monitor.rs / hunter.rs / drag_drop.rs 等
└─ shell/                   # Windows 11 IExplorerCommand 原生一级右键菜单 COM 扩展（uninstaller_shell.dll）
   ├─ assets/AppxManifest.xml
   └─ src/lib.rs            # COM 类厂、根/子菜单、多选路径提取与 FFI catch_unwind -> E_FAIL 防火墙
```

---

## 核心功能（P0 → P3）

- **P0 秒开与智能检索**
  - 并行扫描 HKLM 64/32 位、HKCU、UWP/MSIX、Winget、Scoop 与便携目录，实体归并去重并回退子键时间推算安装日期。
  - Slint 自定义虚拟化表格，毫秒级加载与筛选；接入 `ib-pinyin` 多音字全拼/简拼与 `nucleo` 模糊打分；后台异步提取图标并计算真实目录体积（自动跳过 Reparse Point 与 OneDrive 云端占位）。
  - 支持应用 / 系统组件 / 隐藏更新 / 失效僵尸 / 商店 / 便携分类筛选与详情抽屉（一键打开目录、定位 `regedit`、复制字段、僵尸条目清理）。
- **P1 零误删安全引擎与可撤销隔离区**
  - `asInvoker` 主进程 + 按需请求 `--elevated-worker` 提权服务进程，严格校验客户端 PID、用户 SID 与会话隔离。
  - `JobObject` 监控卸载器整棵子进程树退出归零（防 NSIS/Inno 二段解压抢跑），配合 Restart Manager 卸载前预检占用。
  - `PathPrefixTrie` 跨软件路径独占检验、`Verdict` 私有封印与 `SafetyApproved<T>` 类型约束；将「程序残留」与「个人数据/存档」分离默认勾选项；驱动服务强制低置信度不勾选并单独标注 `danger_warning` 红字 BSOD 告警。
  - 删除一律先进入事务隔离区（含 `RegSaveKeyExW` 二进制蜂巢与 `.reg` 双备份、句柄打开即附带 `FILE_FLAG_OPEN_REPARSE_POINT` 二次校验防符号链接置换），撤销中心支持崩溃未决事务恢复、整单与逐项回滚、自定义过期/容量淘汰。
- **P2 深度清理、自动化与命令行**
  - `pelite` PE 安装器指纹识别（MSI / NSIS / Inno / Burn 等）与批量串行静默卸载队列（`Global\_MSIExecute` 互斥等待、1618 重试、NSIS `_?=`）。
  - 系统级对象清理与还原：Windows 服务/驱动、计划任务 XML、防火墙规则、`PATH`（保持 `REG_EXPAND_SZ` 原样写回）、COM/Typelib、文件关联、MSI Packed GUID、SharedDLLs；支持创建系统还原点。
  - 支持任意文件夹/`.exe` 强制清理、Explorer 拖放定位、`--locate <path>` 启动定位，以及 `portable.flag` 全局便携模式（配置、缓存、日志、追踪与隔离区全部收拢至 `exe_dir/data`）。
- **P3 独立工具套件与 Windows 11 外壳集成**
  - **Install & Trace（安装追踪）**：轻量文件系统/注册表快照 + NTFS USN 增量游标 + `ReadDirectoryChangesW` 与 JobObject 进程树归因，已追踪条目在卸载时可一键关联 `[已追踪]` 残留。
  - **右键「解除文件占用」极速独立窗口**：`uninstaller.exe unlock <paths...>` 绕过主列表实现 `< 30 ms` 冷启动，支持 `250 ms` 命名管道多选合并、三通道占用探测（Restart Manager + 三级防死锁全局句柄 + DLL/Section 内存映射）、系统关键进程（如 `csrss`、`lsass`、`wininit`）保护与解锁后删除/重命名/移动。
  - **启动项管理、托盘实时监控与右键菜单管理**：覆盖 Run/RunOnce、Startup 文件夹、计划任务、服务与 `StartupApproved` 原生状态；支持超轻驻留托盘监控（`--tray-monitor`）；管理 9 类壳层右键容器、`LegacyDisable` 禁用（含 `RegistryView` 视图传播与 Worker HKCU SID 校验）及 `SHLoadIndirectString` 本地化名称解析。
  - **Tier 2 全盘 MFT 索引 & 猎人模式 & Win11 一级菜单**：按需启用百万级紧凑 NTFS MFT 索引加速全盘文件扫描与便携程序发现；工具栏「猎人模式」全局准星高亮探测任意窗口并过滤自身与系统核心进程；`crates/shell` 实现 Win11 `IExplorerCommand` COM 外壳 DLL（全入口 `catch_unwind -> E_FAIL`），配合 Sparse Package 或自动回退经典 HKCU 右键菜单。

---

## 构建与测试

> 如需复用项目工作区 `target` 目录，可显式指定 `$env:CARGO_TARGET_DIR = "c:\Users\25357\Desktop\uninstall\target"`。

### 自动瘦身构建（推荐）

由于本项目保留完整 `debug = 2` 调试符号且包含 Slint / `windows` 0.101 与多套集成测试，长期使用原生 `cargo` 命令会在 `target/debug` 中堆积大量历史哈希与冗余增量缓存。推荐使用包装脚本 `scripts/build.ps1`（底层直接调用原生 `cargo`，编译/测试成功后自动执行 `scripts/prune-target.ps1` 基于 Cargo 1.100 指纹依赖图执行 Mark-and-Sweep 清理，**保留完整 `.pdb` 调试符号与最新第三方依赖热缓存**）：

```powershell
# 开发编译与运行（完成后自动清理 target/debug 历史旧哈希与多余增量）
.\scripts\build.ps1 dev
.\scripts\build.ps1 dev -p uninstaller
.\scripts\build.ps1 run

# 静态检查与全工作区测试（测试通过后自动清理测试 .exe/.pdb 与测试增量缓存）
.\scripts\build.ps1 clippy
.\scripts\build.ps1 test
# 密集调试某个测试时，可加 -KeepTests 保留最新 1 份测试二进制
.\scripts\build.ps1 test -KeepTests -p uninstaller --test unlock_ui_test

# 编译 Release 与 Win11 外壳扩展 DLL（可加 -DropReleaseIntermediate 仅保留最终 exe/dll）
.\scripts\build.ps1 release
.\scripts\build.ps1 release-shell
.\scripts\build.ps1 release-all -DropReleaseIntermediate

# 仅预览或立即清理整个 target/ 中所有 profile 的历史垃圾
.\scripts\build.ps1 prune -DryRun
.\scripts\build.ps1 prune
```

### 原生 Cargo 命令

```powershell
# 1. 代码格式与静态检查
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. 运行全工作区单元测试、集成测试与文档测试
cargo test --workspace
cargo test --workspace --doc

# 3. 编译桌面端/CLI Release 产物（target\release\uninstaller.exe）
cargo build --release -p uninstaller

# 4. 编译 Windows 11 原生外壳扩展 DLL（target\release-shell\uninstaller_shell.dll）
cargo build -p uninstaller-shell --profile release-shell
```

---

## 使用指南

### 桌面端与特殊启动参数

```powershell
# 启动主图形界面
.\target\release\uninstaller.exe

# 极速独立文件解锁窗（支持传入多路径并自动管道合并）
.\target\release\uninstaller.exe unlock "C:\path\to\locked.dll" "C:\path\to\dir"

# 拖放/命令行定位目标文件或快捷方式对应的软件并发起强制清理
.\target\release\uninstaller.exe --locate "C:\Program Files\Example\app.exe"

# 轻量级自启动托盘守卫进程（绕过主界面）
.\target\release\uninstaller.exe --tray-monitor
```

> 便携模式：在 `uninstaller.exe` 同级目录放置空文件 `portable.flag`，所有状态与隔离区将存储在 `exe_dir\data\`（也可在设置抽屉中切换）。

### 命令行（CLI）模式

无参数启动打开 GUI；携带子命令自动附着父控制台，并按约定返回退出码（`0` 成功、`1` 一般/策略失败、`2` 参数错误或多候选歧义、`3` 需重启 `3010/1641`、`4` 用户取消或非交互未传 `--yes`、`5` 权限不足）：

```powershell
# 列出已安装软件（支持 --category apps|system|hidden|broken|store|portable、--source、--limit、--json、--csv）
.\target\release\uninstaller.exe list --limit 20
.\target\release\uninstaller.exe list --category apps --json

# 多音字拼音与模糊搜索
.\target\release\uninstaller.exe search Microsoft

# 查看详情（inspect 为 info 别名）
.\target\release\uninstaller.exe info Microsoft.Edge

# 只读扫描并安全评估残留
.\target\release\uninstaller.exe leftovers Microsoft.Edge --json

# 卸载软件（强烈建议先使用 --dry-run 演练；非交互环境需显式加 --yes；默认严格保留个人数据组）
.\target\release\uninstaller.exe remove Microsoft.Edge --dry-run --yes

# 隔离区管理与撤销恢复（quarantine 为 undo 别名）
.\target\release\uninstaller.exe undo list
.\target\release\uninstaller.exe undo restore <tx_id> --dry-run

# 导出清单报告（支持 csv / json / 单文件离线 html）
.\target\release\uninstaller.exe export --format html -o .\report.html
```

---

## Windows 11 原生一级右键菜单部署说明

- 编译 `release-shell` 会生成 `target\release-shell\uninstaller_shell.dll`，其中包含 `panic = "unwind"` 与全接口 FFI `catch_unwind` 防护，确保极端异常不会崩溃宿主 `explorer.exe`。
- 注册 Win11 一级右键菜单需要在 Windows 11（Build `22000+`）环境下提供与 `crates/shell/assets/AppxManifest.xml` 匹配且受本机信任证书签名的 `.msix` 稀疏包（开发阶段需用自签名证书签名 `.msix` 并将测试公钥导入当前系统/用户的受信任根证书颁发机构；也可直接调用设置抽屉开关）。
- 若当前为 Windows 10 或未配置受信任稀疏包，设置抽屉开关与 `enable_win11_context_menu_with_fallback` 会自动无缝回退至免管理员权限的经典 **HKCU 静态右键菜单**（`HKCU\Software\Classes\*\shell\FastUnlock` 等）并记录回退原因。
