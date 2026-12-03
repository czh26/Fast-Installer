# Fast Uninstaller（Rust 骨架）

一个追求极致速度的 Windows 卸载工具骨架，技术栈：**Rust + windows-rs + Slint**。

## 运行

```powershell
cargo run -p uninstaller            # 开发版（带控制台日志）
cargo run -p uninstaller --release  # 发布版（LTO，体积小、启动快）
cargo test -p uninstaller-core -- --nocapture   # 核心逻辑测试（会打印扫描耗时）
```

> 首次编译 Slint 需要几分钟，之后增量编译很快。

## 项目结构

```
Cargo.toml                 workspace + release 优化配置
crates/
├─ core/                   与 UI 无关的核心逻辑（可单测、可换 UI）
│  └─ src/
│     ├─ model.rs          InstalledApp / Scope 数据结构
│     ├─ registry.rs       注册表并行枚举（rayon）
│     └─ uninstall.rs      解析 UninstallString + ShellExecuteW（自动 UAC）
└─ app/                    Slint 桌面界面
   ├─ ui/app.slint         界面声明（虚拟化表格、搜索、排序）
   ├─ build.rs             编译 .slint
   └─ src/main.rs          状态管理、后台扫描、回调绑定
```

## 已实现

- [x] 枚举 HKLM 64/32 位 + HKCU 已安装程序，过滤系统组件、补丁，去重
- [x] 后台线程扫描，窗口先显示、数据随后填充
- [x] 即时搜索（名称 / 发布者）、点表头排序
- [x] 启动卸载程序（MSI 自动改用 `msiexec /x {GUID}`，ShellExecute 自动请求提权）

## 路线图（建议顺序）

1. **图标**：后台线程用 `SHGetFileInfoW` / `PrivateExtractIconsW` 解析 `DisplayIcon`，并做本地缓存
2. **UWP / 商店应用**：`Windows.Management.Deployment.PackageManager`
3. **残留扫描**：卸载后扫描 `InstallLocation`、`%AppData%`、`%LocalAppData%`、`ProgramData`、注册表 `HKCU\Software\<Publisher>` 等
4. **精确大小**：后台并行遍历 `InstallLocation`（`FindFirstFileExW` + `FIND_FIRST_EX_LARGE_FETCH`）
5. **强制卸载**：卸载器丢失时，直接清理注册表项和文件
6. **安装监控**：ETW 文件/注册表事件，或安装前后快照对比
7. **管理员清单**：嵌入 `requireAdministrator` manifest（可用 `embed-resource` crate）
