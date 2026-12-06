# 更新日志（Changelog）

本文件记录 **Fast Uninstaller** 各版本的主要变更。

## [0.1.0] - 2026-12-06

首个公开发布版本，完整覆盖桌面 GUI 与命令行（CLI）双模式，基于 Rust + Slint 构建。

### 核心特性

- **多源软件发现与毫秒级检索**
  - 并行扫描 HKLM（64/32 位）、HKCU、UWP/MSIX、Winget、Scoop 与便携目录并自动归并去重。
  - Slint 虚拟化表格流畅展示，支持多音字拼音（全拼/简拼）与模糊匹配高亮；后台异步提取图标、数字签名及真实目录体积（自动跳过 Reparse Point 与云端占位文件）。
- **零误删安全引擎与可撤销事务隔离区**
  - 主程序以普通权限（`asInvoker`）启动，仅在需要时拉起独立提权子进程（`--elevated-worker`），严格校验 PID/SID 与会话隔离。
  - `JobObject` 监控卸载器整棵子进程树退出归零，卸载前通过 Restart Manager 预检文件占用。
  - `PathPrefixTrie` 路径独占校验与白名单保护，自动分离「程序残留」与「个人数据/存档」，高危驱动服务默认不勾选并红字预警。
  - 删除操作统一进入事务隔离区（含 `RegSaveKeyExW` + `.reg` 双备份），撤销中心支持整单与逐项还原。
- **深度系统清理、批量卸载与 CLI**
  - 支持 MSI / NSIS / Inno / Burn 安装器指纹识别与批量串行静默卸载队列。
  - 支持清理与还原 Windows 服务/驱动、计划任务、防火墙规则、`PATH` 环境变量、COM/Typelib、文件关联、MSI 及 SharedDLLs，支持创建系统还原点。
  - 支持任意目录/可执行文件强制清理、拖放定位、导出 CSV / JSON / 单文件离线 HTML 清单，以及完整 CLI 子命令（`list` / `search` / `info` / `leftovers` / `remove` / `undo` / `export`）。
- **独立工具套件与 Windows 11 外壳集成**
  - **Install & Trace（安装追踪）**：快照 + NTFS USN 增量游标 + 实时监听，卸载时可一键关联追踪残留。
  - **右键解除文件占用独立窗口**：极速冷启动，支持多选合并、三通道占用探测（Restart Manager / 句柄 / DLL 映射）、系统关键进程保护与解锁后删除/重命名/移动。
  - **启动项与右键菜单管理、猎人模式、全盘 MFT 索引**：覆盖启动项管理、超轻托盘监控（`--tray-monitor`）、窗口猎人准星定位、按需 NTFS MFT 加速扫描，以及 Win11 一级右键菜单（自动回退经典 HKCU 右键菜单）。
  - **单目录便携模式**：存在 `portable.flag` 时所有配置、缓存、日志与隔离区均收拢至 `data\` 目录。
