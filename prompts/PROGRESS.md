# Fast Uninstaller 实施进度总表

> 本文件记录各阶段子代理在独立工作副本中的开发、合并、冲突解决、测试验证与关键指标。

| 阶段 | 任务 | 分支 | 提交 SHA | 合并状态 | 验证结果 | 关键指标 / 备注 |
|---|---|---|---|---|---|---|
| P0 | P0-1 核心数据模型重构 | `task/p0-1` | `f573e41` | 已合并 (`main`) | 通过 (15 测) | 总 197 项 (Apps=63/Sys=117/Hidden=17/Broken=0), 推断日期 60, 扫描 18~21 ms |
| P1 | P1-1 权限分离与安全 IPC | `task/p1-1` | `ae89c7a` | 已合并 (`444985f`) | 通过 (33 测) | 解决 `Cargo.toml`/`Cargo.lock` 冲突；含真实 Worker 管道集成测试 |
| P0 | P0-2 Slint 自定义虚拟化表格 | `task/p0-2` | `b4bfa0f` | 已合并 (`main`) | 通过 (35 测) | `ListView` 扁平 `VecModel<AppRowUi>`，1200 条过滤/排序 `0.2~0.75 ms` |
| P1 | P1-2 JobObject 进程树与 RM 预检 | `task/p1-2` | `2ac6a33` | 已合并 (`9c94f8e`) | 通过 (44 测) | 父退子留 JobObject `2.2s` 实测 + RM 预检弹窗 & 取消等待接入 UI |
| P1 | P1-3 残留扫描引擎（只读） | `task/p1-3` | `d171c4f` | 已合并 (`df33f5f`) | 通过 (52 测) | 解决 `lib.rs` 冲突；含 3 款真实软件只读扫描基准与证据模型 |
| P0 | P0-3 拼音与模糊打分搜索 | `task/p0-3` | `3721f00` | 已合并 (`main`) | 通过 (61 测) | `ib-pinyin` + `nucleo`；1000 条 Release 单次检索 `153~198 µs` |
| P0 | P0-4 异步图标与缓存与目录体积 | `task/p0-4` | `f19d599` | 已合并 (`main`) | 通过 (74 测) | 28 图标首次 `93.5 ms` → 缓存 `18.9 ms`；跳过联接/云占位；后台真实体积排序 |
| P0 | P0-5 分类标签页与详情面板与失效清理 | `task/p0-5` | `98b97d3` | 已合并 (`43059df`) | 通过 (83 测) | 4 分类标签、筛选胶囊、`DetailsDrawer`、右键菜单、`.reg` 备份清理 |
| P1 | P1-4 零误删安全引擎 | `task/p1-4` | `c37c15c` | 已合并 (`57c8fa0`+) | 通过 (104 测) | `PathPrefixTrie` + 硬黑名单 + 白名单 + `SafetyApproved<T>` + 5 分组预览弹窗 |
| P1 | P1-5 事务隔离区与撤销中心 | `task/p1-5` | `ff34b73` | 已合并 (`main`+挂接) | 通过 (135 测) | 事务隔离区+`.reg`备份+还原点+Worker提权IPC+`UndoDrawer`/崩溃横幅挂接 |
| P2 | P2-4 多来源聚合与信息富化 | `task/p2-4` | `199b06c` | 已合并 (`main`) | 通过 (135 测) | 314 项聚合(Apps=63/Sys=162/Store=72/Hidden=17)、Winget=42、最近使用&WinTrust |
| P1 | P1-6 串联完整卸载主流程 | `task/p1-6` | `982f625` | 已合并 (`main`) | 通过 (142 测) | `workflow.rs`+`logger.rs`(10MB×5轮转)+交互式`LeftoverDialog`+结果弹窗+`NebulaEditor` 端到端闭环与逐字节还原 |
| P2 | P2-1 安装器指纹识别与批量队列 | `task/p2-1` | `4abe4be` | 已合并 (`2364a35`+) | 通过 (157 测) | `pelite` PE识别(MSI=109/NSIS=21/Inno=8/Burn=5/Unknown=171)、NSIS `_?=`、`Global\_MSIExecute`/1618重试+`BatchQueueDialog` |
| P2 | P2-2 系统级对象残留清理 | `task/p2-2` | `385e636` | 已合并 (`a93008a`+) | 通过 (178测,1忽略) | 服务/驱动BSOD红字预警、计划任务XML、防火墙、`PATH`原类型移除、COM并行(758ms)/Assoc/MSI Packed GUID/`SharedDLLs` |
| P2 | P2-3 强制清理入口与拖放定位 | `task/p2-3` | `d1dc17c` | 已合并 (`2b73283`+`a7a3dd6`) | 通过 | PE `VersionInfo` 虚拟锚点、`ForceCleanDialog`、`WM_DROPFILES`、`--locate` 最长前缀定位 |
| P2 | P2-5 CLI、导出与便携模式 | `task/p2-5` | `e509009` | 已合并 (`7c1c93a`+`6878816`) | 通过 (195 测,1 忽略) | `clap` 子命令与规范退出码 `0..5`、`csv/json/html` 离线导出、`portable.flag` 与 `SettingsDrawer` |
| P3 | P3-1 Install & Trace 安装追踪 | `task/p3-1` | `bc7b985` | 已合并 (`22ed293`+`6bed74f`) | 通过 (234 测,1 忽略) | NTFS USN + `ReadDirectoryChangesW` + 注册表快照、JobObject/MSI 监控、`TraceDialog`、`[已追踪]` 筛选 |
| P3 | P3-2 右键「解除文件占用」独立工具 | `task/p3-2` | `c9a0205` | 已合并 (`c9d2fc1`) | 通过 (264 测,1 忽略) | RM + 三级句柄过滤 + DLL/Section、`csrss` 防护、250ms 多选管道、`unlock <paths...>` 独立极速窗口 |
| P3 | P3-3 启动项与右键菜单管理 | `task/w7-p3-3` | `ae5d88c` | 已合并 (`f0b8866`+) | 通过 (276+ 测,1 忽略) | 启动项(Run/Folder/Task/Service)+`StartupApproved`+`--tray-monitor`(常驻23.54MB/私7.30MB)+右键9容器/`LegacyDisable`/`SHLoadIndirectString`+UI双页签；`e4814ce` 修复 `mmap.rs` 中文路径 UTF-8 边界切片 |
| P3 | P3-4A Tier 2 MFT 全盘索引 | `task/p3-4a` | `2d7a258` | 已合并 (`f6ddee5`) | 通过 (291 测,1 忽略) | 百万级紧凑 MFT 索引(61.99 MB，单测检索26~34ms/并发76ms)+USN增量+便携扫描(`pelite`)+IPC与设置/残留UI接入 |
| P3 | P3-4B 猎人模式 | `task/w7-p3-4b` | `25da463` | 已合并 (`b0d5598`+`f8e693e`) | 通过 (300 测,1 忽略) | Win32置顶透明准星高亮覆层+窗口进程穿透+托盘区提示+自身/`explorer`/系统关键进程拦截+工具栏与 `HunterDialog` 接入 |
| P3 | P3-4C Win11 一级右键菜单（crates/shell） | `task/w7-p3-4c` | `1688064` | 已合并 (`eece3c4`) | 通过 (304 测,1 忽略) | `[profile.release-shell]`(`panic="unwind"`)+全COM入口`catch_unwind`→`E_FAIL`+Sparse Package+HKCU自动回退+设置开关 (`uninstaller_shell.dll` 181,760 B) |
| 验收 | 99-B/99-E 独立审查、99-C 修复与 99-F 文档同步 | `main` | `6e3dccb` | 已合并 (`main`) | 通过 (310 测,1 忽略) | 完成静态安全/FFI/一致性独立审查与 `99-C` 加固：`Verdict` 私有封印与 `pub(crate)` 审批边界、`danger_warning` 红字解耦、`Hkcu` Worker SID 与 `RegistryView` 校验、`FILE_FLAG_OPEN_REPARSE_POINT` 句柄二次核验、UI 线程阻塞沉降与非测试零 `.unwrap()`/`.expect()`、`// SAFETY:` 全覆盖；全工作区 `fmt`/`clippy -D warnings`/`310` 测试（含 `3` 项 `compile_fail` 文档测试）全通过；产物 `uninstaller.exe` (`22,964,736 B`, fat-LTO) + `uninstaller_shell.dll` (`181,760 B`)；只读 CLI 冒烟（`--help`/`list`/`search`/`info`/`remove --dry-run --yes`/`export csv,json,html`）全部退出码 `0` |

## 待确认与手动验证清单

1. **真实 UAC 提权交互流程**：在普通非管理员桌面会话中执行涉及 HKLM 系统服务或受保护目录的清理操作，确认系统弹出的 UAC 提权对话框点击「是」与取消「否」后，主进程与 `--elevated-worker` 的连接/错误降级提示符合预期。
2. **Windows 11 资源管理器原生一级右键菜单视觉展示**：在本机信任自签名/发布证书并将 `FastUninstaller.ShellExtension.msix` 与 `uninstaller_shell.dll` 完成注册后，在 Explorer 中单选与多选文件右键确认「Fast Uninstaller」一级级联菜单图标、中文标题及唤起 `unlock` / `--locate` 流程（当前自动化门禁仅验证 COM 工厂/菜单枚举与 HKCU 回退路径）。
3. **Windows 11 任务管理器「启动」页真实状态比对**：在图形界面「启动项管理」页签中启用/禁用任意非关键第三方 HKCU `StartupApproved` 项，并在系统「任务管理器 → 启动应用」中确认状态即时一致。
4. **GUI 主流程与交互工具链真机点选走查**：启动 Release 版 `uninstaller.exe` 检查列表/图标加载速度、真实第三方测试软件的完整卸载+Install & Trace 监控+「猎人模式」准星高亮选窗及交互式隔离区整单/逐项还原效果；如需运行需管理员权限的系统对象集成测试，可在提权终端手动执行：`cargo test -p uninstaller-core --test p2_2_system_leftovers_test -- --ignored --nocapture`。
