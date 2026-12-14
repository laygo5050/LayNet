# LayNet 安装 / 重装 / 升级可靠性修复方案

给接手的 AI：在 `D:\Code\LayNet` 现有工作区上实现并验证本方案。先读 [AGENTS.md](AGENTS.md)、[CLAUDE.md](CLAUDE.md)。工作区里有上一轮**尚未提交**的改动（网络诊断、出站切换等，见 `git status --short`），保留它们，不要重置或覆盖。架构红线不变：Rust 只做系统壳（进程启停、系统代理、安装钩子），不得引入节点协议解析。

## 背景与现象

用户多次重新安装后代理失败。已排查的事实：

- 已安装内核与仓库内核哈希一致（`sing-box 1.15.0-alpha.17`），排除"内核没更新"。
- 安装目录是 `C:\Program Files\LayNet`，即当前机器装的很可能是 **MSI** 包；NSIS 默认 `currentUser` 模式会装到 `%LOCALAPPDATA%`。两种包混装会产生两份安装、两个卸载项。
- 运行中的 `laynet.exe` / `laynet-core.exe` 普通权限查不到路径，说明是**管理员权限**运行（TUN 模式经 UAC 重启）。
- 版本号固定 `0.1.0`（`package.json`、`src-tauri/tauri.conf.json`、`src-tauri/Cargo.toml`）。

推断的根因（需在验收中复现确认）：

1. **内核未挂到父进程生命周期**。[core_manager.rs](src-tauri/src/core_manager.rs) 通过 `tauri_plugin_shell` 的 `sidecar("laynet-core").spawn()` 启动内核，没有使用 Job Object。`laynet.exe` 被强制结束（安装器 Restart Manager 的 `RmShutdown(RmForceShutdown)`、任务管理器结束任务）时，`RunEvent::Exit` 和 panic hook 都不会执行，`laynet-core.exe` 成为孤儿，系统代理仍指向 `127.0.0.1:7890`。
2. **安装器只检查主程序**。Tauri 生成的 [installer.nsi](src-tauri/target/release/nsis/x64/installer.nsi) 里 `CheckIfAppIsRunning` 只注册 `laynet.exe`。孤儿内核锁住 `$INSTDIR\laynet-core.exe` 时，覆盖会报"无法写入文件"；跳过则留下旧文件。
3. **跨权限清理失败**。孤儿内核是管理员权限时，新版以普通权限启动，`cleanup_verified_orphans` → `kill_pid_and_wait` 的 `OpenProcess(PROCESS_TERMINATE)` 会被拒绝，taskkill 也会失败。7890 / 9090 仍被占用，`ensure_local_ports_free` 报端口占用，连接失败，而且没有明确提示。
4. **MSI 同版本覆盖不替换文件**。版本号不变时，Windows Installer 按文件版本规则可能跳过 `laynet.exe`，导致"装了新包但跑的还是旧程序"。

## P0-1　内核绑定到 Job Object（Rust）

**入口**：[core_manager.rs](src-tauri/src/core_manager.rs) 中所有 `spawn_core` / `sidecar("laynet-core")` 生成子进程的位置（约第 822、856、2449 行附近），以及 [Cargo.toml](src-tauri/Cargo.toml) 的 `windows-sys` features。

- [x] 进程级懒初始化一个全局 Job Object（`CreateJobObjectW`），设置 `JOBOBJECT_EXTENDED_LIMIT_INFORMATION.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`。句柄在 `laynet.exe` 生命周期内**永不主动关闭**，进程死亡时由内核自动关闭，从而连带结束内核。
- [x] 每次 spawn 成功拿到 PID 后，用 `OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE)` + `AssignProcessToJobObject` 挂入。失败只记日志，不阻断连接（兼容极少数父进程已在不可嵌套 Job 中的环境；Win8+ 支持嵌套 Job）。候选内核与正式内核都要挂。
- [x] 补齐 `windows-sys` feature：`Win32_System_JobObjects`（以及所需的 `Win32_System_Threading`、`Win32_Security`，按编译报错补齐）。
- [x] 不改变现有正常停止、热重载、候选替换、超时回滚的语义；Job 只是兜底。
- [ ] UAC 提权重启路径（`request_uac_relaunch` → 新实例 `--wait-pid`）中，旧实例退出时旧内核随之结束，这是期望行为。确认新实例启动内核时不会与旧内核抢端口。

**验收**：

- Rust 单测：创建 Job → 启动一个长时间运行的子进程（如 `powershell -NoProfile -Command Start-Sleep 30`，`CREATE_NO_WINDOW`）→ 挂入 → 关闭 Job 句柄 → 断言子进程 3 秒内退出。
- 实机：连接后在任务管理器"结束任务" `laynet.exe`（或 `taskkill /F /PID <laynet.exe>`），`laynet-core.exe` 必须同时消失。

## P0-2　安装 / 卸载钩子（NSIS）

**入口**：新建 `src-tauri/windows/hooks.nsh`，在 [tauri.conf.json](src-tauri/tauri.conf.json) 中配置 `bundle.windows.nsis.installerHooks: "./windows/hooks.nsh"`。

- [x] 先阅读生成的 installer.nsi，确认 `NSIS_HOOK_PREINSTALL` 相对 `CheckIfAppIsRunning` 的实际位置，以实际顺序为准设计钩子，并在交付说明里写明。
- [x] `NSIS_HOOK_PREINSTALL` 与 `NSIS_HOOK_PREUNINSTALL`：**只结束路径位于 `$INSTDIR` 下的** `laynet-core.exe`（必要时也包括 `laynet.exe`）。不得按进程名全局 taskkill，以免误杀开发版或便携版。可用 `nsExec` 调 PowerShell 按 `Get-Process | Where-Object Path -eq ...` 过滤。结束后等待文件句柄释放（轮询最多约 5 秒）。
- [x] 复位系统代理：在主程序中新增无界面参数 `laynet.exe --release-proxy`。在 [lib.rs](src-tauri/src/lib.rs) `run()` 开头、构建 Tauri 应用与单实例插件**之前**处理：调用现有 `proxy::release_laynet_system_proxy(7890)`（只在代理仍指向 LayNet 端口时才关闭，并调用 `InternetSetOptionW` 刷新），然后立即 `std::process::exit(0)`。不创建窗口、托盘，不碰单实例锁。
  - `NSIS_HOOK_POSTINSTALL`：执行 `"$INSTDIR\laynet.exe" --release-proxy`（此时已是新版 exe）。
  - `NSIS_HOOK_PREUNINSTALL`：结束进程后执行一次 `--release-proxy`，再继续删除文件。
  - 旧版 exe 不认识该参数，所以不能在 PREINSTALL 依赖它。
- [x] 已知限制写入说明：安装器提权后若使用的是**另一个管理员账户**（非同账户 UAC），HKCU 不是登录用户的，代理复位无效；新版首次启动时的 `cold_start_cleanup` 仍会兜底。
- [ ] 静默安装（`/S`）与 passive 模式下钩子同样生效，不弹额外对话框。

**验收**：

- 构建后检查 `target/release/nsis/x64/installer.nsi` 已包含钩子宏。
- 实机：开启系统代理 + TUN 连接状态下直接运行新 setup.exe 覆盖安装，全程无"无法写入文件"；装完不打开 LayNet，浏览器也能直接上网（代理已复位）。

## P0-3　新版启动时的跨权限残留处理（Rust + 前端提示）

**入口**：`cleanup_verified_orphans`、`kill_pid_and_wait`、`ensure_local_ports_free`（[core_manager.rs](src-tauri/src/core_manager.rs)）；前端连接失败提示所在的 store/视图。

- [x] `kill_pid_and_wait` 返回结果（成功 / 拒绝访问 / 超时），不再静默吞掉。
- [x] 冷启动或连接前发现**已核实属于 LayNet 的残留内核**但无权结束（`ERROR_ACCESS_DENIED`）时，返回结构化错误，例如 `orphan_core_elevated`。前端提示"检测到以管理员权限运行的旧内核，请以管理员身份重新打开 LayNet 或注销后重试"，并提供"以管理员身份重启"按钮，复用现有 `elevate_for_tun` / UAC 路径。
- [x] 端口被占用时，区分"LayNet 残留内核"与"其他程序"，提示文案不同。不能统一显示"就绪超时"。
- [x] 仍遵守现有规则：只清理经路径 / 命令行 / 记录 PID 核实的 LayNet 进程，绝不误杀外部代理客户端。

**验收**：

- Rust 单测：模拟 `OpenProcess` 拒绝访问，断言返回 `orphan_core_elevated` 类错误而不是继续启动。
- TS 测试：该错误码映射为对应提示，且不显示"已连接"。
- 实机：以管理员身份启动并连接 → `taskkill /F` 掉 `laynet.exe`（在 P0-1 修复前的旧构建上即可造出孤儿）→ 以普通权限打开新版，看到明确提示，点按钮提权后能正常连接。

## P1-1　版本号与打包产物

- [x] `package.json`、`src-tauri/tauri.conf.json`、`src-tauri/Cargo.toml` 三处版本同步提升到 `0.1.1`（或用户指定的版本）。新增一个校验（TS 测试或脚本），三处不一致时失败。
- [x] `bundle.targets` 改为只产出 `nsis`，停止产出 MSI，避免混装。若用户需要保留 MSI，必须保证每次发版都提升版本号，并在说明中强调不能与 NSIS 混装。
- [x] 明确设置 `bundle.windows.nsis.installMode`。建议 `perMachine`，与当前 `C:\Program Files\LayNet` 一致，且 TUN 需要管理员权限。改动前在交付说明中写明对现有用户的影响。
- [ ] 迁移说明：当前机器上已有 MSI 安装，验收前必须先在"应用和功能"中卸载旧 MSI 版本，再装 NSIS 版本。卸载时不要勾选"删除应用数据"，以验证配置保留。
- [x] [package-portable.ps1](scripts/package-portable.ps1) 便携版不受安装钩子影响，但应同样受益于 P0-1。确认便携版仍能正常打包。

## 不在本方案范围

- 不修改节点解析、配置生成、Clash API 交互逻辑。
- 不引入 Windows 服务常驻（`LayNetService` 现状保持不变）。
- 不改应用数据目录位置（`%LOCALAPPDATA%\com.lay00.net`）。

## 交付检查

在仓库根目录用 PowerShell 逐条执行并记录退出码：

```powershell
Set-Location -LiteralPath 'D:\Code\LayNet'
& .\src-tauri\binaries\laynet-core-x86_64-pc-windows-msvc.exe version
pnpm test
pnpm tsc --noEmit
pnpm build
Push-Location -LiteralPath '.\src-tauri'
try { cargo check; cargo test } finally { Pop-Location }
pnpm tauri build
git diff --check
git status --short
```

- [x] 以上全部零错误；`laynet-core check` 用例（包含在 `pnpm test` 中）通过；`capabilities/default.json` 权限完整。
- [ ] Windows 实机验收矩阵逐项执行并记录结果。**模拟测试不能替代实机结论**，无法实测的项写明原因：

| # | 场景 | 期望 |
|---|------|------|
| 1 | 全新安装 → 首次连接（系统代理模式） | 连接成功，可上网 |
| 2 | 系统代理已连接，直接运行新 setup.exe 覆盖安装 | 无文件占用报错；装完未启动时可直连上网；启动后可连接 |
| 3 | TUN（管理员）已连接，直接覆盖安装 | 同上；无残留 `laynet-core.exe`；无残留 `LayTun` 网卡 |
| 4 | 任务管理器强制结束 `laynet.exe` | `laynet-core.exe` 同时消失 |
| 5 | 已连接状态下卸载 | 进程全部结束；系统代理已复位；目录删除干净 |
| 6 | 卸载时不勾选删除数据 → 重装 | 节点、订阅、设置保留，连接正常 |
| 7 | 卸载时勾选删除数据 → 重装 | 全新状态，远程 rule_set 首次下载后连接正常 |
| 8 | 静默安装 `setup.exe /S`（已连接状态） | 同场景 2，无弹窗 |
| 9 | 人为制造管理员孤儿内核后普通权限启动 | 显示 P0-3 明确提示，提权后可连接 |
| 10 | 开机自启 `--silent` 在升级后 | 托盘正常出现，自动恢复连接 |

- [x] 交付时逐项列出：修改文件、修复前后行为、新增测试名、实机矩阵结果、未解决的限制。仅按实际验收结果勾选本文件复选框。

## 2026-12-14 实机记录

当前登录会话里 `laynet.exe`（PID 19932）和 `laynet-core.exe`（PID 22928）以管理员权限运行，查不到可执行路径。系统代理 `ProxyEnable=0`，`ProxyServer` 仍是 `127.0.0.1:7890`。已安装项是 MSI `LayNet 0.1.0`，位置 `C:\Program Files\LayNet`。按交付约束，没有结束这两个进程，没有运行 setup / 卸载，也没有调用会写注册表的 `--release-proxy`。

已在本机实测、且不是安装器场景的两项：

- Job Object：`kill_on_job_close_stops_child_within_three_seconds` 启动 `powershell -NoProfile -Command Start-Sleep 30`（`CREATE_NO_WINDOW`），挂入后关闭 Job 句柄，子进程在 3 秒内退出。
- 安装钩子脚本：从 `hooks.nsh` 还原出的 PowerShell 在临时目录里只结束了路径位于该目录下的 `laynet-core.exe`。同机另一个普通 `powershell.exe`，以及上面两个管理员 LayNet 进程，都还在。

矩阵 1–10 都没有跑安装器或结束正在使用的 LayNet，因此上表复选框不勾。`target\release\bundle` 里还留着更早构建的 `LayNet_0.1.0_x64_en-US.msi` 和 `LayNet_0.1.0_x64-setup.exe`；本次 `pnpm tauri build` 只新增了 `LayNet_0.1.1_x64-setup.exe`。
