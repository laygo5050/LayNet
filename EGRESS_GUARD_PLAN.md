# LayNet 出口一致性与防泄漏加固方案

给接手的 AI：在 `D:\Code\LayNet` 现有工作区上实现以下条目。先读 [AGENTS.md](AGENTS.md)、[CLAUDE.md](CLAUDE.md)，再看 [NETWORK_HEALTH_PLAN.md](NETWORK_HEALTH_PLAN.md)、[NETWORK_HEALTH_FOLLOWUP_PLAN.md](NETWORK_HEALTH_FOLLOWUP_PLAN.md)、[INSTALL_UPGRADE_PLAN.md](INSTALL_UPGRADE_PLAN.md) 了解已有约束。**本轮从当前未提交的实现继续**，包含 Git 尚未跟踪的新模块及测试。先执行 `git status --short`，保留已有改动，不要重置工作区，不要覆盖旧方案文件。

**目标**　用户开着代理时，本机流量不会在他不知情的情况下改走本机网络，出口不会在他不知情的情况下更换；本机上与出口地区不一致的系统设置如实列出，由用户自己决定改不改。

**建议顺序**　P0-2（只补测试）→ P0-1 → P1-1 → P1-2 → P1-3 → P2。先补能复现问题的测试，再改实现。P0 与 P1 必须交付，P2 可以单独一轮交付。下文的命令名、字段名可以调整，语义和验收不能降低。如果实机发现某个设计点不成立，在交付说明里写明原因和替代证据，不要悄悄改成更弱的实现。

## 背景

2026-12-13 做过一次只读审计（代码 + 本机运行态）。已连接且 TUN 正常时，出口归属地、时区、区域、DNS 路径、IPv6 表现一致。缺口集中在下面几处。

| # | 缺口 | 代码依据 | 条目 |
| --- | --- | --- | --- |
| 1 | 内核不在的时刻，流量直接走本机网络 | `apply_config_with_driver` 重载时先 `terminate_and_wait` 旧内核再拉新内核，这段时间 TUN 和 sing-tun 的拦截规则都不存在；`handle_core_exit_sync` 在内核意外退出后释放代理；手动断开、退出同理 | P0-1、P1-2 |
| 2 | TUN 下的 IPv6 拦截是隐式行为 | 依赖 `strict_route: true` 加 TUN 只配 IPv4 地址时 sing-tun 自动添加的拦截，没有回归测试 | P0-2 |
| 3 | 固定节点会被静默换成 `auto`；直连模式一键绕过 AI 规则 | [useAppStore.ts](src/store/useAppStore.ts) 多处 `isSelectionValid(...) ? x : "auto"`；[configBuilder.ts](src/lib/configBuilder.ts) 里 `clash_mode: "direct"` 规则排在 AI 套件规则之前；托盘在无窗口时也能切到直连 | P1-1 |
| 4 | 环境页看不到的系统信号 | [env_fix.rs](src-tauri/src/env_fix.rs) 只读首选语言列表，不读显示语言、系统区域、定位服务、自动时区、物理网卡公网 IPv6；`probeProxyGeo` 取第一个成功的数据源，不做交叉核对 | P1-3 |
| 5 | 重启后 TUN 恢复不了 | `LayNetService` 只是 [privilege.rs](src-tauri/src/privilege.rs) 里一个未使用的常量；非管理员静默启动会把 `tunMode` 改写成 false 后照常连接 | P2 |

## 边界

- 两个新开关 `leakGuard`（断网保护）和 `exitLock`（锁定出口）**默认关闭**。关闭时所有路径的行为与现在完全一致，[CLAUDE.md](CLAUDE.md) 第 4 节的三项保护不变，现有测试不改断言即可通过。
- 配置生成、分流、Clash API、诊断判断继续放在 TypeScript。Rust 只增加系统能力（WFP、计划任务、只读系统信息），不得加入节点解析。
- 只做防泄漏和本机设置的可见性。不做指纹伪造、身份模拟，不自动改显示语言或定位设置，不对第三方账号结果做任何承诺或打分。
- 自动化测试只用虚构节点、本地套接字、模拟依赖。**任何自动化探测都不得访问 Anthropic / Claude 域名**，实机探测只用中立端点（Cloudflare trace 等）。日志、报告、测试输出里不出现 IP、节点地址、订阅 URL、Clash API secret。
- 测试不得修改用户真实的系统时区、语言、区域设置，不读取用户真实订阅。

## P0-1　断网保护（Kill Switch）

**入口**　[core_manager.rs](src-tauri/src/core_manager.rs) 的 `CoreDriver`、`apply_config_with_driver`、`commit_candidate`、`attempt_rollback_or_fail`、`finalize_total_failure`、`handle_core_exit_sync`、`disconnect_with_driver`、`stop_owned_processes`、`panic_cleanup`；[lib.rs](src-tauri/src/lib.rs) 的 `emergency_cleanup`、命令注册；[tray.rs](src-tauri/src/tray.rs) 的 `handle_tray_action`、`sync_tray_visuals`、`quit` 分支；[useAppStore.ts](src/store/useAppStore.ts) 的 `connectCore`、`disconnectCore`、`toggleConnection`、`reloadCoreConfig`、`toggleTunMode`、`core-exited` 处理、启动流程；[tauriBridge.ts](src/lib/tauriBridge.ts)、[proxy.ts](src/types/proxy.ts)。新增 `src-tauri/src/leak_guard.rs`。

### 语义

仅在 **TUN 模式** 下生效。系统代理模式下开关显示「未生效（需 TUN 模式）」，行为不变。

「已武装」指 LayNet 主进程持有一组 WFP 过滤器：除内核进程、回环、经 TUN 发出的流量、局域网以外，本机出站连接一律阻断。「拦截中」指已武装但当前没有受管内核在运行。

1. 任何一次成功提交之后，武装状态等于「已提交会话的 `leak_guard && tun_mode`」。
2. 请求需要武装时，在**预检通过之后、停止旧内核之前**武装。武装失败则本次应用失败（`failure_stage: "leak_guard"`），旧内核保持运行，不动系统代理。
3. 任何失败路径都不解除：候选启动失败、回滚、回滚也失败、取消、被新请求取代、内核意外退出。首次连接失败后同样停在「拦截中」。
4. 只有四种情况解除：成功提交了一个不需要武装的会话（解除发生在提交之后）；用户断开时选择恢复直连；用户在未连接时点「解除保护」或关闭开关；LayNet 进程退出。
5. 过滤器放在 **dynamic session** 里。LayNet 进程无论怎么结束（正常退出、panic、被强杀），系统都会自动移除过滤器。不得使用持久化过滤器，冷启动守卫不需要为此增加清理逻辑。
6. Rust 是武装状态的唯一事实源。前端只通过命令和事件读取，不自行推断。托盘同步载荷只更新偏好，不能借此武装或解除。

### Rust：`leak_guard.rs`

- [ ] 用 `FwpmEngineOpen0`（`FWPM_SESSION_FLAG_DYNAMIC`）开会话，在一个事务里添加自有 sublayer 和全部过滤器，要么全部生效要么全部不生效。provider / sublayer 用固定 GUID，过滤器名以 `LayNet leak guard` 开头，方便 `netsh wfp show filters` 核对。预计需要 `windows-sys` 的 `Win32_NetworkManagement_WindowsFilteringPlatform` 与 `Win32_System_Rpc`。
- [ ] 过滤器全部放在 `FWPM_LAYER_ALE_AUTH_CONNECT_V4` / `_V6`，同一 sublayer 内按权重从高到低：

| 权重 | 协议族 | 条件 | 动作 |
| --- | --- | --- | --- |
| 15 | v4、v6 | 应用 ID 为实际启动内核所用的 `laynet-core` 路径（`FwpmGetAppIdFromFileName0`） | 放行 |
| 14 | v4、v6 | 回环（`FWP_CONDITION_FLAG_IS_LOOPBACK`） | 放行 |
| 13 | v4 | 本地地址落在 TUN 入站 `address` 网段内 | 放行 |
| 12 | v4、v6 | 远端端口 53，UDP 与 TCP | 阻断 |
| 11 | v4 | 远端地址属于 `10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`224.0.0.0/4`、`255.255.255.255/32` | 放行 |
| 11 | v6 | 远端地址属于 `fe80::/10`、`fc00::/7`、`ff00::/8` | 放行 |
| 10 | v4、v6 | DHCP（UDP 68→67）、DHCPv6（UDP 546→547） | 放行 |
| 0 | v4、v6 | 无条件 | 阻断 |

- [ ] 放行一律用普通 permit，不设 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`，不得盖过 Windows 防火墙已有的阻断。
- [ ] TUN 网段从本次请求的 `config_json` 里 `inbounds[type=tun].address` 读取（只读 JSON 字段）。请求要求武装但配置里没有 TUN 入站时，武装失败。网段变化时先建新会话再关旧会话，中间不得出现无过滤器的时刻。
- [x] 把「规格 → 过滤器清单」做成不调用 WFP 的纯函数并加单元测试，实际下发的过滤器由这份清单生成。非 Windows 平台提供空实现，保证 `cargo check` 通过。
- [x] 非管理员或 BFE 不可用时返回明确错误码，由调用方按规则 2 处理。
- [ ] 可参考 sing-tun `tun_windows.go` 与 wireguard-windows `tunnel/firewall` 的做法，只参考行为，不复制源码。如果实机发现「按本地地址放行 TUN 流量」不成立，可以改成按 `LayTun` 接口 LUID 放行，并在 `on_tun_ready` 之后刷新过滤器；内核不在时仍必须是阻断状态。

### Rust：生命周期接入

- [x] `CoreApplyRequest`、`CommittedSession`、`TraySyncPayload` 增加 `leak_guard`（`#[serde(default)]`，缺省 false）。`CoreDriver` 增加武装、解除两个方法，`FakeDriver` 记录调用及其与旧内核终止、提交的先后顺序。
- [x] `apply_config_with_driver` 的顺序变为：写候选 → 预检 → 需要时武装 → 取回滚凭据 → 停旧内核 → 清孤儿 → 拉候选 → 同步运行态 → 提交 → 已提交会话不需要时解除。回滚成功也算一次提交，按规则 1 处理。
- [x] `handle_core_exit_sync`：已武装时保持武装，照常更新状态并通知 UI。
- [x] `disconnect_laynet_core` 增加参数表示是否同时解除。未传时，已武装则保持拦截。`is_shutdown`、`stop_owned_processes(Shutdown)`、`emergency_cleanup`、`panic_cleanup` 一律解除。
- [ ] 新增命令：读取状态（是否武装、是否拦截中）；设置开关（已连接且为 TUN 时立即武装或解除，**不重启内核**；未连接时关闭开关等同解除）；一次性解除（仅在没有内核运行时允许，不改偏好）。状态变化时发事件通知前端。核对 [default.json](src-tauri/capabilities/default.json)。
- [ ] 托盘：拦截中时提示文字改为「未连接 · 断网保护拦截中」，图标沿用未连接态；菜单增加「解除断网保护」，仅拦截中可用，由 Rust 直接处理，有无窗口都能用。无窗口时的 `toggle-connect` 断开分支保持拦截，重连分支把 `leak_guard` 带进请求。建议把无窗口重连的请求构造抽成纯函数并加测试。
- [ ] 托盘「彻底退出」：已武装时先弹原生确认框（`MessageBoxW`，默认选「否」），说明退出后保护解除、本机恢复直连。确认框不得阻塞主事件循环，不得重复弹出。系统关机注销、`--release-proxy`、panic、安装器结束进程这些路径不弹框。

### 前端

- [x] `leakGuard` 进入 `PersistedAppState` 与 `PERSISTED_KEYS`，提升 `PERSIST_SCHEMA_VERSION` 并给旧数据补默认值 false。设置页增加「断网保护」开关，说明文字写明：仅 TUN 模式生效；拦截中时除局域网外无法联网；结束 LayNet 进程即可恢复网络。不新增页面。
- [x] 拦截中时在主界面显示常驻提示条，带「重新连接」和「解除保护」两个按钮。窗口重建后从 Rust 读取状态恢复提示条。`core-exited` 与断开后的提示文字要与实际状态一致，拦截中时不能再说「已复位系统网络代理」。
- [x] 主窗口点断开且已武装时弹三选一：保持拦截并断开 / 恢复直连 / 取消。来自托盘的断开不弹框，直接保持拦截。
- [ ] 已武装时在主窗口关闭 TUN，先确认「关闭后断网保护不再生效」。
- [x] 开启断网保护且启动时会自动恢复连接的情况下，订阅静默刷新改到连接成功之后再发起，避免直连刷新被武装动作打断。
- [x] 新增的 Rust 命令全部走可注入依赖，和现有 `resolveDeps` 的用法一致。

**验收**　Rust 侧在 [core_manager.rs](src-tauri/src/core_manager.rs) 的测试模块用 `FakeDriver` 断言调用顺序，至少覆盖：

- 已武装会话重载：武装早于旧内核终止，全程没有解除。
- 武装失败：返回 `failed` 与 `leak_guard` 阶段，`running_after` 为真，旧内核未被终止，系统代理未变。
- 内核意外退出、首次连接失败、回滚也失败、断开打断连接中的请求：都保持武装。
- TUN 切系统代理、关闭开关：解除晚于提交；新内核起不来时不解除。
- 新请求要求武装但失败，回滚到不需要武装的旧会话：回滚提交后解除。
- 断开时「保持」与「解除」两种参数；关机路径必定解除。
- 开关关闭时，任何路径都不调用武装或解除。
- `leak_guard.rs`：过滤器清单的顺序、权重、双协议族兜底阻断、TUN 网段解析、缺少 TUN 入站时报错。

前端在新增的 `src/__tests__/egressGuard.test.ts` 覆盖：请求里带 `leakGuard`；三选一各分支实际传给停止命令的参数；托盘来源不弹框；拦截中提示条在窗口重建后恢复；启动刷新顺序；旧版持久化数据迁移。实机项见文末矩阵。

## P0-2　把隐式的 IPv6 与 DNS 防护固定下来

**入口**　[configBuilder.ts](src/lib/configBuilder.ts) 的 TUN 入站与 DNS 段；[routingRules.test.ts](src/__tests__/routingRules.test.ts) 或 `egressGuard.test.ts`。

- [x] 增加回归测试：TUN 模式生成的配置里 `auto_route` 与 `strict_route` 为 true；`address` 只有 IPv4 网段；`dns.strategy` 为 `ipv4_only`；存在把 AAAA 查询答成空响应的规则；存在 TUN 下的 QUIC 443 拒绝规则。已有等价断言的不重复添加，在交付说明里指出用例名。
- [x] 在 TUN 入站旁加一段注释，说明 IPv6 拦截依赖「`strict_route` 加不配 IPv6 地址」，改动其中任何一项都要同步修改 P0-1 的过滤器和本条测试。

**验收**　临时把 `strict_route` 改成 false 或加一个 IPv6 地址时，新测试失败。恢复后通过。

## P1-1　锁定出口

**入口**　[useAppStore.ts](src/store/useAppStore.ts) 的 `isSelectionValid`、`buildConfigPayload`、`dropUnsupportedCertPinNodes`、`commitSubscriptionUpdates`、`mergeSubscriptionNodes`、`selectOutbound`、`requestOutboundSwitch`、`setRoutingMode`、`removeNode`、`clearAllNodes`、`removeSubscription`、持久化迁移与启动归一化；[NodesView.tsx](src/components/NodesView.tsx)；[core_manager.rs](src-tauri/src/core_manager.rs) 的 `resolve_target_proxy_outbound`；[tray.rs](src-tauri/src/tray.rs) 的 `mode-direct`。

当前所有「选中节点失效」的分支都回落到 `auto`，多数没有提示。在文件里搜索 `"auto"` 逐个核对，不要只改上面列出的几处。

- [ ] 新增持久化开关 `exitLock`。开启条件：当前选中的是一个存在的具体节点（不是 `auto`、`direct`），分流模式不是直连。不满足时拒绝并说明原因。解锁一次点击即可，没有副作用。
- [ ] 锁定期间：
  - 切到别的节点或 `auto`、`direct`：不发请求，返回明确的「已锁定」结果并提示。节点列表里标出被锁定的节点。
  - 切到直连模式：拒绝。主窗口和托盘都要拦住，托盘的直连菜单项置灰，无窗口路径在 Rust 侧同样拒绝。
  - 删除被锁定的节点、清空节点、删除它所属的订阅：拒绝并提示先解锁。
  - 订阅刷新后被锁定的节点不在新列表里：把它原位保留成独立节点（去掉 `subscriptionId`），其余节点正常更新，给出提示（静默刷新写入 `deferredNotice`）。实际出站 tag 不变。
  - 被锁定的节点因证书指纹不受支持等原因确实无法保留：不改写选择，不回落到 `auto`。`connectCore`、`reloadCoreConfig`、启动自动恢复都拒绝执行并提示；已在运行的内核保持原样。
- [x] Rust：请求和已提交会话增加 `exit_lock`。锁定时在停止旧内核之前校验，`selected_outbound_tag` 必须出现在 `proxy` 选择组的候选里且不是 `auto`、`direct`，否则返回 `failed`，旧内核保持运行。托盘无窗口重连带上该字段。
- [x] 配置形状不变（`auto` 组保留），锁定时 `proxy` 选择组的 `default` 是被锁定节点的 tag。

**验收**　`egressGuard.test.ts` 用注入依赖覆盖上面每一条：断言 `selectedOutbound` 始终没有变成 `auto`；断言实际发出的请求数（被拒绝的操作为 0）；订阅刷新后节点 ID、tag 不变且实际下发的配置里 `default` 不变；锁定节点缺失时 `applyLayNetCoreConfig` 没有被调用。Rust 侧测试校验失败时旧句柄未终止。未开启锁定时，现有 [outboundSwitch.test.ts](src/__tests__/outboundSwitch.test.ts)、[repairPlan.test.ts](src/__tests__/repairPlan.test.ts) 不改断言通过。

## P1-2　降低保护的操作先确认

**入口**　[useAppStore.ts](src/store/useAppStore.ts) 的 `disconnectCore`、`toggleTunMode`、`setRoutingMode`；[outboundSwitchGuard.ts](src/lib/outboundSwitchGuard.ts) 的现有模式；[configBuilder.ts](src/lib/configBuilder.ts) 的 `AI_SUITE_FORCE_PROXY_DOMAINS`、`AI_SUITE_FORCE_PROXY_PROCESSES`；[DashboardView.tsx](src/components/DashboardView.tsx)。

最常见的失误是应用还开着就先断了代理，应用随即用本机网络重连。

- [x] 新增纯函数：从连接快照里数出命中 AI 套件域名后缀或进程名的活动连接，大小写不敏感，复用现有常量，不另建名单。
- [x] 未武装断网保护时，在主窗口执行断开、关闭 TUN、切到直连模式之前取一次连接快照（沿用现有超时）。有命中则弹确认，说明这些应用会改用本机网络，建议先退出应用。快照失败或超时按无命中处理，不阻塞操作。
- [ ] 已武装时按 P0-1 的三选一处理，命中数作为附加信息显示在对话框里。
- [x] 只作用于主窗口。托盘、退出、紧急清理、重载路径不受影响。会话或选择发生变化时丢弃旧的确认。

**验收**　测试覆盖有命中、无命中、快照超时、确认、取消、确认期间会话变化。取消时不发出任何停止或切换请求。

## P1-3　环境页补齐只读信号

**入口**　[env_fix.rs](src-tauri/src/env_fix.rs) 的 `SystemEnvInfo` 与 `get_system_env_info`；[envCheck.ts](src/lib/envCheck.ts) 的 `evaluateEnvConsistency`、`probeProxyGeo`、`GEO_PROVIDERS`；[EnvView.tsx](src/components/EnvView.tsx)；[diagnosticReport.ts](src/lib/diagnosticReport.ts)；[proxy.ts](src/types/proxy.ts)。

本条全部只读，不新增任何自动修复。读不到的值标为未知，不猜。

- [x] `SystemEnvInfo` 增加：

| 字段 | 来源 | 页面呈现 |
| --- | --- | --- |
| Windows 显示语言 | `GetUserPreferredUILanguages` 或 `GetUserDefaultUILanguage` | 按现有语言项的规则与出口地区比较，计入匹配结果；只给手动修改路径（设置 → 时间和语言），说明需要注销生效 |
| 系统区域与 ANSI 代码页 | `GetSystemDefaultLocaleName`、`GetACP` | 仅提示，不计分 |
| 定位服务 | `CapabilityAccessManager\ConsentStore\location` 的系统级与用户级 `Value` | 仅提示 |
| 自动设置时区 | `HKLM\SYSTEM\CurrentControlSet\Services\tzautoupdate` 的 `Start` | 开启时在时区项旁警告：手动设置的时区可能被系统改回 |
| 物理网卡是否有公网 IPv6 | `GetAdaptersAddresses`，排除回环、隧道、`LayTun` | 只输出布尔值和网卡别名，**不输出地址**。TUN 已连接时显示「由 TUN 拦截」，否则警告 |

- [x] 出口归属地交叉核对：环境页增加手动按钮，经本地代理端口并行查询现有三个数据源和 `https://www.cloudflare.com/cdn-cgi/trace` 的 `loc`。成功来源不少于两个且国家码全部相同为一致；不少于两个但有不同为冲突；否则为不足。冲突时在页面上明确标出，并注明下方比对仅供参考。自动检查的现有行为不变，不新增自动外部请求。切换模式、切节点、断开、回滚时丢弃旧结果。沿用上一轮「最终出站未确认」的表述。
- [x] 增加一块「防护清单」，全部由已有状态推导，不发请求：接管方式（TUN / 仅系统代理并提示不读系统代理的程序和 UDP 不受接管 / 未连接）；断网保护（已武装 / 已开启未生效 / 关闭 / 拦截中）；锁定出口（已锁定 / 未锁定并提示自动择优可能更换出口 / 锁定节点缺失）；开机恢复（见 P2）。
- [x] 脱敏报告只增加布尔值和枚举：两个开关、是否拦截中、上表各项的状态枚举、交叉核对结果与成功来源数。提升 `schemaVersion`，白名单测试同步更新。

**验收**　[envCheck.test.ts](src/__tests__/envCheck.test.ts) 覆盖：显示语言匹配、不匹配、未知；自动时区开启时的警告；交叉核对的一致、冲突、不足、探测中途断开。[p1Diagnostics.test.ts](src/__tests__/p1Diagnostics.test.ts) 断言报告里新增的字段只有布尔值、枚举和计数，不出现 IP、网卡地址、网卡别名或其他自由文本。Rust 侧新字段的解析函数有单元测试。

## P2-1　开机提权自启（`LayNetService`）

**入口**　[privilege.rs](src-tauri/src/privilege.rs)、[lib.rs](src-tauri/src/lib.rs) 的自启插件初始化、[hooks.nsh](src-tauri/windows/hooks.nsh)、[useAppStore.ts](src/store/useAppStore.ts) 的 `toggleAutostart` 与启动流程、[SettingsView.tsx](src/components/SettingsView.tsx)。

`LayNetService` 落地为一个**登录时以最高权限启动 LayNet 的计划任务**，不是常驻 Windows 服务。不要实现真正的服务进程。

- [x] 用 `schtasks.exe /Create /XML`（`CREATE_NO_WINDOW`）创建，XML 由 Rust 纯函数生成并做转义：登录触发、当前用户、`RunLevel` 为 `HighestAvailable`、`MultipleInstancesPolicy` 为 `IgnoreNew`、`DisallowStartIfOnBatteries` 与 `StopIfGoingOnBatteries` 为 false、`ExecutionTimeLimit` 为 `PT0S`、`Priority` 取 4 到 6、不设启动延迟，动作为 `laynet.exe --silent`。
- [x] 界面上仍然只有一个「开机自启」开关。两种机制互斥：当前进程已提权时启用计划任务并关闭 Run 项；未提权时沿用现有 Run 项。「是否已开启」为两者任一存在。
- [x] 每次启动自检：两者同时存在时关闭 Run 项；已提权、开了 TUN 且当前是 Run 项时自动迁移到计划任务；任务里的路径与当前可执行文件不一致时重建。
- [x] 关闭开关时两者都移除。未提权而任务存在时，通过一次 `runas` 提权执行删除，失败要提示，不能显示成已关闭。
- [x] 便携版不创建计划任务，防护清单里说明原因。卸载钩子删除该任务，升级安装保留。
- [x] 防护清单的「开机恢复」项：提权自启就绪 / 普通自启（TUN 无法自动恢复）/ 未开启。

**验收**　XML 生成、路径转义、互斥与迁移判断做成纯函数并加测试。[installUpgrade.test.ts](src/__tests__/installUpgrade.test.ts) 增加卸载钩子包含任务删除的断言。实机项见矩阵。

## P2-2　非管理员静默启动不再悄悄降级

**入口**　[useAppStore.ts](src/store/useAppStore.ts) 启动流程中 `tunMode && !ctx.isAdmin` 的分支。

现状：把 `tunMode` 持久化成 false；`sysProxyBeforeTun` 为 false 时仍然启动内核，结果是内核在运行但什么都没接管，托盘显示已连接。

| 断网保护 | `sysProxyBeforeTun` | 新行为 |
| --- | --- | --- |
| 关 | true | 不变：改用系统代理并提示 |
| 关 | false | 不启动内核，保留 `tunMode` 偏好，保持未连接并提示（静默启动写入 `deferredNotice`） |
| 开 | 任意 | 不降级、不连接、保留偏好；即使是静默启动也显示主窗口，提示需要管理员权限才能恢复 TUN 与断网保护，提供「以管理员重启」 |

**验收**　三行各一个测试，断言 `applyLayNetCoreConfig` 的调用次数、持久化的 `tunMode`、提示内容、窗口是否被收进托盘。

## 文档同步

- [x] [CLAUDE.md](CLAUDE.md) 与 [AGENTS.md](AGENTS.md) 同步更新：`LayNetService` 的定义改为登录提权计划任务；Rust 职责增加断网保护的 WFP 过滤器和只读系统信息；第 4.1 节补一句「开启断网保护后，内核不在时保持拦截而不是恢复直连，LayNet 退出时仍然解除」；托盘菜单增加的项；两个新开关的默认值。两份文件保持一致。

## 不在本方案范围

- 持久化或开机期的 WFP 过滤器。LayNet 被强杀后保护随之解除，这是刻意的选择，不留下无人管理的断网状态。
- 登录到 LayNet 连上之间的几秒竞态。其他开机自启的程序可能先于 LayNet 联网，在已知限制里写明。
- 内核意外退出后的自动重连。
- WSL2、Hyper-V、网络共享的转发流量。它们不经过主机的 ALE 层，内核不在时不受断网保护约束，在已知限制里写明。
- 系统代理模式下的 WFP 拦截；与其他 TUN 类软件并存。
- 给 AI 流量单独建出站组；用热更新替代重启式重载；物理网卡静态 DNS 残留的清理。
- 版本号不变，除非用户另有要求。

## 交付检查

在仓库根目录用 PowerShell 逐条执行并记录退出码。

```powershell
Set-Location -LiteralPath 'D:\Code\LayNet'
$core = '.\src-tauri\binaries\laynet-core-x86_64-pc-windows-msvc.exe'
if (-not (Test-Path -LiteralPath $core -PathType Leaf)) { throw '缺少随包内核，配置校验未完成' }
& $core version
node --import ./scripts/ts-loader.mjs --test --test-name-pattern="laynet-core check" src/__tests__/routingRules.test.ts
pnpm test
pnpm tsc --noEmit
pnpm build
Push-Location -LiteralPath '.\src-tauri'
try { cargo check; cargo test } finally { Pop-Location }
git diff --check
git status --short
```

- [x] 新增 `scripts/check-leak-guard.ps1` 作为实机采样工具：先取一次基线，再按固定间隔（默认 200 ms）用 `curl.exe --noproxy '*' --max-time 3` 请求中立端点，每个样本归为「与基线相同」「失败」「泄漏」三类，只打印 IP 的哈希前缀与国家码，出现泄漏时退出码非零。端点可用参数替换。
- [x] 确认上面的命令全部通过，原有的内核启动、长连接、回滚、脱敏、DNS 可观测性测试保持通过。
- [x] 交付时逐项列出修改文件、新增测试名、每条的修复前后结果、未解决的限制。检查未跟踪文件是否完整。**仅按实际验收结果勾选本文件的复选框**，没有实机验证的项目保持未勾选并说明原因，不能用模拟测试替代实机结论。

### 实机验收矩阵

需要管理员权限、TUN 模式和一个可用节点。开始前请用户确认可以中断当前连接，并关闭不希望直连的应用。**不要擅自停止用户正在使用的 LayNet 或 `laynet-core`**。先做第 1 项，确认恢复手段可靠后再做其余项。

| # | 场景 | 预期 |
| --- | --- | --- |
| 1 | 已武装时在任务管理器结束 `laynet.exe` | 内核随之退出，过滤器自动消失，本机恢复直连；重新打开 LayNet 能正常冷启动 |
| 2 | 两个开关都关闭，走一遍连接、重载、断开、退出 | 与改动前一致 |
| 3 | 对照组：断网保护关闭，采样运行中结束 `laynet-core.exe` | 采样里至少出现一次「泄漏」。没有出现则更换端点重做，不能据此判定后面的项目通过 |
| 4 | 断网保护开启并连接 | `netsh wfp show filters` 能看到 LayNet 的过滤器；正常上网；局域网网关可达 |
| 5 | 采样运行中连续触发 10 次重载（如切换去广告开关） | 样本只有「相同」和「失败」，没有「泄漏」 |
| 6 | 采样运行中结束 `laynet-core.exe` | 全部失败；域名解析失败；局域网可达；托盘提示拦截中；打开窗口有提示条；「重新连接」可恢复 |
| 7 | 主窗口断开的三个选项 | 分别为保持拦截、恢复直连、不变 |
| 8 | 关闭窗口后从托盘断开，再点「解除断网保护」 | 先拦截，后恢复直连 |
| 9 | 托盘退出 | 弹确认框；选否继续运行；选是后过滤器消失、代理复位 |
| 10 | 开启断网保护后用一个连不上的节点连接 | 停在拦截中并有提示条；「解除保护」后恢复直连 |
| 11 | 锁定出口后刷新一个不再包含该节点的订阅；尝试删除节点；尝试从托盘切直连 | 节点保留且出口不变；删除被拒绝；直连菜单项置灰 |
| 12 | 已提权时开启开机自启，重启电脑 | 登录后无 UAC 弹窗，LayNet 以管理员运行，TUN 恢复，断网保护已武装；Run 项不存在 |
| 13 | 只有 Run 项时重启，按 P2-2 表格三种组合各一次 | 与表格一致 |
| 14 | 卸载 | 计划任务被删除 |
| 15 | 环境页 | 新增各项与系统设置里看到的一致；导出的报告不含 IP 与网卡地址 |
