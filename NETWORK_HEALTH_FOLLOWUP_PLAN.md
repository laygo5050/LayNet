# LayNet 网络诊断二次修复方案

给接手的 AI：在 `D:\Code\LayNet` 现有工作区上修复以下 6 个问题。先读 [AGENTS.md](AGENTS.md)、[CLAUDE.md](CLAUDE.md) 和 [上一轮方案](NETWORK_HEALTH_PLAN.md)。**本轮从当前未提交的实现继续**，包含 Git 尚未跟踪的新模块及测试。先检查 `git status --short`，保留其他人的改动，不要重置工作区或覆盖上一份方案。

上轮审查时，74 项自动化测试、随包内核配置校验、TypeScript 与 Rust 检查均通过。以下 3 个 P0 已用模拟依赖复现，P1 来自配置对照、源码审查及回滚模拟。尚未完成 Windows 实机验收。下列复选框均为待办。

**建议顺序**　先修 P0-1，再一起处理共享配置状态的 P0-2 和 P0-3，最后修复三项诊断问题。先补能复现故障的测试，再改实现。配置生成、分流、Clash API 和诊断判断继续放在 TypeScript。保持现有端口、鉴权、私网直连、双路 DNS、退出清理和托盘恢复行为。

## P0-1　快速切换节点导致显示与实际出站不一致

**入口**　[useAppStore.ts](src/store/useAppStore.ts) 的 `requestOutboundSwitch`、`confirmPendingOutboundSwitch`、`selectOutbound`，以及 [NodesView.tsx](src/components/NodesView.tsx)。

**复现**　从 A 开始，让连接快照返回空数组。发起切换到 B，挂起 B 的请求。再切到 C，让 C 成功，然后让 B 失败。当前两个调用都返回 `switched`，模拟内核停在 C，界面却回到 A。无弹窗分支未设置切换锁，且底层捕获异常后未向上返回失败。

- [x] 两条路径共用同一个执行函数。建议同一会话串行执行，写请求进行中再次点击明确返回忙碌或未执行。不要只禁用按钮，防止键盘及其他入口重复发起请求。
- [x] 请求发出前复核会话、节点 ID 和出站 tag。内核确认成功后再同步选中项、持久化状态、生效快照、托盘和手动切换事件。失败时向调用者明确返回失败。超时且结果不确定时重新核对选择组，无法核对则标为未确认。
- [x] 断开或重载使旧操作失效。旧请求的成功、失败和清理逻辑均不得改写新会话。保留原有长连接提示、取消和快照超时保护。节点卡片上的测速、编辑、复制和删除按钮按回车或空格时不能触发父卡片切换。

**验收**　在 [outboundSwitch.test.ts](src/__tests__/outboundSwitch.test.ts) 用可手动结束的 Promise 控制顺序。测试无弹窗切换失败、快速连续选择、重复确认、断开重连后旧请求返回。若采用忙碌拒绝策略，B 进行中点击 C 不发第二条请求，B 失败后保持 A，再点 C 可以成功。断言实际请求数、返回值、UI、托盘和事件一致。已有本机长连接测试继续通过。

## P0-2　未确认的冲突规则随无关设置生效

**入口**　[DashboardView.tsx](src/components/DashboardView.tsx) 的规则编辑窗与 `handleSaveRules`，以及 [useAppStore.ts](src/store/useAppStore.ts) 的 `buildConfigPayload`、`extractPersistedAppState`、`applyCustomRules`。

**复现**　已连接时，在强制直连输入 `suffix:example.org`，强制代理输入 `full:api.example.org`。关闭冲突提示，不点「继续应用」。切换去广告开关。当前重载发出的 JSON 包含这两条规则，待应用标记被清除。

- [x] 将编辑草稿、用户已确认保存的规则、内核已生效的快照分开。强制代理、强制直连、内置 AI 套件开关按一组处理。编辑仅改草稿，关闭或返回编辑不代表同意应用。保留草稿时明确显示待应用。
- [x] 只有明确保存的操作可以提交当前草稿。冲突确认绑定当次内容及分析条件，内容发生变化时重新分析。离线保存也须走确认流程，并说明下次连接生效。
- [x] 检查 DNS、去广告、TUN、订阅刷新、节点增删、断开重连、托盘恢复和配置缓存。无关重载不得携带未确认草稿。持久化的正式规则只包含已确认值。若单独保存草稿，恢复时仍为待确认。兼容旧版已存配置。

**验收**　在 [routingRules.test.ts](src/__tests__/routingRules.test.ts) 和 [repairPlan.test.ts](src/__tests__/repairPlan.test.ts) 捕获实际传给 `applyLayNetCoreConfig` 的 JSON。检查 DNS 与路由两组规则、持久化数据及重建后的状态。分别验证取消确认、无关重载、关窗再开、明确确认。只有最后一步允许新规则进入正式配置。

## P0-3　重载期间继续编辑，新草稿被误报为已生效

**入口**　[useAppStore.ts](src/store/useAppStore.ts) 的 `reloadCoreConfig`、`captureEffectiveSnapshot`、`commitEffectiveSnapshot`、`revertUncommittedConfigFields`。

**复现**　提交 `full:old.example` 并挂起重载。期间改为 `full:new.example` 并切换 AI 开关。让第一次重载成功。当前内核只收到旧内容，摘要却采用新开关，`rulesDirty` 变为假。再次保存时没有发出新请求。

- [x] 发请求时保存与实际 JSON 一致的不可变快照，包含规范化后的节点、选择项和当次规则版本。收到成功结果时提交该快照。禁止用响应到达时的 `get()` 重建已生效配置。
- [x] 将当前草稿与已提交内容比较后计算待应用状态。提交期间产生的新编辑继续保留，页面不能提示新内容已生效或自动丢弃草稿。用户再次保存时按新内容做冲突分析。
- [x] 对预检失败、已回滚、取消、被新请求取代和内核停止分别处理。保留仍在运行的配置及更新的草稿。内核重启或回滚重建会话后，旧的检测结果失效。

**验收**　增加延迟成功、延迟失败、旧响应晚到三组测试。第一次返回后核对发出的 JSON、有效摘要和待应用标记，第二次确认保存后检查新内容确实发出且只发一次。

## P1-1　DNS 页面与实际规则顺序不一致

**入口**　[configBuilder.ts](src/lib/configBuilder.ts) 的 `buildSingBoxConfig`、[dnsDiagnostics.ts](src/lib/dnsDiagnostics.ts) 的 `describeDnsPolicy`、[EnvView.tsx](src/components/EnvView.tsx) 的「未知域名分支」。

- [x] 根据已生效规则顺序生成统一的策略说明，页面与报告复用。移除页面按 FakeIP 和 DNS 开关自行推算的第二套逻辑。无可靠运行态快照时标为未确认。
- [x] 以下表为回归样例。除特别标注外，目标为未命中 Hosts、私有域名、自定义规则、广告或已知规则集的公网 A 查询。

| 模式与条件 | 页面应展示的预期策略 |
| --- | --- |
| 全局直连，DNS 保护开启 | `dns-direct` |
| 全局直连，TUN 与 FakeIP 均开启 | `dns-direct`，直连先于 FakeIP |
| 全局代理，FakeIP 未生效，DNS 保护关闭 | `dns-remote`，全局代理先于国内探测 |
| 规则分流，FakeIP 未生效，保护开启或关闭 | 开启时远程解析，关闭时先执行 500 ms 国内探测 |
| TUN 公网 AAAA 查询 | 按现有规则返回空响应，不能写成 FakeIP 已返回 IPv6 地址 |
| 私有域名或强制直连域名 | 分别说明本地解析与直连解析的适用条件 |

**验收**　在 [dnsDiagnostics.test.ts](src/__tests__/dnsDiagnostics.test.ts) 对照真实生成的规则优先级测试界面使用的摘要。以上均为预期策略。随包内核缺少单次查询与上游解析器的可靠关联证据时，实测仍显示「未验证」。保留上一轮未完成项。

## P1-2　双栈可达性被误标为代理节点出口

**入口**　[dualStackClock.ts](src/lib/dualStackClock.ts)、[diagnosticReport.ts](src/lib/diagnosticReport.ts)、[EnvView.tsx](src/components/EnvView.tsx)、[tauriBridge.ts](src/lib/tauriBridge.ts)。

桌面端 [fetch_proxy_probe](src-tauri/src/lib.rs) 指定本地 HTTP 代理端口 7890。浏览器预览使用普通 `fetch`。现有代码在 TUN 打开时写成「经 LayTun + 当前代理节点出口」，并在报告中固定输出 `proxy_remote_exit_only`。即使已连接，最终出站也可能为直连。

- [x] 分开记录 IPv4 和 IPv6 的探测入口、目标可达性及最终出站证据。成功只说明本次请求可达。无可靠关联证据时标为「最终出站未确认」，不能根据 TUN 开关或 HTTP 成功判定节点出口。同步修订 UI、类型、JSON 和测试。
- [x] 探测期间切换模式、切节点、断开或回滚时丢弃旧结果。保留手动触发与脱敏导出，不在报告里附带 IP、域名、节点名或凭据。

**验收**　在 [p1Diagnostics.test.ts](src/__tests__/p1Diagnostics.test.ts) 模拟全局直连、选择组直连、强制直连、TUN、浏览器预览和单栈失败。即使请求成功，缺少证据时报告也不得宣称经过代理节点。

## P1-3　DNS 开启失败或回滚后仍弹成功提示

**入口**　[useAppStore.ts](src/store/useAppStore.ts) 的 `setDnsLeakProtection`、[EnvView.tsx](src/components/EnvView.tsx) 的 `applyFix`、[envCheck.ts](src/lib/envCheck.ts) 的 `getApplicableManualFixes`。

**复现**　初始策略关闭，模拟内核返回 `rolled_back` 且 `runningAfter: true`。开关回到关闭，当前方法正常返回 `undefined`。页面在 `await` 后无条件把操作计为成功。

- [x] 返回明确结果，区分已应用、离线已保存、无变化、回滚、失败、取消和被取代。单项与全量操作共同使用这个结果，避免底层与页面重复或相互矛盾的提示。
- [x] 只有当前请求确实生效才显示开启成功。离线仅提示已保存。全量修复中其他操作成功而 DNS 失败时，明确列出失败项。DNS 单项操作不依赖地理位置报告，避免探测失败后按钮点击无响应。

**验收**　覆盖成功、回滚、预检失败、断开、取消、无地理信息和部分成功。断言最终开关、有效摘要、操作返回值、提示内容一致。不能只测开关回退。

## 交付检查

在仓库根目录用 PowerShell 逐条执行并记录退出码。测试使用虚构节点、本地套接字和模拟依赖，不读取用户真实订阅。现有定向测试会生成 16 组样本并调用随包内核执行 `check -c`。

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
try { cargo check } finally { Pop-Location }
git diff --check
git status --short
```

- [x] 确认定向用例实际执行，检查 [default.json](src-tauri/capabilities/default.json) 权限，保留原本通过的内核启动、长连接、回滚、脱敏和 DNS 可观测性测试。
- [ ] 在可用的 Windows 测试环境核验快速切换、键盘操作、取消冲突确认、重载中编辑、系统代理与 TUN、托盘重建、失败回滚。记录未能实测的场景，不能用模拟测试替代实机通过结论。
- [x] 交付时逐项列出修改文件、修复前后结果、新增回归测试名和未解决限制。检查未跟踪文件是否完整包含在交付物中。仅按实际验收结果更新本文件复选框。
