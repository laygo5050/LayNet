# LayNet 网络健康与隐私诊断修复方案

本文是交给实施者的任务单。仓库根目录为 `D:\Code\LayNet`。以下问题来自静态代码审查，尚未在用户的网络上复现。所有复选框均为待办。

**交付目标**　用户能看清当前生效的网络策略、哪些项目经过实测、什么原因可能导致长连接中断。环境匹配率不能预测第三方账号是否会被停用。本次不做账号风险打分、身份模拟或地区限制绕过。

## 实施顺序与边界

1. 先读 [AGENTS.md](AGENTS.md) 和 [CLAUDE.md](CLAUDE.md)，记录工作区已有修改与基线测试结果。以下路径均相对仓库根目录，按函数名定位。新模块名为建议，优先复用已有实现。
2. 先完成 P0 的四项，逐项补回归测试，再做 P1。单独记录需真实网络或管理员环境的验证结果。不要把未测项目勾为完成。
3. 节点解析、配置生成、Clash API、统计和判定均留在 TypeScript。沿用随包 sing-box 1.15+、既有鉴权和按需遥测。保持系统代理清理、异常退出守卫、内网直连、双路 DNS、TUN 排除地址和托盘恢复行为。
4. 诊断只读。开始检测、打开页面、切换标签均不得修改 Windows 设置、切换节点或重启内核。已有手动修复及备份还原保留。新增外部探测需由用户主动发起，说明目标与数据用途。自动化测试只用本机服务和虚构数据。

## P0-1　修正环境页的误报与过期结果

**入口**　[envCheck.ts](src/lib/envCheck.ts) 的 `evaluateEnvConsistency` 和 `probeProxyGeo`、[EnvView.tsx](src/components/EnvView.tsx) 的 `runCheck`、`applyFix`、`allMatched`、`canFixAny`，以及 [proxy.ts](src/types/proxy.ts) 的 `EnvCheckReport`。

- [x] 目前缺少服务端时间时 `clockMatch` 默认为真，DNS 开关也直接计入六项评分。将页面分为「网络诊断」和「本机环境」。用每项状态和检测时间替代混合总分。语言、区域、时区只作系统偏好展示，保留手动操作。同步更新依赖旧分数的界面和测试。
- [x] 分开存储策略和证据。策略显示「已开启 / 已关闭 / 待应用」，实测显示「未验证 / 检测中 / 本次符合预期 / 本次与预期不符 / 检测失败」。不适用的检查单独标注。每次结果带采样时间、检测范围和原因。超时或缺少证据不推断为泄露。
- [x] 时钟偏差按本次采样时刻计算并保存。缺失或非法的 HTTP Date 显示「未校验」，不触发校时。保留现有 ±30 秒参考阈值。避免把 `null` 通过 `!clockMatch` 当成需要修复。更改时区选项、DNS 开关或重绘时不能拿旧时间与当前时间重新比较。
- [x] 当前 `runCheck` 仅依赖 `connected`。为每轮探测分配序号并绑定已生效的模式、节点、自动优选结果与配置版本。断开、重连、切节点、重载、组件卸载后使旧结果失效。只允许最新一轮写入结果、错误和加载状态。地区查询失败时，其他检测仍可单独使用。

**验收**　[envCheck.test.ts](src/__tests__/envCheck.test.ts) 覆盖无时间、无效时间、±30 秒、±31 秒、旧样本重绘、DNS 开关与实测不一致。模拟 A 探测晚于 B 返回，页面始终保留 B。断开后不显示上次的绿色结论。未校验时点击手动全量操作不会触发校时。

## P0-2　核对 DNS 策略和实际解析路径

**入口**　[configBuilder.ts](src/lib/configBuilder.ts) 的 `buildSingBoxConfig`、[useAppStore.ts](src/store/useAppStore.ts) 的 `captureEffectiveSnapshot` 和 `lastEffectiveSnapshot`、[tauriBridge.ts](src/lib/tauriBridge.ts) 的 `fetchProxyProbe`、[clashApi.ts](src/lib/clashApi.ts)。

- [x] 从运行中已确认的配置提取只读策略摘要。草稿与已生效配置分开展示，应用失败后显示实际保留的配置。断开或无法确认时明确标注。不要把完整配置、secret 或节点信息传给报告组件。
- [x] 按实际模式描述 DNS。当前 `dnsLeakProtection` 主要影响未知域名的国内探测分支。全局直连、强制直连、私有域名、TUN 下的 AAAA 和 FakeIP 均有独立分支。仅在相应条件满足时展示，删除始终显示的 TUN IPv6 结论。
- [x] 先做一项可行性验证。使用随包内核和受控测试域名，确认已有接口或日志能否将某次全新查询和所选解析器可靠关联。记录观察到的字段、内核版本和限制，勿假定存在某个 DNS API。现有 `fetchProxyProbe` 在桌面端经本地 HTTP 代理请求，浏览器预览则直接使用 `fetch`。仅凭 HTTP 成功、出口 IP、连接链或配置开关都不能证明 DNS 路径。
- [ ] 将「预期解析器」与「观察到的解析器」分开。用一次性查询标识匹配本轮证据，限定时间窗口。缓存命中、FakeIP 合成、无可关联证据时给出具体说明。若可观测性不足，交付策略视图及未验证原因，记录仍缺少的证据，**实际路径验证保留为未完成**。不得默认上传查询记录、引入公共检测服务或放宽 CSP。
  - **可观测性实证结论（`sing-box 1.15.0-alpha.17`）**：已完成策略视图、`evaluateDnsPathProbe` 证据模型与未验证原因说明；但实测随包内核 `GET /dns/query` 的 `Server` 字段恒返回 `"internal"`，`WS /logs?level=debug` 的 `dns: match[N]` 行缺少域名/请求 ID，且落入 `dns.final`（`dns-remote`）时不输出 `route(dns-remote)` 日志，无法可靠关联实际远端解析器，按方案要求保留此项为未完成。

| 测试场景 | 预期行为 |
| --- | --- |
| 断开，保护开关为开 | 显示保存的设置，当前路径未验证 |
| 系统代理，未启用 TUN | 不声称覆盖全部进程，不显示 TUN 已接管 IPv6 |
| TUN 开启，分别测试普通解析、FakeIP、私有域名 | 按查询类型区分结果，合成地址不能作为远端解析成功的证据 |
| 受控查询分别返回匹配、不匹配、超时、过期证据 | 依次显示符合预期、与预期不符、检测失败、未验证 |
| 规则草稿尚未应用，或热重载回滚 | 预期路径来自生效配置，草稿单独标注 |

## P0-3　保存前解释分流冲突

**入口**　[DashboardView.tsx](src/components/DashboardView.tsx) 的规则编辑区、[configBuilder.ts](src/lib/configBuilder.ts) 的 `parseCustomRuleLines` 和内置 AI 规则、[useAppStore.ts](src/store/useAppStore.ts) 的 `applyCustomRules`。

- [x] 复用现有解析器做纯函数分析，保留原始行号和规则来源。按行解析时在过滤空行、注释前记录行号。比较自定义直连与代理列表，以及启用时的内置规则。保持现有优先级，不擅自重写或删除规则。
- [x] 确定重叠包括相同精确域名、后缀包含、同名进程和同地址族相交的 CIDR。后缀按域名标签边界匹配，进程名忽略大小写。关键词、跨维度或需要运行时解析才能判断的冲突只提示可能重叠。DNS 与连接路由分别说明，CIDR 不能直接推断域名的 DNS 路径。
- [x] 显示来源、行号、影响范围与优先规则，提供返回编辑和继续应用。全局直连、代理选择组指向直连等模式单独解释。不要把静态分析写成某条连接的实际命中结果。

**验收**　在 [routingRules.test.ts](src/__tests__/routingRules.test.ts) 补例。直连 `suffix:example.org` 与代理 `full:api.example.org` 提示前者覆盖，`badexample.org` 不冲突。覆盖进程大小写、IPv4/IPv6 包含与不相交、关闭内置规则、空行与注释定位。分析前后相同输入生成相同配置。

## P0-4　切换节点前提示可能中断的连接

**入口**　[NodesView.tsx](src/components/NodesView.tsx) 的鼠标和键盘入口、[useAppStore.ts](src/store/useAppStore.ts) 的 `selectOutbound`、[clashApi.ts](src/lib/clashApi.ts) 的 `fetchConnectionsSnapshot` 和 `switchClashOutbound`。

- [x] 当前选择组启用了 `interrupt_exist_connections`。先保留其行为。手动切换前读取新鲜连接快照，按 `chains` 判断是否经过目标选择组，以 `id` 去重，使用 `start` 估算存续时间。无法判定的连接单列。不能由存续时间断言某个 AI 任务正在运行。
- [x] 有可能受影响的连接时提示数量与最长时长，让用户选择「取消」或「仍然切换」。快照超时、返回空值或字段不完整时说明信息不足。已断开、明确无连接、重复选择当前节点不弹无意义提示。不得调用关闭全部连接接口。
- [x] 确认前不写 `selectedOutbound`，确认时复核目标仍存在且连接会话未变。合并重复点击。切换失败沿用回滚并同步界面。自动优选变化只记录观察结果，切勿让交互弹窗阻塞后台恢复、紧急断开或退出。

**验收**　通过 `createAppStore` 注入模拟依赖，覆盖取消时零次切换、确认一次仅一次请求、直连连接不计入、快照不可用、确认时节点已删除、切换失败与断开竞争。用本机测试流验证取消后原流持续，确认后按实际结果记录中断。不得宣称连接可以无损迁移。

## P1　质量测量、双栈检查与诊断报告

| 任务 | 实施与验收 |
| --- | --- |
| [x] 网络质量 | 复用 `measureNodeHttp204Delay`，保留原单次测速。另加手动短测，建议当前节点串行 5 次，单次上限 5 秒，可取消。显示样本数、成功率、成功样本延迟中位数、连续成功样本延迟差绝对值的均值。样本不足显示「数据不足」。HTTP 失败率不可标成丢包率，401 单独报鉴权失败。 |
| [x] 双栈与时钟 | 对受控 IPv4 和 IPv6 目标分开记录可达性、测试路径及限制。代理远端可达不能证明本机双栈可达。时钟可增加独立时间源交叉校验。来源缺失或分歧过大时显示未确定，禁止自动改系统时间。 |
| [x] 网络事件 | 复用 [useTelemetryStore.ts](src/store/useTelemetryStore.ts) 的纯内存模式，建议最多 100 条。分别记录主动断开、内核异常、重连、配置回滚、手动切换与自动优选变化。以实际结果计数，去重，标注观察起点。窗口销毁后无法覆盖的时段不宣称已监测。 |
| [x] 脱敏报告 | 用户主动预览和复制 JSON。按字段白名单组装版本、模式、时间、汇总指标、原因码和验证范围。排除 IP、域名、节点名、订阅地址、进程路径、令牌、原始配置、日志和异常文本。用植入的虚构敏感值断言导出无残留。 |

**统计测试样例**　五次依次为 `100、120、超时、80、110 ms`，成功率 80%，成功延迟中位数 105 ms，连续成功样本的平均绝对差 25 ms。取消、鉴权失败和切换节点后过期的样本不算网络失败。全部失败时不能显示 0 ms。

## 验证与交接

在仓库根目录使用 PowerShell 逐条执行，逐项记录退出码。现有 [routingRules.test.ts](src/__tests__/routingRules.test.ts) 的 `laynet-core check` 用例会生成 16 组临时配置并执行 `check -c`。内核文件缺失时该用例会直接返回，所以先检查文件。无需使用真实订阅或用户配置。

```powershell
Set-Location -LiteralPath 'D:\Code\LayNet'
$core = '.\src-tauri\binaries\laynet-core-x86_64-pc-windows-msvc.exe'
if (-not (Test-Path -LiteralPath $core -PathType Leaf)) { throw '随包内核缺失，无法验证配置' }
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

- [x] 确认定向测试确实命中内核检查用例，全部样本零错误。核对 [default.json](src-tauri/capabilities/default.json) 权限，沿用现有授权，避免无关扩权。
- [ ] Windows 实测覆盖系统代理、TUN、断开、托盘重建、快速切换、重载回滚。对比前后系统代理和本机设置，诊断不留下系统修改。检查深浅主题、键盘确认及小窗口可读性。
- [x] 回报修改文件、每项通过或未完成的证据、命令结果和未测场景。区分模拟测试、真实内核配置校验与真实网络实测。发现回归时先停用新增探测或提示，保留原分流和系统清理流程。
