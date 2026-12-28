# LayNet 本机环境诊断实施与验收方案

**交接给开发 AI**　请在 `D:\code\LayNet` 先读 [AGENTS.md](AGENTS.md)、[CLAUDE.md](CLAUDE.md) 和本文。先运行基线，保留工作区已有改动。获准开发后按下列批次实现，每批先做反例测试，再接界面。交付时列出各轮结果、失败记录和未验证项。本文是讨论稿，所有开发项均待实施。

**建议范围**　按前面讨论的 B 版分两批交付。第一批解决系统代理目标、端口占用、域名解析配置差异与语言展示问题。第二批补时间、信任库和系统状态。复用现有页面，不新增常驻进程、历史库或独立诊断中心。原有网络探测、手动修复、备份和还原保留。

**完成标准**　用户离线也能手动读到本机摘要，知道哪项读不到、为何值得关注、证据来自哪里。新增诊断不联网、不改系统、不触发提权、不影响代理和断网保护。第三方项目只提供问题线索，不接入其加载器、插件或采集代码。没有依据把检查数量换算成账号风险或封禁概率。

## 1　已核对的代码入口与易错点

| 入口 | 现状和实施要求 |
|---|---|
| [EnvView.tsx](src/components/EnvView.tsx) 的 `runCheck`、`probeContextKey` | 页面挂载、连接上下文改变会触发原检查。连接时还会查询出口。新增采集用独立按钮，不追加到 `runCheck`、`useEffect`、一键修复或托盘启动流程。 |
| [env_fix.rs](src-tauri/src/env_fix.rs) 的 `read_windows_languages`、[envCheck.ts](src/lib/envCheck.ts) 的 `evaluateEnvConsistency` | 已取得语言列表，比较和页面展示只用首项。保留原顺序和备份语义。新增列表展示不用二次读注册表。 |
| [env_fix.rs](src-tauri/src/env_fix.rs) 的 `read_physical_ipv6` | 现有逻辑是物理网卡公网 IPv6 摘要。复用底层枚举经验，新增检查要包含不同类型的网卡，避免给旧路径增加工作量。 |
| [proxy.rs](src-tauri/src/proxy.rs) 的 `query_wininet_flags`、`get_system_proxy_state` | 已有读取标志的逻辑。后者在打开注册表失败时也可能返回关闭，诊断另行保留读取错误。严禁调用 `take_wininet_backup`，它会删除备份。 |
| [core_manager.rs](src-tauri/src/core_manager.rs) 的 `ensure_local_ports_free` | 启动预检会主动建立回环连接。诊断改用本地监听表快照，不能执行启动预检、清理孤儿或结束进程。 |
| [dnsDiagnostics.ts](src/lib/dnsDiagnostics.ts)、[configBuilder.ts](src/lib/configBuilder.ts) | 已有 Hosts 优先解析及规则说明。网卡 DNS、内核策略、某次请求实际使用的解析器分栏展示。保留 `dnsEvidenceStatus` 的证据要求。 |
| [tauriBridge.ts](src/lib/tauriBridge.ts)、[lib.rs](src-tauri/src/lib.rs) | 浏览器预览的基础环境有示例值。新增 Windows 诊断在预览版明确显示「仅桌面端可用」，不能拿示例值代替实测。 |
| [diagnosticReport.ts](src/lib/diagnosticReport.ts) | 现有脱敏报告为 `schemaVersion: 2`。本方案保留原结构，新快照只供本机查看。 |

## 2　用户流程与状态

在 [820 × 540 固定窗口](src-tauri/tauri.conf.json) 内保留「环境对齐」「连通与策略」「事件与报告」三个子页。语言列表放在「环境对齐」现有卡片内。其余功能放在「连通与策略」的防护摘要下方，默认折叠，使用原滚动容器。首行显示「本机诊断」、上次采样时间、「开始检查 / 重新检查」。展开只看现有结果。第二批的系统安全信息单独点选读取。

示例为模拟数据，点击任一行可展开依据和下一步建议。

```text
本机诊断   14:32:08    1 项需关注 · 1 项未确认    [重新检查]
系统代理     需关注    已启用系统代理，当前目标与 LayNet 不同
本地端口     已核对    两个监听端口均属当前内核
网卡与 DNS   已读取    2 个活动接口，实际解析路径未验证
Hosts        已读取    3 条自定义映射，未发现同名冲突
时间服务     未确认    无权读取上次同步时间
```

- **采集进度**用未检测、检测中、已完成、已失效。**逐项结论**用已读取、正常、需关注、已确认冲突、未确认。只有存在明确期望且证据一致，才显示正常。无权限、超时、数据截断、无法确定归属均给出具体原因。部分失败时保留其他项，不把空结果标绿。
- 只有同一时刻、同一生效配置的证据能参与比较。草稿、未确认出站、重载中的临时态只展示事实。页面不出总分。每行同时有文字和图标，键盘可展开，长文本能换行。
- 新检查提供「取消」和单组重试。取消、切换子页离开诊断、断开重连、切换节点或模式、配置版本变化、回滚、手动修复、窗口销毁均使旧轮次失效。自动刷新原有检查不能顺带重跑本机诊断。

## 3　第一批　配置与网络排障

| 待办 | 采集与展示 | 必须通过的反例 |
|---|---|---|
| A1　语言列表 | 展示完整首选语言顺序、主语言和显示语言，系统区域与代码页仍独立。首项决定原来的匹配规则，额外语言仅作信息。 | 英语第一、中文第二仍按英语比较。反序只改变主语言判断。空列表或无有效首项显示未知，不出现修改语言建议，`fix-all` 跳过该项。核对手动按钮和 `getApplicableManualFixes` 两处。 |
| A2　代理来源 | 分行显示当前用户 WinINet 手动代理、PAC 与自动检测标志、WinHTTP 默认配置、LayNet 进程及当前用户持久化的 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY` 状态。代理目标在本机归类为本程序端点、其他回环、其他目标、未设或未知。旁路列表只显示是否设置和条数。 | PAC 地址存在但未启用、进程环境滞后、分协议代理、含认证信息、企业代理共存均不能直接判故障。不获取或执行 PAC，不推断其他进程实际走向。只有运行态明确要求接管系统代理且核对有差异才提示。 |
| A3　端口归属 | 只检查 TCP 7890、9090。按地址族和绑定范围区分 IPv4 回环、通配地址及 IPv6。结合当前受管子进程身份核对。可在本机详情显示占用程序短名，查询失败仍能显示监听状态。 | 离线空闲正常。监听端口号不能识别程序。仅 IPv6 监听、通配绑定、PID 已退出或更换、权限不足都不能凭单次快照判定冲突。已确认冲突须有稳定的同一端点、非受管占用证据和明确的使用需求。 |
| A4　网卡与 DNS | 每个接口显示本次会话内编号、类型、启用状态、IPv4/IPv6 能力和 DNS 配置数量、顺序及地址类别。区分 LayTun、回环、物理、其他虚拟和未知。不输出本机地址或 MAC。配置的 DNS 地址以掩码及本次采样内的匿名编号展示，同一地址可跨接口比对。 | 多网卡、虚拟机、VPN、本地 DNS、不同接口的 DNS 不一致均可正常。禁止据此判定泄漏。枚举中网卡变化需有界重试，截断要标明。 |
| A5　Hosts | 只读 Windows 本机 Hosts，处理 UTF-8 BOM、CRLF、行内注释、多别名、大小写、行尾点、IPv4/IPv6。按规范化主机名和地址族去重，显示映射数、同名多地址组数和对应行号。 | 注释、同值重复、双栈和 localhost 不算冲突。同名多地址可合法，仅供核对。空文件、文件缺失、权限不足、超限、解码失败使用不同状态，不显示文件原文。 |

**A1 的可复现用例**　在美国出口的模拟数据下，将 `languages` 设为 `[]`。现有 `evaluateEnvConsistency` 返回 `languageMatch=false`，`getApplicableManualFixes` 在 `fix-lang` 和 `fix-all` 下都给出 `needLang=true`。这是模拟空输入的结果，尚未证明真实机器会返回空列表。建议将 [EnvCheckReport](src/types/proxy.ts) 的匹配状态改为 `boolean | null`，空数据用 `null`。同步调整 `EnvAlignCard`，区分未比较、未知和已确认不匹配。只有 `languageMatch === false` 才允许手动同步。测试中断言未知时两种模式均不会调用 `setSystemLanguages`，其余项目不受影响。

第一批不调整代理、DNS、Hosts、端口、网卡、证书或订阅。检测结果不会进入现有一键修复队列。所有故障提示先给出核对方法，避免自动接管其他软件的配置。

## 4　第二批　时间、证书与系统状态

| 待办 | 实施边界 | 验收关键点 |
|---|---|---|
| B1　Windows 时间 | 分开展示配置的同步类型、配置源摘要、当前来源类别、上次成功同步时间，以及已有 HTTP Date 偏差。仅查询本机。 | 域同步不要求手填 NTP。服务停止、字段无法识别、无权限均独立降级。保留现有手动校时入口，新增检查不启动服务或校时。 |
| B2　根证书信任库 | 只读当前用户和本机 ROOT 存储，显示各自可见计数。合计仅在本机去重后给出，不返回证书原文或指纹。 | 同一根在两个视图中出现只计一次。缺少可信、同版本对照时，公共根归属显示未核验。企业根存在不能证明 TLS 流量被拦截，不发起额外握手。 |
| B3　系统与远程会话 | 显示 Windows 版本、当前会话本地或远程。 | 区分允许远程桌面与当前确实处在远程会话。不能仅凭服务开启作判断。 |
| B4　可选安全状态 | 用户主动展开后再点击读取 Secure Boot、Defender、BitLocker 的只读摘要。每项标注来源和可见范围。 | 仅查到配置时只写配置值，无法确认实时状态则写未知。服务停止不能推出系统无防护。不可用时不提权、不更改策略。 |

不采集硬件唯一标识、键鼠活动、用户文件路径、证书私钥和应用内部数据。缺少证据时缩小结论，不通过注入第三方应用补齐信息。

## 5　实现顺序与接口约束

1. **先做无系统依赖的测试。** 建议新增 `src/lib/systemDiagnostics.ts` 和 `src/__tests__/systemDiagnostics.test.ts`。用固定样本、可控时钟、延迟返回的 Promise 覆盖各表反例。先写结论与原因码，再接 Windows 实现。不要把读取失败转换成空列表、零或关闭。
2. **再接只读采集。** 建议新增 `src-tauri/src/system_diagnostics.rs`。在 [lib.rs](src-tauri/src/lib.rs) 注册受限命令，在 [tauriBridge.ts](src/lib/tauriBridge.ts) 封装。前端只传固定分组枚举，拒绝任意路径、注册表键、命令、程序名、URL 和端口。Rust 负责只读系统调用、必要的解析和出端前脱敏，TypeScript 负责判断、展示与协调。原 `SystemEnvInfo` 不扩成大快照。
3. **每组独立返回。** 建议保留分组、采样时间、读取结果、固定原因码和类型化摘要。读取结果分为 `ok / partial / unavailable / unsupported`，具体原因可用 `access_denied / timeout / truncated / parse_error / source_missing`。IPC 解析失败时只影响本组。错误消息不得带系统返回原文。对文件和枚举设置上限，并测试恰好到达上限和超限两种输入。
4. **防止重入和旧结果回写。** 在 [EnvView.tsx](src/components/EnvView.tsx) 创建独立的 `createEnvProbeCoordinator()` 实例。建议抽出 `SystemDiagnosticsPanel.tsx`。整轮绑定序号及当前连接上下文，组重试再加组序号。成功、异常、超时和 `finally` 全部验证序号、组件存活及最新上下文。拒绝重复点击。任一来源变更导致比较条件不再成立时，清除相应结论。
5. **保证有界运行。** 阻塞系统调用用 `spawn_blocking`，不得长时间持有内核状态锁。建议同时最多两组，单组 3 秒，整轮 10 秒，实测后可调整。排队计时与执行计时分开。前端超时不代表后台线程已结束，后台仍须限制同组并发并释放句柄。确需本机查询工具时只用可信系统路径、固定参数、`CREATE_NO_WINDOW`，超时只回收本次创建的子进程。
6. **隔离存储与权限。** 新结果仅保留在当前页面内存中。不得写入 Zustand 持久化、系统环境备份、内核配置、事件流、错误日志、导出 JSON 或剪贴板。语言列表沿用现有备份机制，不额外复制。检查 [default.json](src-tauri/capabilities/default.json) 及 CSP，不开放通用文件、Shell 或外网权限。保持现有端口、LayTun、双路 DNS、私网直连、启动清理、退出恢复、断网保护、出口锁定和严格隐私行为。

### Windows 实现参考

- [网卡与 DNS 枚举](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses)和 [TCP 监听表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)要覆盖 IPv4 和 IPv6。监听表仅在 Rust 内过滤指定端点。复用 [Cargo.toml](src-tauri/Cargo.toml) 已有的 IpHelper、Ndis、WinSock 能力，按实际编译需要补充最少的 Windows 特性。
- [当前用户连接代理](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpgetieproxyconfigforcurrentuser)和 [WinHTTP 默认配置](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpgetdefaultproxyconfiguration)的作用范围不同，两个结果都不能代表所有应用的最终出站。
- 参考 [Windows 证书存储位置](https://learn.microsoft.com/en-us/windows/win32/seccrypto/system-store-locations)处理逻辑存储重叠。参考 [Windows 时间服务查询](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/Windows-Time-Service-Tools-and-Settings)区分配置、来源与运行状态。若解析工具输出，覆盖简体中文和英文，未知格式返回未确认。

## 6　实现后必须反复验证

以下都是**待验收**，不能用第 7 节的旧代码测试代替。

| 轮次 | 操作 | 通过标准 |
|---|---|---|
| ① 功能与反例 | 对 A1 至 B4 逐项构造正常、特殊但合法、缺数据、访问拒绝、部分成功样本。对每个判定冲突的分支构造一个相近但应为未知的反例。 | 逐项断言结论、原因、来源和按钮状态。合法配置不标危险，失败不报正常。 |
| ② 时序与资源 | 人工控制完成顺序，覆盖 A→B→A、同组先超时后重试、旧请求最后失败、连点、取消、卸载和托盘重建。每种顺序至少三次，加入连续 20 次刷新压力用例。 | 旧结果无法覆盖新值或关闭新加载状态。无累积定时器、句柄、子进程或后台重试。中途失败能继续查看成功分组。 |
| ③ 只读与隐私 | 用测试替身记录新增命令、出站调用、注册表和文件写入。注入虚构用户名、路径、地址、带凭据代理、PAC URL、证书名和异常文本。检查 IPC、UI、日志、持久化、报告、复制内容。 | 新操作不发网络请求，不改配置，不出现凭据或明文敏感数据。与现有页面自动探测分开计数。未点击时扩展采集调用次数为零。 |
| ④ Windows 实机 | 在隔离测试环境对照系统设置。普通权限、已提权、离线、系统代理、TUN、严格隐私、断网保护拦截、托盘重建分别核对。检查 820 × 540、100% 和 150% 缩放、深浅色、键盘及长文本。 | 逐项记下实际值类别与界面结论。无黑框、无新增 UAC、无截断重叠，故障时能退出和重试。无条件的环境标明未测。不要为验证改用户真实代理、Hosts、证书、安全设置或订阅。 |
| ⑤ 回归与复查 | 串行跑下面的检查。改动后重跑对应专项、全量和相关实机场景。对照改动前失败指纹。 | 不引入新的失败。偶发失败单列并复现，不能靠删用例、跳过断言或只保留通过轮次交付。未复现根因写明未知。 |

### 可复制的 PowerShell 命令

在仓库根目录执行。测试前检查项目版本和随包文件，避免二进制缺失时某些旧用例直接返回。前端定向和全量测试各跑三轮，保留每轮退出码。当前基线也能执行此段，新增测试文件在实现后必须存在并实际被执行。

```powershell
Set-Location -LiteralPath 'D:\code\LayNet'
git status --short
git rev-parse --short=12 HEAD
$core = '.\src-tauri\binaries\laynet-core-x86_64-pc-windows-msvc.exe'
if (-not (Test-Path -LiteralPath $core -PathType Leaf)) { throw '缺少随包内核' }
if (-not (Test-Path -LiteralPath '.\src-tauri\binaries\wintun.dll' -PathType Leaf)) { throw '缺少 wintun.dll' }
& $core version
if ($LASTEXITCODE -ne 0) { throw '内核版本读取失败' }
$checks = [ordered]@{}
$focused = @('src/__tests__/envCheck.test.ts', 'src/__tests__/dnsDiagnostics.test.ts', 'src/__tests__/p1Diagnostics.test.ts')
$newTest = 'src/__tests__/systemDiagnostics.test.ts'
if (Test-Path -LiteralPath $newTest) { $focused += $newTest } else { Write-Warning '仅验证旧基线，缺少新增诊断用例' }
foreach ($i in 1..3) {
  node --import ./scripts/ts-loader.mjs --test --test-concurrency=1 @focused
  $checks["诊断 $i"] = $LASTEXITCODE
}
foreach ($i in 1..3) {
  pnpm test
  $checks["全量 $i"] = $LASTEXITCODE
}
node --import ./scripts/ts-loader.mjs --test --test-name-pattern="laynet-core check" src/__tests__/routingRules.test.ts
$checks['内核样本'] = $LASTEXITCODE
pnpm tsc --noEmit
$checks['类型'] = $LASTEXITCODE
pnpm build
$checks['构建'] = $LASTEXITCODE
Push-Location -LiteralPath '.\src-tauri'
try {
  cargo check
  $checks['Rust 编译'] = $LASTEXITCODE
  cargo test --lib
  $checks['Rust 测试'] = $LASTEXITCODE
} finally { Pop-Location }
git diff --check
$checks['工作区格式'] = $LASTEXITCODE
git diff --cached --check
$checks['暂存区格式'] = $LASTEXITCODE
git status --short
$checks
if ($checks.Values -ne 0) { throw '存在失败轮次，请保留输出并核对原因' }
```

定向内核测试见 [routingRules.test.ts](src/__tests__/routingRules.test.ts)，其中主用例会生成 16 份配置并逐份调用随包内核 `check -c`。确认 TAP 或控制台中实际运行了对应测试。另查未跟踪文件、权限清单和新增测试名称。若新模块缺失、测试被过滤、实机项未完成，不能宣称整体验收通过。

## 7　编写方案时的验证记录

基于 `ef523f0154cb`、LayNet 0.1.3、Windows、Node 24.16.0、pnpm 11.7.0、随包 sing-box 1.15.0-alpha.17。以下仅验证已有代码，未开发新功能。

| 检查 | 结果 |
|---|---|
| 环境、DNS、报告专项 | [envCheck](src/__tests__/envCheck.test.ts)、[dnsDiagnostics](src/__tests__/dnsDiagnostics.test.ts)、[p1Diagnostics](src/__tests__/p1Diagnostics.test.ts) 串行三轮，每轮 24/24 通过。 |
| 全量 `pnpm test` | 第一轮两项失败，当时还有编译任务。第二轮 163/163 通过。第三轮 162/163，严格隐私用例再次失败。不能据此认定负载是原因。 |
| 失败项交叉复测 | 将长连接和两个严格隐私回环用例串行运行三轮，分别通过 3/3、2/3、3/3。中间一轮为相同的连接重置。仅运行该严格隐私用例并附带本地错误观察时三轮通过。根因未定。 |
| 构建与内核 | `pnpm tsc --noEmit`、`pnpm build`、`cargo check`、`cargo test --lib` 79/79 均通过。两项内核定向检查通过，包含 16 组配置。已检查 main 窗口现有 9 项权限。 |
| 额外模拟 | 使用现有函数验证单语言、五语言、反序和空列表。空列表当前得到不匹配，需按 A1 修正。独立协调器模拟 A→B→A 和失效共 100 次通过，尚未覆盖未来 UI。 |
| 交接命令复跑 | 按第 6 节的 PowerShell 代码再跑一遍。第 4、5、6 轮专项均为 24/24，全量均为 163/163，没有跳过。内核、类型、构建、Rust 编译、79 项 Rust 测试和 Git 格式检查再次通过。前 3 轮出现的偶发失败仍需保留记录。 |

**已有失败指纹**　[outboundSwitch.test.ts 第 649 行](src/__tests__/outboundSwitch.test.ts#L649) 在等待 200 ms 后断言 `receivedBytes > 0` 失败。[strictPrivacy.test.ts 第 173 行](src/__tests__/strictPrivacy.test.ts#L173) 的受保护域名回环用例报 `read ECONNRESET`。两者都发生在本次方案落地之前。不能据此断言真实连接泄漏，也不能自动豁免同名失败。若再次出现，先对照基线、具体阶段、子进程退出状态和错误码，单独记录。

```powershell
node --import ./scripts/ts-loader.mjs --test --test-concurrency=1 --test-name-pattern="laynet-core proxy selector keeps|core keeps protected hosts|core allows only identified" src/__tests__/outboundSwitch.test.ts src/__tests__/strictPrivacy.test.ts
```

**交付格式**　按 A1 至 B4 列出完成情况、改动文件、对应测试与每轮结果。附上已脱敏的实机核验记录、未测条件、未解决失败和回退方法。回退应能单独移除新增面板及只读命令，无需重写用户配置或恢复系统状态。
