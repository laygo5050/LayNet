# LayNet 安全加固与功能补齐方案

给负责实施的 AI：请在 LayNet 仓库按顺序完成下面 6 项（第 7 项可选）。先读根目录 [AGENTS.md](AGENTS.md) 和 [CLAUDE.md](CLAUDE.md)，其中的架构红线全部继续有效：节点解析、配置生成、Clash API 操作只能写在 `src/` 的 TypeScript 里，Rust 只做进程、文件、Win32 和托盘。

每一项单独提交，互不依赖的项不要混在一个提交里。不要推送。文末「本轮不做」里的内容不要顺手实现。

基线事实（2026-12-04 实测）：随包内核是 sing-box 1.14.4；对运行中的内核执行下面的命令返回 `200` 和 `Access-Control-Allow-Origin: *`，说明控制接口目前既无鉴权也不限来源。

```
curl.exe -s -i -m 3 --noproxy "*" -H "Origin: https://example.com" http://127.0.0.1:9090/version
```

## 1. P0　Clash API 加鉴权并收紧 CORS

**入口**　[configBuilder.ts](src/lib/configBuilder.ts) 的 `experimental.clash_api`；[clashApi.ts](src/lib/clashApi.ts) 的全部 `fetch` 和三路 WebSocket；[useAppStore.ts](src/store/useAppStore.ts) 的持久化字段与 `buildConfigPayload`；[core_manager.rs](src-tauri/src/core_manager.rs) 的 `parse_probe_endpoints` / `probe_clash_api_version`；[tray.rs](src-tauri/src/tray.rs) 的 `patch_clash_mode_headless`。

1. 生成一个每安装一次的随机 secret（`crypto.getRandomValues`，32 字节，十六进制），作为新的持久化字段保存，旧数据升级时补生成。写入配置的 `clash_api.secret`。
2. 前端所有 HTTP 请求带 `Authorization: Bearer <secret>`；WebSocket 无法带请求头，改用 `?token=<secret>` 查询参数。
3. Rust 从配置 JSON 里读出 secret（扩展 `ProbeEndpoints` 即可），就绪探测和托盘无窗口切模式都带上鉴权头。Rust 这两处是手拼的原始 HTTP 报文，拼入前校验 secret 只含十六进制字符。
4. 在 `clash_api` 里设置 `access_control_allow_origin`，只放行应用自身的来源。先在打包后的应用里读出真实的 `window.location.origin` 再填（Tauri v2 在 Windows 上通常是 `http://tauri.localhost`，开发模式是 `http://localhost:1420`），不要凭记忆写。

**必须避开的坑**

- secret 必须稳定，不能每次生成配置都换。代码里多处用配置 JSON 字符串相等来判断「配置是否变化」（`connectCore` 的重试循环、`updateNodeConfig`、`commitSubscriptionUpdates`、启动时的 `settleCachedCoreConfig`）。secret 一变，这些判断全部失效，托盘无窗口重连也会因缓存不匹配而失败。
- 加上 secret 后 `/version` 也要鉴权。Rust 的就绪探测如果不带头会一直拿到 401，表现为「连接超时」。
- 窗口从托盘重建并附着到运行中的内核时，如果前端 secret 与内核不一致（例如用户清过 WebView 数据），不能显示「已连接」却没有遥测。检测到 401 时用当前配置重载内核。
- `scripts/check-tray-network.cmd` 是用户未提交的自用脚本，不要修改；如果它访问 9090，在交付说明里提醒用户它需要带 token。

**验收**

| 操作 | 通过条件 |
| --- | --- |
| 连接后执行上面的基线命令 | 返回 401 |
| 同一命令加 `-H "Authorization: Bearer <secret>"` | 返回 200，响应里的 `Access-Control-Allow-Origin` 不是 `*` |
| 打包后的应用：连接、测速、切节点、切三档模式、连接表、日志面板 | 全部正常 |
| 关窗到托盘，从托盘切换分流模式，再打开窗口 | 模式已切换，界面与内核一致 |
| 关窗到托盘，从托盘断开再连接（无窗口重连） | 成功连接，托盘状态正确 |
| 重启应用并自动恢复连接 | secret 不变，连接成功 |

**说明**　secret 与节点密码一样明文存在用户目录里。它挡得住网页和其他用户的进程，挡不住同一用户下已经能读文件的恶意程序。不要在界面或文档里把它描述成更强的保护。

## 2. P0　启用 CSP

**入口**　[tauri.conf.json](src-tauri/tauri.conf.json) 的 `app.security.csp`，目前是 `null`。

节点名和订阅内容是不可信输入，CSP 用来兜底。从最严格的策略开始：`default-src 'self'`，`connect-src` 只加 Tauri IPC 所需来源和 `http://127.0.0.1:9090`、`ws://127.0.0.1:9090`。然后在开发模式和打包产物里各跑一遍，按控制台的 CSP 报错逐项放开，每放开一项在提交说明里写原因。先确认前端有没有加载外部字体、图片或脚本。开发模式的热更新如果需要额外放行，用 `devCsp` 单独配置，不要放宽正式策略。

**验收**　打包产物里三个页面、所有弹窗、Toast、深浅色切换均正常，控制台没有 CSP 报错；`script-src` 不含 `'unsafe-inline'` 和 `'unsafe-eval'`。

## 3. P1　开机自启且上次为 TUN 时，不要落到「已连接但没接管」

**入口**　[useAppStore.ts](src/store/useAppStore.ts) `initializeApp` 的冷启动恢复分支（约 1592 行）。

现状：开启 TUN 时会把 `sysProxy` 置为 false，把原值存进 `sysProxyBeforeTun`。开机自启走注册表 Run 项，进程没有管理员权限，这段代码只把 `tunMode` 改回 false 就去连接，结果是内核在跑、托盘显示已连接，但 TUN 和系统代理都没有接管。

修复：这个分支里同时把 `sysProxy` 恢复为 `sysProxyBeforeTun`，并提示用户「未取得管理员权限，已改用系统代理」。静默启动时窗口随后会被销毁，Toast 看不到，参考现有 `certPinNotice` 的做法，把提示保留到用户下次打开窗口。

**验收**　用可注入的依赖补一条自动测试：持久化状态为 `tunMode: true, sysProxy: false, sysProxyBeforeTun: true, lastConnected: true`，启动上下文为非管理员。断言传给 `applyLayNetCoreConfig` 的请求里 `tunMode` 为 false、`sysProxy` 为 true。再补 `sysProxyBeforeTun: false` 的情况，断言 `sysProxy` 保持 false。

## 4. P2　支持 VMess

**入口**　[types/proxy.ts](src/types/proxy.ts) 的 `ProxyProtocol`；[uriParser.ts](src/lib/uriParser.ts) 的 `SUPPORTED_SCHEMES`、`parseSingleShareUri`、`getNodeConnectionKey`；[clashSubscription.ts](src/lib/clashSubscription.ts) 的 `SHARE_SCHEME`、`convertProxy`；[configBuilder.ts](src/lib/configBuilder.ts) 的 `nodeToSingBoxOutbound`；[NodesView.tsx](src/components/NodesView.tsx) 的协议标签。

1. 分享链接：`vmess://` 后接 Base64 的 JSON（v2rayN 格式）。`port` 和 `aid` 可能是字符串也可能是数字，都要接受。
2. Clash YAML：`type: vmess`，字段 `uuid`、`alterId`、`cipher`、`tls`、`servername`、`network` 及 `ws-opts` / `grpc-opts` / `h2-opts` / `http-opts`。
3. 传输层复用现有的 `NodeTransportConfig` 和 `buildSingBoxTransport`。sing-box 不支持的传输（kcp、quic、xhttp）沿用现有做法：跳过并给出原因，不要降级成裸 TCP。
4. `getNodeConnectionKey` 要覆盖 VMess 的全部连接参数，否则订阅刷新后节点 ID 会漂移，用户选中的节点会丢。
5. 同步更新 `CLAUDE.md`、`AGENTS.md` 里的协议清单，以及「未识别到有效节点」那条 Toast 里的协议列表。

**验收**　补测试覆盖：TCP+TLS、WS+TLS（带 host 和 path）、gRPC、`aid` 为字符串、不支持的传输被跳过并带原因、同一节点刷新两次 ID 不变。每种生成一份样例配置，用随包内核 `check -c` 通过。

## 5. P2　订阅流量信息与过期刷新

**入口**　[lib.rs](src-tauri/src/lib.rs) 的 `fetch_raw_text`；[tauriBridge.ts](src/lib/tauriBridge.ts) 的 `fetchSubscriptionText`；[types/proxy.ts](src/types/proxy.ts) 的 `SubscriptionItem`；[NodesView.tsx](src/components/NodesView.tsx) 的订阅列表。

1. Rust 把响应头 `subscription-userinfo` 的原始字符串连同正文一起返回，不做任何解析。有重定向时取最后一次响应的头。不要依赖较新 curl 才有的输出格式，Windows 10 自带的 curl 版本较旧。
2. TypeScript 解析 `upload` / `download` / `total` / `expire`，存进 `SubscriptionItem`，在订阅列表显示已用流量、总量和到期日。响应头缺失时不显示，不报错。
3. 刷新时机：窗口打开期间，订阅距上次更新超过 12 小时则刷新一次。只能做到这一步，原因是关窗后 WebView 被销毁，前端定时器不存在，而 Rust 不允许解析节点。不要为此把解析逻辑搬进 Rust。

`fetchSubscriptionText` 是测试里可注入的依赖，改返回类型时同步更新 `AppStoreDependencies` 和现有测试。

**验收**　补测试：带完整头、缺字段、无头、`expire=0` 四种输入的解析结果；刷新后 `SubscriptionItem` 更新且节点 ID 不变。手工用一个真实订阅确认界面显示。

## 6. P2　TUN 模式可选 FakeIP

**入口**　[configBuilder.ts](src/lib/configBuilder.ts) 的 `dns.servers`、`dnsRules`、TUN 入站和 `experimental.cache_file`；[SettingsView.tsx](src/components/SettingsView.tsx)；[useAppStore.ts](src/store/useAppStore.ts) 新增持久化开关。

目的：TUN 下每个新的海外域名现在都要先经代理做一次 DoH 才能建连。FakeIP 立刻返回占位地址，由内核把域名直接交给节点解析。

做成设置页开关，默认关闭，仅在 TUN 开启时生效（系统代理模式下内核直接拿到域名，不需要它）。只对最终会走代理的域名返回 FakeIP；hosts、私有域名、强制直连、`geosite-cn` 这些规则保持返回真实地址，顺序排在 FakeIP 规则之前。

以下几点是我根据对 sing-box 的了解列出的，没有实测，请对照 1.14 文档确认后再写：

- FakeIP 常用网段 `198.18.0.0/15` 与当前 TUN 地址 `198.18.0.1/30` 重叠，需要改其中一个。
- IPv6 的 FakeIP 网段如果落在 `route_exclude_address` 的 `fc00::/7` 里，会被排除在 TUN 之外而失效。
- 路由末尾有 `action: resolve` 加 `geoip-cn` 的兜底。要确认 FakeIP 连接到达这里时解析出的是真实地址，否则未收录的国内域名会被误送去代理。
- `cache_file` 需要开启 FakeIP 持久化，否则内核重启后旧映射失效，已打开的程序会连到错误地址。

**验收**　两份样例配置（FakeIP 开、关）用 `check -c` 通过。下面几项需要管理员会话实测，做不了就在交付说明里写明「未验证」，不要写成通过：

| 操作 | 通过条件 |
| --- | --- |
| 开启后 `nslookup www.google.com` | 返回 FakeIP 网段内的地址，浏览器能正常打开 |
| 访问 `www.baidu.com` | 解析到真实地址，连接表显示直连 |
| 访问一个不在 geosite 里但 IP 在国内的域名 | 连接表显示直连 |
| 关闭开关 | 解析恢复真实地址，已打开的浏览器刷新后正常 |
| 切换三档模式、强制直连名单 | 行为与关闭 FakeIP 时一致 |

## 7. 可选　TUIC、AnyTLS、SOCKS5、HTTP

前 6 项全部完成并验证后再做。做法与第 4 项相同：类型、分享链接、Clash YAML、出站生成、连接特征键、测试、文档清单。每个协议单独提交。先用随包内核确认该出站类型在 1.14.4 里可用，再动手。

## 验证与交付

- 根目录：`pnpm tsc --noEmit`、`pnpm build`、`pnpm test`。
- `src-tauri` 目录：`cargo check`、`cargo test`。
- 用项目实际的配置生成器和不含真实凭证的测试节点，生成 TUN 关、TUN 开、TUN 开且 FakeIP 开三份样例，分别运行 `src-tauri/binaries/laynet-core-x86_64-pc-windows-msvc.exe check -c <路径>`，记录退出码。
- 新增了 Tauri 命令或改了调用方式时，核对 [capabilities/default.json](src-tauri/capabilities/default.json)。
- 交付说明按项列出：改了哪些文件、跑了哪些命令及结果、哪些验收项是自动测试覆盖的、哪些是手工验证的、哪些没能验证。没验证的不要写成已通过。

## 本轮不做

| 事项 | 原因 |
| --- | --- |
| `LayNetService` 提权服务 | 以 SYSTEM 身份启动内核的服务本身就是提权攻击面：便携版的内核放在用户可写目录里，管道权限和可执行文件路径校验做错一处就是本地提权漏洞。需要单独设计和评审 |
| 自动更新与代码签名 | 需要用户提供签名密钥和发布地址 |
| Kill switch | 与「异常退出必须复位系统代理」的现有红线相冲突，要用户先定产品行为 |
| 多策略组、按服务选节点 | 与三页极简界面的定位有关，要用户决定 |
| `dns-direct` 改 DoH | `CLAUDE.md` 和 `AGENTS.md` 把它固定为 UDP `223.5.5.5`，改动需要用户先改规范 |
| 订阅拉取去掉直连回退 | 未连接时本来就只能直连拉取，去掉回退换不来多少隐私，却会让节点全挂时无法更新订阅 |
| 测速改多次取样 | 单次探测是代码注释里写明的有意设计 |
| 日志级别改 `warn` | 日志面板依赖 `info` 级输出，收益也没有量过 |
| multiplex、ECH、TLS 分片、局域网共享、其他平台 | 不在这一轮范围内 |
