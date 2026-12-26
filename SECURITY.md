# CMFA 安全加固（2026-12-25）

代码：`D:\CMFA_build`（CMFA 2.11.37，基于 mihomo）。

## 1. 恶意订阅可控制本地 External Controller 的认证与 CORS（用户报告）

`core/src/main/golang/native/config/process.go`：

- 旧 `patchExternalController()` 只清 `ExternalController` 和 `ExternalControllerTLS`，然后才 `patchOverride`。
  订阅 YAML 里仍可带 `secret`、`external-controller-cors`（默认还是 `allow-origins:["*"]` +
  `allow-private-network:true`）、`external-controller-unix`、`external-controller-pipe`、
  `external-controller-routing-mark`、`external-doh-server`。
- 本地 override 只填 `external-controller: 127.0.0.1:9090` 时，Sub 里自带的 secret / 宽松 CORS 继续生效。
  恶意网页只要知道 secret，就能从跨源请求拿到内核管理 API。

修复：

- `patchExternalController()` 把上述控制器端点 / 路由字段一并清零，包括 `Secret` 与 CORS。
  **`external-doh-server` 是单独清零的**：mihomo docs/config.yaml 明写“该URL不会验证secret”，
  `hub/route/server.go:155-157` 也把 DoH 路由挂在 secret 鉴权 group 之外。
  它的安全性和 Secret 无关，不能只靠清 Secret。
  另外 `startUnix()` / `startPipe()` 构造 router 时传的 secret 也是空字符串（即这两条路完全不做鉴权），
  所以 `external-controller-unix` / `external-controller-pipe` 必须一起清。
  `patchOverride` 末尾又强制 `ExternalDohServer = ""` 一次（UI 的 override 本来就没有这个字段）。
- 注意 **go-chi/cors 对空的 `AllowedOrigins` 是“允许所有”**（源码 `if len(options.AllowedOrigins) == 0 { c.allowedOriginsAll = true }`），
  所以不能清成空切片。默认写成 `["http://cors-disabled.invalid"]`（不可达的保留域），
  `patchOverride` 之后若 `AllowOrigins` 仍为空也归一化成这个 deny-all 值。
  本地 override 显式写入的 secret / CORS 仍可生效。

## 2. activity-alias 绕过签名级权限（前次加固引入的旁路）

- `ExternalControlActivity` 设置了 `android:permission="${applicationId}.permission.RECEIVE_BROADCASTS"`，
  但为订阅深链加的 `<activity-alias android:name=".ImportAlias" ... targetActivity=".ExternalControlActivity">`
  **没有** `android:permission`。
- Android 文档：alias 的 `android:permission` 会取代目标 Activity 的权限；不设置则通过 alias 激活目标不需要权限。
  因此任意 App 只要显式 `startActivity` 指向 `ImportAlias` 并塞
  `ACTION_STOP_CLASH` / `ACTION_START_CLASH` / `ACTION_TOGGLE_CLASH`，就能绕过上一轮加的权限。
- 修复：删掉 `ImportAlias`；新增一个独立的无权限 `ImportActivity`（只实现 `ACTION_VIEW` 的订阅深链参数解析），
  `ExternalControlActivity` 继续只对有签名权限的调用方暴露 START/STOP/TOGGLE。
  构建产物 manifest 已确认：无 `ImportAlias`；`ImportActivity` exported 且无 permission；`ExternalControlActivity` 仍有 permission。

## 3. 更正：RestartReceiver 不是漏洞（已撤回误报）

- `BOOT_COMPLETED` 是 Android protected broadcast；普通第三方 App 不能在发送端伪造，
  显式指定组件也不能绕过。之前说“可以显式发 BOOT_COMPLETED 触发 RestartReceiver”是错的。
- 因此撤回给 `RestartReceiver` 添加的 `${applicationId}.permission.RECEIVE_BROADCASTS`（已还原 manifest）。

## 继续审查的结果（未发现需改的项）

合并后 manifest 里 exported 的还有：`MainActivity`（launcher，intent 里不带敏感 extra）、
`TileService`（`BIND_QUICK_SETTINGS_TILE`）、`FilesProvider`（`MANAGE_DOCUMENTS`，系统文件管理器专用）、
`ProfileReceiver`（已有签名级 RECEIVE_BROADCASTS permission）、`DialerReceiver`（只 startActivity 打开 MainActivity，
无敏感操作）、androidx profileinstaller 的 `ProfileInstallReceiver`（`android.permission.DUMP` 保护）。
`StatusProvider` / `PreferenceProvider` 都是 exported=false。

## 改动文件

- `core/src/main/golang/native/config/process.go`
- `app/src/main/AndroidManifest.xml`
- 新增 `app/src/main/java/com/github/kr328/clash/ImportActivity.kt`


## 豆包复核后追加（2026-12-25 18:xx）

### 已修：订阅控制 UI 下载源 / 目标目录

`patchGeneral()` 现在先清空 `ExternalUI`、`ExternalUIURL`、`ExternalUIName`（订阅不得控制目录/下载 URL/名称）；
只有在本地 override 打开了 controller 时才把 `ExternalUI` 设为 `profileDir + "/ui"`，
URL/name 保持空（不再从订阅自动下载 UI）。原因：`updateUpdater()` 会在 ApplyConfig 时调用
`AutoDownloadUI()`；恶意配置原本可用 `external-ui` 指定路径 + `external-ui-url` 指定 zip，触发下载/解压/清理任意目录。

### 已修：Geo 数据库下载 sizeLimit=0

`component/updater/update_geo.go` 的 `UpdateMMDB` / `UpdateASN` / `UpdateGeoIp` / `UpdateGeoSite`
原来 `NewHTTPVehicle(..., 0)`（0=不限制，`io.ReadAll` 读满整个响应）。
新增 `maxGeoDatabaseSize = 64 << 20`，四个下载都改为 64 MiB 上限（防大响应 OOM；仍保留原有解析/哈希校验）。

### 不采纳：HTTP Provider path 任意写（豆包这条不成立）

豆包只看 mihomo 的 `constant/path.go`：`features.CMFA` 时 `IsSafePath()` 直接返回 true，这确实是真的。
但 CMFA 在进 mihomo 解析前已有 `process.go` → `patchProviders()`（processors 的倒数第二步）：
它遍历 `proxy-providers` 和 `rule-providers` 的每个 map，把 `path` 用 `common.ResolveAsRoot(path)` 规范化
（去掉开头 `/`、去掉空段、`..` 逐段 pop、**永不逃出根**），再强制拼成
`profileDir + "/providers/" + path`；`url` 无 path 时用 hash 作文件名。
实测语义：`../../../../data/...` → `profileDir/providers/data/...`，不是 `/data/...`；`/data/data/...` → `profileDir/providers/data/data/...`。
所以该调用链在 CMFA 这版不闭合：`IsSafePath` 的宽松判断作用在已经被重写、限定在 profile/providers 下的路径上。
（若要更硬也可让 `IsSafePath` 只放行 `profileDir`，但当前没有证据表明 path 能逃出该前缀。）



## 豆包复核 2：订阅可创建代理入站端口（成立，已修）

`patchListeners()` 确实只丢掉 `tproxy` / `redir` / `tun` 三种，其他类型（socks / http / mixed /
shadowsocks / vmess / vless / trojan / hysteria2 / tuic / anytls 等）仍会经
`listener.ParseListener()` → `PatchInboundListeners()` 真正 `Listen()`；
`BaseOption.Listen` 留空时 `NewBase` 默认 **0.0.0.0**，而且这条路径不受 `allow-lan` 的
`genAddr()` 限制（`allow-lan` 只限制内置的 port/socks-port/mixed-port 等旧入口）。

进一步查了同类的其它入口，订阅还能通过 `port` / `socks-port` / `redir-port` / `tproxy-port` /
`mixed-port` + `allow-lan` / `bind-address`，以及 `tunnels`、`tuic-server`、`ss-config`、
`vmess-config`、`dns.listen` 打开本地/局域网 socket。

修复（`core/src/main/golang/native/config/process.go`）：

- 新增 `patchSubscriptionInbound()`，排在 `patchOverride` 之前：清零订阅的五个 proxy 端口、
  强制 `allow-lan=false`，把 `bind-address` / `authentication` / `skip-auth-prefixes` /
  `lan-allowed-ips` 等恢复到 `DefaultRawConfig()` 的安全默认，清空 `shadow-socks` / `vmess-config` /
  `tuic-server` / `listeners` / `tunnels` / `dns.listen`。
  之后的本地 override 仍可显式设置 port、mixed-port、allow-lan、bind-address、authentication、dns.listen。
- `patchListeners()` 改为无条件清空 `cfg.Listeners`（CMFA 的本地 override UI 本来也没有 listeners 字段）。
- 注意 `lan-allowed-ips` 不能清成 nil：`IsRemoteAddrDisAllowed()` 对空列表返回 false 会拒绝所有连接；
  已按 `DefaultRawConfig()` 的 `0.0.0.0/0` + `::/0` 恢复默认。


## 豆包复核 3：订阅注入自定义根 CA（成立，已修）

- 订阅 YAML 的 `tls.custom-certifactes` → `RawConfig.TLS.CustomTrustCert []string`。
  `hub/executor/executor.go` 的 `ApplyConfig()` 先 `ca.ResetCertificate()`，随后对每个字符串调用
  `ca.AddCertificate(c)`；`ca.AddCertificate()` 直接 `AppendCertsFromPEM` / `AddCert` 到进程全局
  `globalCertPool`，而 `ca.GetTLSConfig()` 用它作为 `RootCAs`（mihomo 自己发起的出站 TLS，如代理握手、DoH 等；
  不是 Android 系统级信任库）。
- 这等于订阅可扩大内核的 TLS 信任锚。已修：`patchGeneral()` **无条件**清空 `cfg.TLS.CustomTrustCert = nil`
  （放在 patchOverride 之后，本地 UI 也无此字段）。

## 豆包复核 4：订阅控制 NTP 上游（成立，已修）

- 订阅 YAML `ntp.enable` / `ntp.server` / `ntp.port` / `ntp.interval` / `ntp.dialer-proxy` /
  `ntp.write-to-system` 全部可从 `RawConfig.NTP` 设置，CMFA `process.go` 原先没有清。
  `updateNTP(c)` → `ntp.ReCreateNTPService(...)`；当 `dialerProxy==""` 时用 `dialer.NewDialer()`
  （直连 dialer，**绕过 tunnel/rules**，默认行为），`ntp.Exchange` 的 `ClockOffset` 会被
  `mihomoNtp.SetOffset(offset)`，而 `ca.GetTLSConfig` 用 `ntp.Now` 作为 TLS 证书验证时间。
  即恶意订阅可以指定 NTP 服务器、偏移内核时钟并让 NTP 请求直连泄漏 IP。
- 修复：`patchGeneral()`（override 之后）把 `cfg.NTP` 重置为 `config.DefaultRawConfig().NTP`
  （默认 `enable=false`，`write-to-system=false`）；CMFA 的结构化 override 没有 NTP 字段。

## 豆包复核 5：DNS 上游 / hosts / Provider filter ReDoS

- **DNS 上游、hosts 不按漏洞处理，未改。** 这是 Clash 配置文件的核心功能（`dns.nameserver`、`hosts`、规则/代理选择）；
  恶意订阅本来就可以设置 rules/proxies 决定流量走向，清掉 DNS 上游与 hosts 会破坏 fake-ip、分流、去广告等正常功能。
  前面已清 `dns.listen`（监听入口）；这几项属于“用户选择信任订阅”的产品边界，不是同类越权漏洞。
- **Provider `filter` 正则 ReDoS：成立，已缓解。** mihomo 用 `regexp2`（回溯引擎）编译订阅可控的
  `filter`/`exclude-filter` 等，`regexp2.DefaultMatchTimeout` 默认是 `math.MaxInt64`（无限）。
  实测 `^(a+)+$` + `"a"*40+"!"`：只设 200ms 超时时 301ms 返回 `match timeout`；把默认设 1s 后 1.1s 超时返回。
  修复：CMFA 的 Go 入口 `coreInit()`（`core/src/main/golang/native/main.go`）在加载任何配置前设置
  `regexp2.DefaultMatchTimeout = time.Second`；此后编译的 provider filter、group filter、rule regex 等
  匹配最多约 1s，超时作为“不匹配”处理，不再无限占 CPU。

## 豆包复核 6：健康检查负数 interval / Provider 无界下载（两条都成立，已修）

1. **健康检查负 interval → panic 成立。**
   `adapter/provider/parser.go` 把 `healthCheckSchema.Interval`（`int`，订阅可控）转成 `uint` 再乘 `time.Second`；
   -1 经 `uint` → 巨型无符号数 → 再转 `time.Duration` 变负，`HealthCheck.process()` 的
   `time.NewTicker(hc.interval)` 会 panic。`outboundgroup` 的 `group.interval` 也有同样的 uint 路径。
   已在 `adapter/provider/healthcheck.go` 增加 `healthCheckInterval(seconds uint) time.Duration`：
   `seconds > (MaxInt64 / time.Second)` 时返回 0（=关闭自动健康检查），`NewHealthCheck` 和
   `registerHealthCheckTask` 都改走该转换，负/溢出值不再能构造负 Duration 或触发 ticker panic。
2. **Proxy / Rule Provider 无界下载成立。**
   `proxyProviderSchema.SizeLimit` 和 `ruleProviderSchema.SizeLimit` 默认 0 → `HTTPVehicle.Read` 的
   `h.sizeLimit > 0` 分支不生效 → `io.ReadAll(resp.Body)` 无上限。
   已在 `component/resource/vehicle.go` 的 `NewHTTPVehicle()` 统一加默认/上限：
   `maxHTTPVehicleSizeLimit = 64 << 20`，`sizeLimit <= 0` 或 `> 64 MiB` 都强制为 64 MiB；
   proxy-provider / rule-provider / Geo 四条路径都经过这一构造器（Geo 自己的 64 MiB 常量也保留）。

## 豆包复核 7：Provider URL SSRF / CMFA openUrl（部分成立）

- `FetchAndValid()` → `forEachProviders()` → `fetch(url, ps)` → `openUrl()` →
  `clashHttp.HttpRequest()`，对 `proxy-providers` / `rule-providers` 的 `url` 没有私网/回环/链路本地地址校验，
  http.Client 也按默认跟随重定向。**代码事实成立**，但按客户端代理的威胁模型我**未把它当成要修的越权漏洞**：
  订阅本来就是一份“出站程序”（可定义 proxy server、rules、health-check url 等任意地址）；这里最多是盲 SSRF
  （响应写入本地 provider 文件，不回传给订阅方），Android 没有 169.254.169.254 的云元数据服务；
  严限制还会破坏局域网自建 provider 与 fake-ip（198.18.0.0/15）解析。
- **顺带发现上一轮 64 MiB 的覆盖有漏**：`FetchAndValid` 预拉取 provider 走 CMFA 自己的
  `fetch()→openUrl()→writeFile()`，用的是原始 `http.Client` + `io.Copy`，不是 `resource.HTTPVehicle`，
  因此没有 size 限制（只有 60s context）。已在 `core/src/main/golang/native/config/fetch.go` 的 `writeFile()`
  加 `maxRemoteFileSize = 64 << 20`：`io.LimitReader(reader, limit+1)`，超出返回 error 并删除文件。
  同时覆盖订阅 provider 预拉取和 profile 自身下载。

## 豆包复核 8：撤回上一条判断，Provider URL SSRF 成立并已修

前一条我只按“盲 SSRF、功能如此”放过；豆包指出 http.Client 默认跟随重定向后，这条应变更为成立：
`component/http/http.go` 的 `HttpRequest()` 没有设置 `CheckRedirect`，http.Client 默认跟随最多 10 次 302；
攻击者可用公网 provider URL 重定向到 `127.0.0.1:*` / 10/8 / 172.16/12 / 192.168/16 / ::1 / ULA / link-local。

修复（`core/src/foss/golang/clash/component/http/http.go`）：

- 新增 `checkRemoteURL(ctx, *url.URL)`：host 为 ip literal 或解析后的 IP 命中
  loopback / private / link-local / multicast / unspecified / 100.64.0.0/10 (CGNAT) 时拒；
  127.0.0.1、10.0.0.1、[::1]、169.254.169.254、192.168.1.1、localhost、100.64.0.1 7 个样例全部拦截（临时 Go test 通过）。
  不拦 198.18.0.0/15（mihomo fake-ip 使用），DNS 解析失败则照常让 Dial 去报错。
- `HttpRequest()` 在请求前 check 初始 URL，并设置 `CheckRedirect` 对每一个重定向 URL 再 check，10 次限制保留。
  由于 `HTTPVehicle.Read` 和 CMFA `openUrl()` 都走 `HttpRequest`，provider 的预拉取和内核加载都覆盖。
- 副作用/已知：本地用户手动输入的内网订阅源（如 192.168.x 的订阅）也会被拦截，需要的话要做显式白名单。

## 豆包复核 9：DNS rebinding（成立，已补 Dial 层 pin）

上一版只在请求前/CheckRedirect 里用 `net.DefaultResolver.LookupNetIP` 检查，随后 `DialContext` 仍把**原 hostname**交给
`inner.HandleTcp()` / `dialer.DialContext()` 再解析一次 → 校验与实际连接可看到不同 IP，存在 DNS rebinding TOCTOU。
确认路径：`component/http/http.go` 的 DialContext 先 `inner.HandleTcp(inner.GetTunnel(), address, ...)`（内部再走 mihomo tunnel 解析），与 check 的解析是两次。

修复：新增 `pinnedDialAddress(ctx, address)`，在**真正 DialContext 时**做一次解析 + 私有段检查，返回已校验的 IP 字面量
（多地址时优先 IPv4），随后只把该 IP:port 传给 `inner.HandleTcp` 或 `dialer.DialContext`（IP 字面量不会再被解析）；
`opt.dialer` 分支也传 pinned IP。这样即使第一次校验得到公网 IP、第二次解析变内网，也会在 dial 时被拒或直连已校验的 IP。
临时 unit test 通过（127.0.0.1/[::1]/localhost/10.0.0.1 拦截、公网 IP 原样返回）。重新构建最终成功（17s 增量）。

副作用：走 inner 时隧道看到的是 pinned IP 而不是 hostname，DOMAIN 类规则可能不再匹配该次 provider 下载（IP 规则仍可匹配）；
为安全接受的代价，有需要后续可再做域名到 IP 的映射传递。

## 豆包复核 10：Group 手动测速并发、DoH 响应/错误

- **Group 手动测速无并发上限：成立，已修。** `adapter/outboundgroup/groupbase.go` 的 `URLTest()` 对组内每个 proxy
  各起一个 goroutine（`wg.Add(1); go ...`），没有 limit；已有的自动健康检查 `HealthCheck.check()` 是
  `errgroup.SetLimit(10)`。已把 `URLTest()` 改成同样的 `errgroup.Group + SetLimit(10)`。
- **DoH 响应无大小限制：成立（在 upstream DoH 客户端 `dns/doh.go`，不是在服务端 handler）。** 原
  `body, err := io.ReadAll(httpResp.Body)` 无上限；现改为 `io.LimitReader(..., 65535+1)`，>65535 直接报错。
  （服务端 `hub/route/doh.go` 用 `RelayDnsPacket`，它内部 `Truncate(SafeDnsPacketSize=2048)`，本来就有限。）
- **DoH 错误回显完整响应：成立，已删。** `dns/doh.go` 的 `resp.Unpack(body)` 失败原错误格式
  `"unpacking response from %s: body is %s: %w"` 会把整个 body 放进 error；现在只保留 URL + 解析错误。

## 已安装到手机（19:17）

- `adb install -r` `app/build/outputs/apk/alpha/release/cmfa-2.11.37-alpha-arm64-v8a-release.apk` → Success
- 包名 `com.github.metacubex.clash.alpha`，versionName 2.11.37.Alpha，versionCode 211037，签名 `CN=CMFA Personal Build, O=LQ, C=CN`。
- 启动 MainActivity 成功，无 FATAL/panic。
- 用 adb shell（uid 2000，无签名权限）尝试显式 `am start ... ExternalControlActivity -a ...STOP_CLASH`：
  `SecurityException: Permission Denial ... requires com.github.metacubex.clash.alpha.permission.RECEIVE_BROADCASTS`。
  豆包提到的公开上游版“无组件级权限可被跨 App 启停”在本次安装的版本里已不成立（同时还移除了 ImportAlias 旁路）。

## 豆包复核 11：订阅 log-level: debug 开启 pprof 路由（成立，已修）

- `hub/hub.go` 的 `applyRoute()` 原先把 `IsDebug` 设为 `cfg.General.LogLevel == log.DEBUG`；CMFA 的 `patchGeneral()` 没有清 log-level。
  `hub/route/server.go` 的 `router()` 把 `/debug`（pprof heap/goroutine/profile/trace/cmdline 等）挂在 secret 鉴权 group 之外。
  触发前提是 controller 有监听（现在只有本地 override 能开，订阅单独不能开），但一旦用户开了控制端口 + 订阅设 debug 就会暴露。
- 修复：`hub/hub.go` 的 `IsDebug` 改为 `cfg.General.LogLevel == log.DEBUG && !features.CMFA`，
  CMFA 构建**永远不挂 `/debug` 路由**（log-level 仍可用于常规日志）。

## 豆包复核 12：FilesProvider 文档树授权越界（成立，已修）

- `service/.../FilesProvider.kt` 原 `isChildDocument(parentDocumentId, documentId)` 直接
  `return documentId.startsWith(parentDocumentId)`。Android 的 DocumentsProvider 把树 URI 的
  “是否在授权子树内”检查交给 provider 的 `isChildDocument()`；裸前缀比较会让同级前缀目录
  （如 parent=`…/dir`、child=`…/dir-secret`）被当成子树，也可被未规范化路径绕过。
- 修复：两边先 `Paths.resolve(...).toString()` 规范化；根 `/` 特殊处理；其余要求
  `child == parent || child.startsWith("$parent/")`（必须有路径分隔符边界），解析异常返回 false。
  需要用户先通过 SAF 授予过某个子树 URI 才会走到 enforceTree，但修正仍必要。

## 豆包复核 13：Provider URL content:// / external-doh-server

- **订阅 Provider URL 用 content:// 借 CMFA 身份访问 ContentProvider：成立，已修。**
  `FetchAndValid()` 的 provider 预拉取对 `url` 只 `U.Parse` 不验 scheme；`fetch()` 的 switch 支持
  `case "content"` → `openContent(url)` → `app.OpenContent` → Java `ContentResolver.openInputStream`，以 CMFA 的 uid 身份打开；
  恶意订阅因此可让 CMFA 读它有权读的 ContentProvider URI（盲读，结果写到 provider 文件）。
  已修 `core/src/main/golang/native/config/fetch.go`：provider 预拉取时只接受 http/https scheme，其它（含 content）直接跳过；
  用户自己从文件选择器选的 profile source 仍保留 content:// 支持（`EnforceFieldValid` 的 content 允许未改）。
- **external-doh-server：当前不存在该缺口（此前已清）。**
  `process.go` 的 `patchExternalController()` 在 override 前清一次（line 77），`patchOverride()` 末尾无条件再清一次（line 99）；
  订阅与（手改）override 都不能让它在 controller 上挂载 DoH 路由。因此豆包所说“若仍能控制”→ **不能**。

## 豆包复核 14：ZeroTier 远程诊断泄露数据帧（成立，已修）

- 确认：CMFA Go 构建 tags 是 `foss,with_gvisor,cmfa`（无 `no_zerotier`），`adapter/outbound/zerotier.go` 的
  `ZeroTierOption` 可被订阅设置 `remote-trace-target` / `remote-trace-level`；固定版本 zerotier-go 的
  `traceNetworkFilterLocked()` 在 level>=15（TraceLevelRules）时把每帧 `frame.Payload[:256]` 放进 `frameData`，
  经 `sendRemoteTraceLocked()` 发给目标节点，收发/桥接帧都会走；WHOIS 未缓存还会暂存。
- 第一层修复：`adapter/outbound/zerotier.go` 在 `features.CMFA` 下清空 option 的
  `RemoteTraceTarget` / `RemoteTraceLevel`，订阅不能显式配置。
- 豆包补充正确：ZeroTier 网络控制器下发的 `NetworkConfigData.RemoteTraceTarget/Level`（字段 tt/tl，经控制器签名）
  也能启用 trace，且在 zerotier-go 内部保存到 `network.Config`，YAML 层清不掉。
  最终修复：把 zerotier-go 模块复制为本仓库 `core/src/foss/golang/zerotier-go`，在
  `core/src/main/golang/go.mod` 加 `replace github.com/metacubex/zerotier-go => ../../foss/golang/zerotier-go`，
  在 `trace.go` 加 `cmfaDisableRemoteTrace = true`，并让 **`sendRemoteTraceLocked()` 和
  `sendRemoteTraceDataLocked()` 两个统一发送入口直接 return**。节点级 + 网络级 + pending 重发全部发不出去。

## 豆包复核 15：ZeroTier authenticated path injection / cluster flag

- 成立：zerotier-go 的 `pathScope()` 把 RFC1918 / ULA / 100.64/10 / 198.18/15 等评为 scope 7（允许路径），
  `pathAllowedLocked()` 在无 `PathCheck` 回调时放行；已认证 peer 可发 `PUSH_DIRECT_PATHS` 让手机向这些地址
  主动发 UDP HELLO 探测，或由收到的 authenticated 包把源地址加入 path。CMFA 的 `ZT.NodeConfig` 之前没设 `PathCheck`。
- 修复：`adapter/outbound/zerotier.go` 的 `ZT.NodeConfig` 增加 `PathCheck: zeroTierAllowRemotePath`，
  默认拒绝 loopback/private/link-local/multicast/unspecified/100.64.0.0/10/198.18.0.0/15（IPv4 + IPv6 ULA 等）。
- cluster flag 绕过：`zerotier-go/node.go` 的 `handlePushDirectPathsLocked` 中 `cluster: flags&0x02 != 0` 改为
  `cluster: false`，普通 peer 不能再靠该标志绕过 `maxPushedPathsPerScopeAndFamily=8` 的 per-scope 限制/提升优先级。

## 豆包复核 16：ZeroTier TCP fallback relay SSRF / Orbit Moon 根（成立，已修）

- `ZeroTierOption.TCPFallbackRelay`（`tcp-fallback-relay`）订阅可控，传入 `ZTTransport.Config.TCPFallbackRelay` 作为 host:port
  被拨号（默认 official tcpfallback.DefaultRelay），可被恶意订阅指向内网 → SSRF/UDP/TCP 探测面。
- `ZeroTierOption.Orbit`（world+seed）订阅可控，`startLocked()` 在 Join 前 `node.Orbit(world, seed)`，给节点增加
  attacker-controlled Moon 根；`Planet` 自定义 planet 文件同理是更强的根信任注入（一并处理）。
- 修复（`core/src/foss/golang/clash/adapter/outbound/zerotier.go` 的 `features.CMFA` 加固块）：
  `option.Orbit = nil; orbits = nil`；`planet = nil`；`option.TCPFallbackRelay = ZTTransport.DefaultTCPFallbackRelay`
  （忽略订阅提供的 relay，只用官方默认；不彻底关闭 fallback）。

## 豆包复核 17：EasyTier no_tun 把远端流量转发到手机 127.0.0.1（成立，已通过禁用 EasyTier 修复）

- EasyTier 无 TUN 模式本身设计为“节点虚拟 IP 可被访问”：`tcp_proxy_engine.rs` 有
  `no_tun_local_virtual_ip = ctx.no_tun && Some(origin_ip) == ctx.virtual_ipv4`；UDP 同理，命中后
  `SocketAddr::new(Ipv4Addr::LOCALHOST, dst_port)` 连接本机 localhost。CMFA 的 mihomo
  `ApplyRequiredFlags` 强制 `no_tun = true`，且 EasyTier build 标签中没有 `no_easytier`，故订阅加一个
  EasyTier outbound 即可让同网络可信成员访问手机 loopback 的 TCP/UDP 服务。没有发现 EasyTier flag 可关掉该行为。
- 决定：**在 CMFA 构建禁用 EasyTier**。`core/build.gradle.kts` 两个 go tags 列表都加 `no_easytier`
  （`foss,with_gvisor,cmfa,no_easytier`）；`easytier_stub.go` 的 `NewEasyTier` 返回
  “EasyTier support is disabled by no_easytier build tag”。验证 build 通过。
  代价：Alpha 构建不再支持 EasyTier 出站。

## 豆包复核 18：ZeroTier 残余风险 → 决定完全禁用 ZeroTier

- 更正：到复核 17 为止 **ZeroTier 没有完全禁用**，只做了 RemoteTrace 全禁、PathCheck 私网拒绝、忽略 cluster 标志、
  Orbit/custom Planet 清零、TCP fallback relay 固定官方默认；ZeroTier outbound 仍可被订阅加入。
- 豆包列出的 ZT-01~ZT-06（identity-secret 注入、state-dir 共享、ARP 投毒、NDP NS/NA 绕过 IPAuth、配置分片重放）
  我没有逐条验证；但既然 ZeroTier 是订阅可加入的额外网络栈，且残余攻击面这么多，决定**整个禁用**。
- 修改 `core/build.gradle.kts` 两个 flavor 的 tags 为：
  `foss,with_gvisor,cmfa,no_easytier,no_zerotier`。编译使用 `zerotier_stub.go`（NewZeroTier 返回错误），不再包含
  ZeroTier 网络栈。

## 豆包复核 19：dns.listen / TUN DNS 劫持 IPv6 / 502 覆盖配置

- **dns.listen**：已清过，不是当前缺口。`process.go:56` 的 `patchSubscriptionInbound()` 有 `cfg.DNS.Listen = ""`；
  本地 override 的 dns.listen 仍允许（结构 override 的 `dns.listen` 属于本地设置）。
- **TUN dns hijacking 只覆盖 IPv4：成立，已修。** `TunService.kt` 原来 `dnsHijacking` 时只传 `NET_ANY`（"0.0.0.0"），
  `native/tun/tun.go` 变成 `"0.0.0.0:53"`；`allowIpv6` 时 VPN 已经 addDnsServer(TUN_DNS6) 且有 :: 路由，IPv6 DNS 不在
  hijack 列表。现在 `TunService.kt` 在 `allowIpv6` 时传 `"0.0.0.0,::"` → Tun Start 里会生成 `"0.0.0.0:53"` 与 `"[::]:53"`。
- **502/非 YAML 覆盖 config.yaml：不成立**。`ProfileProcessor.apply/update` 都先 `importedDir → processingDir` 复制，
  再 `Clash.fetchAndValid(context.processingDir, source, ...)`；`fetch` 只写 `processingDir/config.yaml`，
  `UnmarshalAndPatch` 失败会抛错，只有成功后才把 processingDir 拷回 importedDir。原有效配置不受影响。
  `writeFile` 已有 64 MiB 上限（之前复核 7 加）。故此项不改代码。

## 豆包复核 20：DoH HTTP 重定向盲 SSRF（成立，已修）

- `dns/doh.go` 的 `createClient()` 构造 `*http.Client` 时没设 `CheckRedirect`；订阅的 `nameserver: https://attacker/...`
  返回 302 时 Go client 自动跟随最多 10 跳，后续请求经 `dnsDialer.DialContext()` 会去访问 `http://127.0.0.1:8080/` 或其他内网地址；
  之前的 `component/http` SSRF 修复只覆盖 HTTP 请求类，未覆盖 DoH 客户端。
- 修复：`createClient()` 的 `http.Client` 加 `CheckRedirect: return http.ErrUseLastResponse`；`exchangeHTTPS()` 收到 3xx 后
  按已有 `StatusCode != 200` 返回错误。不跟随任何 DoH HTTP 重定向（HTTP/3 也走同 client）。

## 豆包复核 21：DoH 响应体读取 / 状态码顺序 / 错误回显

- 复核当前代码：`dns/doh.go` 之前已经加了 `maxDoHResponseSize=65535`、
  `io.ReadAll(io.LimitReader(httpResp.Body, maxDoHResponseSize+1))` 及超限报错；Unpack 错误为
  `fmt.Errorf("unpacking response from %s: %w", doh.url, err)`，已不再把 body 放进 `%s`。
  所以豆包所指的第 1、3 点在当前工作树已修。
- 第 2 点仍在：原先读 body 后才 `StatusCode != http.StatusOK` 判断；本轮把状态码检查移到 `defer Body.Close()` 之后、
  `io.ReadAll(LimitReader...)` 之前，3xx/4xx/5xx 直接返回，不读 body。构建
