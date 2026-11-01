# IPProxy —— 短效代理池转发网关

对外提供稳定的 HTTP / SOCKS5 代理入口，对内自动从供应商提取短效代理 IP，失效时在**客户端无感知**的前提下换 IP 重连。第三方客户端（浏览器、爬虫、局域网其他电脑）只需要填一个固定的 `IP:端口`。

## 为什么是这样设计的

短效代理有两个残酷事实，实测确认（携趣 `so=1` 端口 3828）：

1. **只要向某个 IP 发起请求就计费**，提取本身不计费。
2. **同一个 IP 的 CONNECT 握手耗时在 100ms 到 12s 之间随机分布**，失效的 IP 表现为「TCP 能连上但永远不回应」。

因此：

- **不主动探测**。把客户端的真实请求当作唯一一次尝试，零额外计费。
- **不做顺序重试**。3 次 ×1.2s 的串行重试会让「慢但可用」的 IP 全部被判死，而客户端只等到 3.6s 的空结果。
- **改为并行择优（hedge）**。先发一个，静默超过 `hedge_delay`（默认 800ms）就在另一个 IP 上并行开第二个，谁先通谁赢。总预算 `total_timeout`（默认 8s）硬性封顶。
- **并行可以把同一个请求送到目标站多次**，这一点对一次性 token、只认首次请求的活动、按并发连接计数的限流是致命的。所以有 `dial.strategy`：改成 `sequential` 就严格一次一个。见下方「时延预算」。

**选 IP 也按健康度而非「新鲜度」**。一个反直觉但实测重要的细节：把「未用过的 IP」排在候选首位（常见的「便宜，试试看」策略）在这个场景下是错的——每次尝试都计费，而这个供应商新提取的 IP 大部分已经死了。改成优先复用已验证可用的 IP 后，同一批 IP 下的成功率从 **38% 提升到 84%**，平均耗时从 5123ms 降到 2870ms。

结果：实测四种路径（HTTP 明文 / HTTP CONNECT / SOCKS5 明文 / SOCKS5 TLS）连续请求 **最大 9.1s，无一次超时**；池内全死时 HTTP 立刻返回 `502`、SOCKS5 立刻返回 `rep=0x04`，绝不挂住。

## 快速开始

```bash
# 1. 首次运行：会在程序所在目录建库并打开引导页
./ipproxy.exe

# 2. 浏览器打开 http://127.0.0.1:9000/ ，填监听端口和面板密码，保存即启动
# 3. 用起来（端口按引导页填的）
curl -x http://127.0.0.1:8899 http://httpbin.org/ip
curl --socks5-hostname 127.0.0.1:8898 http://httpbin.org/ip
curl -x http://127.0.0.1:8899 https://httpbin.org/ip
```

数据（数据库、日志、固定代理文件）都在**程序所在目录**，不是当前工作目录：

```
ipproxy.exe
ipproxy.db            设置、规则、固定池状态
fixed_proxies.txt     固定代理列表（地址与账号密码）
ipproxy.lock          单实例锁，防止同时开两个
logs/
```

「拷贝文件夹」就是完整备份，「删掉文件夹」就是彻底卸载。想放在别处用 `--data D:\ipproxy-data`。

**没有配置文件。** 设置存在 `ipproxy.db` 里，通过面板修改，保存即写入数据库并热应用。
需要重新绑定端口这类改动时面板会明确标出「需重启」。

管理面板：<http://127.0.0.1:9000/>（Vue 3 + Tailwind + Naive UI + ECharts，内嵌在二进制里）。
五页：概览、代理池、劫持、设置、日志。四套主题（蓝白 / 深蓝 / 青灰 / 石墨）加「跟随系统」，
主色可自定义，密度可切换。面板一旦设置密码，再打开就需要登录（会话 24 小时）。

忘记面板密码：

```bash
./ipproxy.exe --reset-admin-password
```

重置后所有已登录会话立即失效。

## 固定代理池

除了按次计费的短效 IP，还可以用你自己的长期代理。面板「代理池 → 导入」支持粘贴：

```
http://1.2.3.4:8080
http://user:pass@1.2.3.4:8080
socks5://user:pass@5.6.7.8:1080
1.2.3.4:8080                # 协议取默认值
```

也支持 JSON 数组和带表头的 CSV（列顺序不同时可映射列位置）。导入前可以「预览解析」，
识别失败的行会逐行列出原因，不会静默跳过。

地址与账号密码只存在 `fixed_proxies.txt`，不进数据库；启用/禁用/回收站状态在数据库里。
所以手工往文件里加一行就是新增一个可用代理，删掉一行就是彻底删除。

### 从 HTTP 地址拉取

除了粘贴，还可以让程序去一个 URL 把列表拉回来「导入 → 从 URL 拉取」。
返回的文本按上面选的「默认协议」解析，**格式与粘贴完全相同**（纯文本、JSON 数组、带表头 CSV 都行）。

地址填一次就存在设置里（`fixed.fetch_url`），代理池页会在有地址时多出一个「重新拉取」按钮，
点一次拉一次。

规则：

- **只支持 `http` / `https`**。`file://` 在这里等于让面板能读本地文件，直接拒绝。
- 主机不限制——把列表放在局域网机器上是正常做法。面板本身要求登录，
  所以这里不额外做 SSRF 防护（已知面，记录在案）。
- **只新增和更新，从不删除**。feed 临时少返几条（供应商抖动、分页只拿到一半）
  不能当成「你把其余的都删了」。要删请在面板里删。
- 上限 4 MB，超时 30 秒。非 2xx 会把状态码和响应前 200 字原样显示——
  「地址填错」「token 过期」「格式变了」只有看见对方的话才能分清。
- 地址里带密钥是常态，**错误信息与日志里的密钥会被隐去**（`token`、`api_key`、`appkey`、
  `secretkey`、`sign` 等一律变 `***`，包括供应商把请求路径回显在错误页里的情况）。
- 不做定时同步。固定池是你维护的列表，定时重拉会和手工编辑、和失效剔除互相打架。

### 手工编辑文件即刻生效

`fixed_proxies.txt` 可以直接用记事本改。程序每 30 秒检查一次文件内容：

- 手工加一行 → 30 秒内出现在面板和代理池里，**不用重启**
- 手工删一行 → 30 秒内消失，对应的启用/禁用记录一并清掉
- 改密码 → 被认作真实修改并生效（比较的是完整条目，不只是地址）

两个刻意的例外：

- **文件被删掉时不清空内存**。文件消失更可能是重命名出错、编辑器意外或杀软隔离，
  而不是你主动把唯一的凭证副本抹了。要清空，把文件内容清空（这会被当作删除全部）。
- **内存里有未回写的修改时跳过本轮重读**。窗口是微秒级（每次写入后立即回写），
  但宁可等下一轮也不覆盖你刚做的改动。

### 四种选路模式

| 模式 | 行为 |
|---|---|
| `fixed_first`（默认） | 固定池还有可用就先用自己的，全部失效才落到短效 IP |
| `dynamic_first` | 先用短效 IP，动态池空时才用固定池 |
| `fixed_only` | 只用固定池，一个请求都不计费；固定池空时请求会失败 |

**自检**：代理池页的「自检一次」会用当前配置真的发一个请求出去，报告用了哪个上游、耗时多少、
目标返回什么，并在失败时说明断在哪一层——`acquire`（池里没有可用上游，去查提取源或固定列表）、
`upstream`（IP 不可用，是坏批次）、`origin`（代理可用，是目标站返回了错误）。三种情况要改的东西
完全不同，所以不合并成"失败"两个字。代价是一到两次租约，和一次真实客户端请求一样。

固定池里每个代理有一个状态，**「谁停的」决定它能不能自己回来**：

| 状态 | 面板显示 | 谁能恢复 |
|---|---|---|
| `ok` | 可用 | — |
| `cooldown` | 已停用（自动） | 检测器自己：`check.cooldown`（默认 30 分钟）之后自动重检一次，通过就恢复 |
| `disabled` | 已停用（手动） | **只有你**。检测通过也不会自动启用——那取决于你的意图，不是检测结果 |
| `removed` | 回收站 | 你点恢复，或在保留期到期时被清理 |

检测器自动停用的判定是「连续失败 `check.fail_threshold` 次」（默认 3）。手工检测一次失败
不会立刻停用，只是累计。
| `dynamic_only` | 只用短效 IP，固定池完全不参与 |

### 失效处理

检测连续失败达到阈值后按设置处理，默认「移入回收站」：

- `soft` 禁用：留在文件里不参与选路，一键恢复
- `recycle` 回收站（默认）：保留 N 小时，过期自动清理；填 0 表示永不清理
- `hard` 直接删除

自动判定难免误杀，所以默认不是直接删除。

### 批量检测与中止

面板「代理池 → 检测」可手工触发，也可按设置里的间隔自动跑（多线程并发）。检测进行中随时可以点
「中止检测」：不会新开探测，已经在跑的那几个会跑完并落库，进度标成 `cancelled`。

中止不是丢弃结果。已完成的逐条结果既写入数据库，也保留在 `GET /api/fixed/check` 的 `results` 里，
两个视图一致 —— 几百条代理跑几分钟，看够了就应该能停下来，而不是等它跑完或杀进程。

### 单条「测」按钮

每行都有一个「测」。它和批量检测共用同一个探测实现，但不走批量的互斥锁：
批量正在跑时单条仍然能点（通常正是因为批量太慢才去点它）。实测批量运行中单条 43 ms 返回。

结果如何影响状态：

- **通过 → 自动恢复为可用**（并发 `restored: true`）。你问的是“这个还能用吗”，
  回答是能，那再把它搁在回收站里就自相矛盾了。
- **失败 → 只记失败次数和原因，不改状态**。手工点一下不应该直接删掉或禁用一条代理；
  那是批量检测和「连续 N 次失效」策略的事。

### 按状态批量操作

除了勾选，接口还接受 `scope`，用于脚本或“清空整个回收站”这类操作：

```json
{ "action": "enable", "scope": "state:disabled" }
{ "action": "purge",  "scope": "state:removed"  }
{ "action": "disable", "scope": "all" }
```

`keys` 与 `scope` 同时给出时以 `keys` 为准（它是更具体的说法）。解析结果为空时返回 400
「当前筛选下没有条目」，而不是静默 `affected: 0` —— 那会让你以为改动生效了。

## 没有可用 IP 时，客户端看到什么

以前池子空了以后，每个请求要在内部等满 `pool.acquire_timeout`（当时默认 5s，现已改为 1.5s）才报错，而这段时间里
**一次上游都没试过**——实测 5.24s、上游连接数 0。现在没有可用 IP 时立即失败。

| 情况 | HTTP/CONNECT | SOCKS5 | 含义 |
|---|---|---|---|
| 池里没有可发的代理 | 502 `代理池当前没有可用 IP（可能已全部失效或正在补货），请稍后重试` | `0x04` | 等一会儿再试有意义 |
| 提取接口连续失败 | 502 `代理池不可用：连续提取失败，暂时没有可用 IP，请检查提取源` | `0x04` | 先修提取源，重试没用 |
| 有候选但全部尝试失败 | 502 `上游代理全部不可用（预算内未建立连接）` | `0x04` | 换 IP 后重试有意义 |
| 达到计费上限 | 503 `已达到计费上限，代理暂停服务` | `0x02` | 别重试 |

`X-IPProxy-Error` 头带完整的内部原因链。

**SOCKS5 收不到文案**——协议里回复只有一个字节，没有放消息的位置。原因只能进日志和面板，
这也是 SOCKS5 客户端唯一能拿到细节的地方。透明劫持同理：客户端说的是 TLS 或任意 TCP，
写任何文本都会被误解析，只能关连接。

### 仍然会等满预算的情况

一个「挂起型」死 IP（不回 RST，只是不响应）在 `total_timeout`（8s）内没有任何办法与「慢但活着」
区分开。项目记录过同一批 IP 的 CONNECT 耗时在 0.3–12s 离散分布，压低预算会误杀可用 IP。

所以消除的是**「池已空却还在等」**那段等待，不是「上游挂起」那段。实测：

| 场景 | 改前 | 改后 |
|---|---|---|
| 池内全部在冷却 | 5.24s / 0 次上游连接 | **2ms** / 0 次 |
| 空池 + 提取连败 | 4.19s | **2ms** |
| 4 个挂起 IP，第 2 个请求 | 8.0s / 又 4 次连接 | **2ms** / 0 次新连接 |
| 4 个挂起 IP，第 1 个请求 | 8.0s / 4 次 | 8.0s / 4 次（不变） |
| 正常可用 IP | 1ms | 1ms |

第二行到第三行能改善，是因为握手超时的上游现在会被记为失效并进入冷却。以前它只是被
「放弃」，条目还是 fresh，下一个请求再试一遍，于是每来一个请求就白烧 8 秒和一串计费连接。

### 动态池的自愈

`refill.low_watermark`（默认 8）和 `refill.batch`（默认 10）一直生效。空池时有两处专门放宽：

- **不再被 `min_interval` 限流**。那个窗口是给「池里还有货、顺手补一点」用的；空池时的补货是
  自愈路径，等一秒就是白等一秒。并发闸门（同时只跑一次提取）保留。
- **不再因为「当前批次即将过期」跳过补货**。跳过的理由是「新 IP 只活几秒就浪费」，池空时没有
  东西可浪费。

同步路径（某个请求自己触发的那次补货）只等 400ms，然后就把重试交给后台循环。提取不计费，
让一个请求占用 5 秒等供应商，对客户端和供应商都更糟。

面板的代理池页在 `availability` 为 `empty` / `degraded` 时显示横幅，并用 `refill.skip_reason`
说明具体原因（`no_sources` / `degraded` / `fetching` / `min_interval` / `expiring`），旁边有
「立即提取」按钮。

## 校验可用性（会计费）

```bash
./ipproxy.exe --selftest -n 2 --yes
```

逐个提取源验证「明文 HTTP 能不能过」「HTTPS CONNECT 能不能过」，并给出结论：某个源只能做明文、
还是两种都能用。这是判断供应商某条线路能力的最快方式，也是唯一会额外计费的操作。

## 开发模式：`--dev`

```bash
./ipproxy.exe --dev
```

只做一件事：把 `node.exe` 加入劫持排除列表。

原因是开发时运行本程序的宿主（编辑器、终端、agent）往往就是 `node.exe`。给它加一条名字劫持规则，
会把**正在看输出的那个会话**的流量一起重定向；代理池没有可用上游时这些连接会被直接断开，
表现就是「什么都连不上，也看不到日志」。`--dev` 让这个误操作不可能发生。

生产环境不需要它——`node.exe` 在正式使用中是合法可劫持目标。当前生效的排除表在
「劫持」页的驱动状态里能看到（`effective_exclude_names`）。

这个列表**不进数据库**（`json:"-"`，`default()` 里定义，每次加载时重新填充）。
上一版注释写的是「never persisted」但字段带着 JSON 标签，所以 `--dev` 期间在面板里保存过一次设置，
`node.exe` 就永久留在库里了——之后生产启动仍然排除它，表现为「驱动对某个进程静默失效」。
现在保存后的 payload 里查不到这个键，`--dev` 也照常在每次启动时生效。

## 测试透明劫持

不要拿自己正在用的终端或编辑器当劫持目标。随程序附带 `hijacktest.exe`：

```bash
# 给它加一条 include 规则：进程名 hijacktest.exe，然后启动驱动
./hijacktest.exe                          # 请求一次 HTTPS，打印状态码、TLS 版本与证书签发者
./hijacktest.exe -n 5 -interval 2s        # 连续 5 次，观察出口变化
./hijacktest.exe -mode tcp -addr 1.1.1.1:443
./hijacktest.exe -mode udp -addr 8.8.8.8:53   # 确认 UDP 不被劫持（驱动只处理 TCP）
./hijacktest.exe -mode wait -interval 3s       # 挂着，用于在面板「被劫持的进程」里看到自己
```

它只影响自己的连接。打印的 TLS 证书签发者是判断「流量到底有没有真的经过代理」的直接证据：
如果看到的是代理的中间人证书而不是目标站点的，说明路径和你以为的不一样。

## 配置要点

没有配置文件。所有设置存在 `ipproxy.db`，通过面板或 `PUT /api/settings` 修改。

### 接入任意供应商（提取源）

在「设置 → 提取源」编辑，或直接调 API。一个源用通用模板描述：

```json
{
  "name": "xiequ-http",
  "scheme": "http",
  "url": "http://api.xiequ.cn/VAD/GetIp.aspx?...&num={num}",
  "parse": {
    "kind": "lines",
    "regex": "(\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d+)",
    "error_patterns": ["^DB1\\.", "^Err:", "^ERROR"]
  }
}
```

- `{num}` 由批量大小注入，改批量不用改代码。
- `kind: json` 配 `parse.json.list / ip / port`，适配返回 JSON 的供应商。
- `error_patterns` 命中即整批判失败，原文透出。`DB1.请先添加白名单：1.2.3.4` 会被解析成
  「请把 1.2.3.4 加入提取白名单」，直接显示在面板和日志里。
- 可以同时挂多个源（HTTP 源 + SOCKS5 源），`prefer_socks5_for_https` 时 443 目标优先走 SOCKS5。
- **提取源可以热更新**：改 URL 或解析规则后保存立即生效，不需要重启。
- 面板里每行「测试提取」会跑一次真实提取（**会计费**），成功后显示前 3 个地址，失败则把供应商
  的原始响应原样展示。如果供应商的格式无法自动识别，就用这个按钮把它返回的文本看清楚，
  再决定选 `lines` / `regex` / `json` 并填对应字段。

### 轮换模式（`pool.rotation`）

| 模式 | 语义 | 计费 |
|---|---|---|
| `sticky`（默认） | 全局共享一个出口，到期前 `rotate_before_expiry` 主动换新；已有连接不打断 | 最省，同时只烧 1 个 IP |
| `per_client` | 按客户端源 IP 固定，同机所有程序共享 | 中 |
| `per_connection` | 每个新连接取新 IP | 最贵，随机性最强 |

想「尽可能固定」用 `sticky` 并调大生成周期；想「尽可能更换」用 `per_connection` 并调小。

### 时延预算（`dial`）

| 字段 | 默认 | 含义 |
|---|---|---|
| `total_timeout` | 8s | 客户端最多等多久，硬上限 |
| `tcp_timeout` | 3s | 单次 TCP 连上游 |
| `attempt_timeout` | 8s | 单次上游握手上限（实际会被预算裁剪） |
| `strategy` | `hedge` | `hedge` 并发择优；`sequential` 同一时刻只用一个上游 |
| `hedge_delay` | 800ms | 首个 IP 静默多久后并行试下一个（仅 hedge） |
| `max_attempts` | 4 | 预算内最多尝试几个 IP |
| `fallback` | `fail` | `fail` 快速失败；`direct` 直连（会暴露真实 IP） |

`strategy` 决定**一个客户端请求如何映射到多个上游**：

| 取值 | 行为 | 目标站看到 |
|---|---|---|
| `hedge`（默认） | 首个尝试静默超过 `hedge_delay` 就在另一个 IP 上并行开第二个，先成功的胜出 | 同一个请求**可能到达多次** |
| `sequential` | 同一时刻只有一个上游；它失败了才换下一个，总时长仍受 `total_timeout` 约束 | 至多一次 |

默认 `hedge` 是因为短效 IP 的握手耗时从 0.1s 到 12s 都有，顺序重试会一直踩到慢的那个。但有些接口
不能接受同一请求到达两次：一次性验证码/防重放 token、只认第一次请求的活动、按并发连接计数的限流。
那类请求必须用 `sequential`，否则会看到「请求只发了一次，服务端却说 token 已使用」。

`sequential` 的代价是慢：一个代理要等满 `attempt_timeout` 才算失败。它不是「更省钱」的开关，
`max_attempts` 在两种模式下含义相同（最多碰几个 IP），区别只在于是否重叠。

隧道建立之后还有两道「不能挂住」的闸门：

| 字段 | 默认 | 含义 |
|---|---|---|
| `tunnel_first_byte` | 10s | 客户端已发数据，上游一个字节都不回 → 断开 |
| `tunnel_stall` | 8s | 上游回了一点就卡住（TLS 握手走到一半）→ 断开 |

它们与 `total_timeout` 独立：无论配置多宽松，隧道的绝对上限都是「拨号起点 + 预算」**精确相等**，
到点强制断开，客户端不会无限等待。这里刻意不留宽限——早先版本多加 1 秒，实测把 8 秒承诺变成了 9 秒。

`fallback: fail` 是刻意的：池子全死时返回 `502`，而不是偷偷直连把真实 IP 暴露给目标站。

### 什么能热改、什么必须重启

面板保存后会返回 `need_restart` 列表，页面上也会显示「需重启：…」。分三类：

**立即生效，三个入口都覆盖**（HTTP / SOCKS5 / 透明）：

- `pool.rotation`、`rotate_before_expiry`、`max_connection_lifetime`、`tunnel_*`、`refill.*`、`ttl.*`、`health.*`
- `dial` 全部
- `probe.mode`、`probe.timeout`
- `transparent.include_names`、`exclude_names`、`exclude_targets`、`exclude_ports`、`sni_sniff`
- `stats.*`、`logging.level`
- `pool_mode`（四种模式的切换）
- `check.*` —— 包括 `canary`、`canary_probe`、`min_interval`：检测每次运行都重新读配置
- `server.admin.max_ws_conns` —— 面板实时连接上限，每次握手都重新读
- `fixed.removal_mode`、`keepalive`、`fetch_url`（只决定「重新拉取」按钮出不出现）
- **`sources`（提取源增删改）** —— 面板「设置 → 提取源」是表单式编辑，保存后 `pool.SetSources`
  立即替换，无需重启。每行都有「测试提取」：它会**真实调用一次**提取接口（可能计费）并把供应商的
  原始响应显示出来。「白名单没加」「格式变了」这类失败只有这样才能看见 —— `DB1.请先添加白名单`
  说得很清楚，而一句「保存成功」什么也不能告诉你。

**只对 HTTP / SOCKS5 生效，透明入口不适用**：

- `server.auth.*` —— 鉴权发生在代理握手阶段（HTTP 的 `Proxy-Authorization`、SOCKS5 的用户名密码方法）。
  透明入口的客户端根本不知道自己在走代理，**没有握手机制可以承载凭据**，所以对它加鉴权没有意义。
  透明入口的访问控制靠 `transparent.include_names` / `exclude_*`（按进程与目标筛选）实现。
- `server.allow_cidrs` —— 同理，源地址检查挂在两个代理入口的连接建立路径上；
  透明入口的连接由驱动直接投递，来源恒为本机，按 CIDR 过滤没有区分能力。
  局域网访问控制请用 `server.*.listen` 绑地址 + 防火墙。

**必须重启**：

1. **绑定型**：任何 `listen` 地址、入口的 `enabled` 开关、`transparent.driver` / `transparent.enabled`。
   它们要么占着一个端口或驱动句柄。
2. **容量在构建期固定**（Go 的 channel 与环形缓冲无法原地改尺寸）：
   - `probe.concurrency` —— 探测信号量
   - `transparent.max_connections` —— 劫持并发信号量
   - `logging.ring_lines` —— 环形缓冲一次性分配

   `server.admin.max_ws_conns` 不在此列：它不预分配任何东西，只在握手时比一次数字。

   `logging.dir` / `max_size_mb` / `max_files` 也需重启，原因不同：它们绑定在已经打开的文件上。

改这些字段不会静默丢弃：面板响应带 `need_restart` 列表，页面上显示具体是哪些字段。

### 鉴权与局域网

这里有两组**互不相干**的凭据，很容易混在一处，所以分开说：

| | 面板登录密码 | 代理入口鉴权 |
|---|---|---|
| 作用 | 谁能打开控制台 | 哪些客户端能用 HTTP / SOCKS5 端口 |
| 存储 | bcrypt 哈希，在 `ipproxy.db` 的 `schema_meta` 表 | `server.auth.password`（设置行内） |
| 何时校验 | 打开面板时，之后靠会话 cookie | 每次代理握手 |
| 修改入口 | 设置 → 面板登录密码 | 设置 → 代理入口鉴权 |

两者不是一个字段。把面板密码写进 `server.auth` 只会给代理入口开鉴权，面板本身仍然无密码 ——
上一版就是这个症状。

```json
{
  "server": {
    "http":   { "enabled": true, "listen": "0.0.0.0:8899" },
    "socks5": { "enabled": true, "listen": "0.0.0.0:8898" },
    "admin":  { "listen": "127.0.0.1:9000" },
    "auth":   { "enabled": true, "username": "u", "password": "..." }
  }
}
```

**面板**：监听在非回环地址时必须有密码，否则保存会被 400 拒绝 —— 那个端口能读到上游代理的
账号密码，裸露在局域网里等于把它们公开。

登录行为：

- 会话 cookie `ipproxy_session`，24 小时有效，`HttpOnly` + `SameSite=Lax`。
- 未登录访问页面会看到登录表单（不是 401 的 JSON），登录后回到原来的页面。
- 同一来源 5 分钟内失败 10 次会返回 429（进程内计数，重启即清零）。
- **改密码会立即失效所有旧会话**；「退出所有会话」用于怀疑泄露但不想改密码的情况。
- 只监听 `127.0.0.1` 且没设密码时不出现登录页（单人桌面场景）。设了密码就一定要登录。

代理入口（`server.auth`）默认不启用，启动时会警告但**不会**阻止你开放监听——网关本身不替你做
安全决策，只把风险说清楚。

### 计费保护（`cost`）

| 字段 | 默认 | 含义 |
|---|---|---|
| `max_leases_per_hour` | 0 | 每小时租约上限，0 = 不限 |
| `max_leases_per_day` | 0 | 每天租约上限，0 = 不限 |

超限后的客户端表现（实测，`max_leases_per_hour: 1`，用尽后再发请求）：

| 入口 | 路径 | 结果 | 咬住它的测试 |
|---|---|---|---|
| HTTP | 明文转发 | `503 Service Unavailable`，body `已达到计费上限，代理暂停服务` | `TestPlainCapErrorReachesClient` |
| HTTP | `CONNECT` 隧道 | `503`，同上（`writeProxyErrorHijacked`） | `TestConnectCapErrorReachesClient` |
| SOCKS5 | 明文 / 隧道 | `rep=0x02`（connection not allowed by ruleset） | `TestSocks5CapReplyReachesClient` |
| 透明劫持 | 隧道 | **直接关闭连接，无任何字节** | `TestTransparentCapClosesSilently` |

每一行都做过变异验证：把对应的回包语句删掉，全仓测试立刻变红。这张表只是文档，能变红的测试才是承诺。

透明劫持是唯一例外，不是缺陷：客户端此时说的是 TLS 或任意 TCP，写一个 HTTP 状态行只会被它当成协议垃圾。
关闭是唯一诚实的信号，与上游失败时的处理一致。

四个入口都**不会**再去提取新 IP，也不会降级直连。日志同时打印
`已达到计费上限：本小时已租 N 个（上限 N）`。

> 与 `dial.fallback` 的关系：达到上限时**不执行** `fallback: direct`。直连会暴露真实 IP，
> 而这些流量正是上限要约束的。默认 `fallback: fail` 下看不出区别，但配成 `direct` 时这条规则才生效。

## 计费语义

| 行为 | 是否计费 |
|---|---|
| 提取 IP（`pool.refill`、面板「刷新池」） | 否 |
| 向某个上游 IP 发起请求（真实转发、`--selftest`、面板「连通性测试」） | **是，每次 1 次** |
| 并行 hedge 出多个 IP 但只有 1 个建立成功 | 失败的尝试也是「提交了请求」，按供应商规则可能计费 |

`hedge_delay` 是成本与体验的唯一旋钮：调大更省钱（更少 IP 被碰到），调小更快（更多 IP 并行）。默认 800ms 是在本机实测「大量 IP 需 1s 以上才应答」和「不烧钱」之间取的折中。

面板上的「今日租约」= 实际发出的上游 IP 数，可直接对账供应商后台。

## HTTPS 的重试深度

只做到**隧道建立**这一层。隧道一旦建立，我们不再看内容，因此：

- ✅ 上游 IP 连不上 / 拒绝 CONNECT / 握手超时 → 内部换 IP 重试，客户端无感。
- ❌ 隧道通了但源站返回 403 / 风控页 → 这是目标站的真实回答，不重试（换了大概率一样，且可能重复投递）。

需要更深的判断只能上 MITM 解密，会破坏证书锁定，本期不做。

## 排障

| 现象 | 原因与处理 |
|---|---|
| 面板 `degraded`、日志有 `DB1.请先添加白名单：x.x.x.x` | 本机公网 IP 变了。把该 IP 加入供应商白名单 |
| 日志大量 `上游 CONNECT 返回 503` | 该批 IP 死了，`max_fails` 后会被自动淘汰并补齐 |
| 全部请求 502，面板显示池空 | 提取接口不可用或额度耗尽，看 `last_fetch_err` |
| 面板能开端口不通 | 检查 `allow_cidrs` 是否含来源网段 |
| 客户端连不上，日志里有「并发已满，已拒绝连接」 | 调大 `server.http.max_conns` / `server.socks5.max_conns`（默认 512，`0` = 不限）。这是主动拒绝而不是排队：HTTP 回 503，SOCKS5 直接断开 |
| `/metrics` 返回 404 | 它是关着的。到「设置 → 监听地址」勾上「提供 Prometheus 指标」并填一个令牌，令牌和面板密码不是同一个 |
| 日志里出现「池内条目已达上限」 | 提取源可能忽略了 `num` 参数、返回了完整列表。调大 `pool.max_entries` 或修正提取地址。被丢的是新来的，已经在用的不受影响 |
| 改了 `check.interval` 想立刻生效 | 保存后调度器会立即按新间隔重排，不用等旧的一轮走完。概览页推送里的 `next_check_at` 是下次时间 |
| 固定池里的代理一直「已停用」不回来 | `disabled` 是你手动停用的，不会自动恢复；检测器自己停用显示为 `cooldown`，到 `check.cooldown` 后自动重检。要立刻恢复点「启用」 |
| 固定池代理报「上游全部不可用」但检测显示正常 | 数据路径连续失败达到阈值后会自动复核一次（只对固定代理）。复核通过说明是该目标站拒绝它，不是代理坏了；结果在日志里搜「固定代理复核」 |
| HTTP 正常但 HTTPS 全挂 | 该源不放开 CONNECT，改用 `so=3` 的 SOCKS5 源并开 `prefer_socks5_for_https` |
| 固定池检测结果全是「协议失败」，但这些代理在别处能用 | `check.canary` 在这台机器上不可达。开着 `check.canary_probe` 时这一轮会自动降级为「仅端口」并在进度里说明；否则把 canary 换成本机能直连的目标 |
| 改了 `check.interval` 没变化 | 它低于 `check.min_interval`（默认 60 秒）会被抬到下限，启动时会有一条提示 |
| 改了 `pool.health.fail_cooldown` 对动态池没效果 | 它不短于 `refresh.generation_ttl`（默认都是 60 秒），冷却到期时那一批 IP 已经整体过期了。启动时会有提示。**这是有意的**：调小它意味着同一个代次内重试一个已经证明不可用的 IP，而每次重试都要计费；短效供应商的 IP 通常活不过一分钟，重试几乎必然再失败。要更快恢复就调小它，代价是每次失败多一次计费 |
| 面板打不开、控制台报 503 | 同时打开的标签页超过了 `server.admin.max_ws_conns`，关掉几个 |

## 控制台的传输层

面板的所有读写都走一条 WebSocket：`/api/ws`。地址由页面自己的协议推出——https 页面用
`wss://`，http 页面用 `ws://`，没有可配的选项。这样做的原因不是"WebSocket 更快"，而是
面板本身就是一块实时看板：

- 旧版每个标签页每 2.5 秒轮询一次 `/api/overview`，每次都重建整份池快照；日志页还另外
  开了一条 SSE，有自己的重连和 `Last-Event-ID` 逻辑。现在是一条连接、一套重连、服务端每秒
  推一次，且**同一秒内所有标签页共享同一份快照**。
- 保存设置原来是"写一次 + 再读一次"确认落库。现在应答里直接带回真正生效的配置和需要重启
  的字段名。

协议是三帧：

```
客户端 → 服务端  {"id":1,"method":"settings","params":{...}}
服务端 → 客户端  {"id":1,"result":{...}}   或   {"id":1,"error":"..."}
服务端 → 客户端  {"type":"event","topic":"pool","data":{...}}
```

方法名与 HTTP 路径一一对应（`/api/fixed/check` → `fixed.check`），因为**每个方法都直接调用
同名的 HTTP handler**，没有第二套实现。这是刻意的：两套实现会漂移，而且漂移不会被测试发现。

订阅是可选的，不订阅就什么都不推：

| topic | 内容 |
|---|---|
| `pool` | 概览页的全部数据（池快照、代次、计费、进程） |
| `fixed` | 固定池列表，检测运行时附带进度与逐条结果 |
| `driver` | 透明劫持驱动状态 |
| `logs` | 日志尾随（环形缓冲已在内存中，不需要额外读取） |
| `config` | 连接就绪等一次性通知 |

### 跨标签同步

写操作成功后会向**其它**连接广播一个事件（发起者不收，它已经有应答，重复应用是竞态而不是冗余）：

| 方法 | topic |
|---|---|
| `settings.save`、`sources.save` | `config` |
| `pool.mode.set` | `pool` |
| `rules.add`、`rules.pid.add` | `driver` |
| `fixed.import`、`fixed.action` | `fixed` |

设置页收到 `config` 时**不会**覆盖表单，而是提示"另一个标签页修改了设置"并给一个重新载入按钮。
静默重载会丢掉正在输入的内容；默不作声则会让下一次保存用旧值覆盖别人的改动——两种都不行，
所以把决定权交给操作者。

读方法不广播。否则每个标签页的轮询都会唤醒其余标签页，后者刷新又唤醒它，形成风暴。

仍然走 HTTP 的只剩三处，都是协议约束而非遗漏：

- `POST /api/auth/login`、`POST /api/auth/logout`：设置会话靠 `Set-Cookie`，那是 HTTP
  **响应头**；WebSocket 升级回复 101 之后连接已被接管，没有地方再挂头。把 token 放进帧里或
  重连 URL 里都会让它可被 JS 读到或落进日志，HttpOnly cookie 更安全。
- `GET /api/fixed/export`：浏览器要导航到一个 URL 才能触发下载。

其余 `/api/*` 路由仍然存在并保持原语义，供脚本和 `curl` 使用。

## 开发

```bash
go build -trimpath -ldflags "-s -w" -o ipproxy.exe ./cmd/ipproxy
go test ./...
```

前端：

```bash
cd web
npm run build     # 两个接线检查脚本 + vue-tsc --noEmit + vite build
```

`npm run build` 会先跑 `scripts/check-settings-form.mjs`（面板声明了的字段是否真的读写）和
`scripts/check-settings-coverage.mjs`（服务端每个配置叶子在前端是否有控件）。后者是反查：
新增一个配置项却忘了加控件，构建会失败，而不是等到有人问"这个值为什么改不了"。

单文件可执行，无外部资源（面板 HTML 与全部驱动都已 embed）。第三方依赖只有 `gopkg.in/yaml.v3` 与 `golang.org/x/sys`，两者都在本机模块缓存里，`GOPROXY=off` 可完全离线构建。

**cgo 是可选的，两种构建都支持：**

| 构建 | 命令 | 透明劫持 |
|---|---|---|
| 带 cgo | `CGO_ENABLED=1 CC=<gcc>` | 可用（`netfilter`） |
| 不带 cgo | `CGO_ENABLED=0 go build ...` | **不可用**，报 `unsupported` |

原因是 Netfilter 的 `nf_init` 必须把 14 个 C 函数指针交给驱动，无法绕过 cgo。纯 Go 构建仍然可以完整跑 HTTP/SOCKS5 入口，只是没有透明劫持——这一点在旧版里被一句「自动落到 Proxifier」掩盖过，那个驱动已经删掉了。两种构建都有测试覆盖（`go test ./...` 分别跑一遍）。

驱动协议相关的偏移量、`#pragma pack` 结构体布局这类知识只存在于源码注释里，改动前请先读 `internal/hijack/` 下的包注释。

### 测试与覆盖率

两种构建都要跑，因为可用驱动不同：

```powershell
CGO_ENABLED=1 CC=C:\TDM-GCC-64\bin\gcc.exe go test -race ./...
CGO_ENABLED=0 go test ./...
```

覆盖率没有写进文档：本项目的数字会随每次改动变化，写死一个值只会让它很快变成不准确的声明。要看当前值：

```bash
CGO_ENABLED=1 go test -count=1 -cover ./internal/...    # 含 cgo 绑定
CGO_ENABLED=0 go test -count=1 -cover ./internal/...    # 纯 Go 构建下实际参与编译的部分
```

`hijack` 在两个配置下数字不同不是测错了：带 cgo 时分母包含 `netfilter_windows.go` 与 `nfapi` 绑定，那些代码只能靠真机集成验证，纯 Go 构建里它们根本不参与编译。

有两处覆盖率天然偏低，原因明确：

- `service`：除 `resolveConfigPath` 外全部依赖 Windows 服务控制管理器，只能在真机安装/卸载时验证。
- `hijack/nfapi`：cgo 绑定层，同样只能靠真机集成验证。

真正改动过的逻辑都在有测试的包内（`config`、`admin`、`entry`、`pool`、`stat`、`hijack` 的用户态部分）。

监控端点：

- `/healthz` — 存活探针，无需鉴权，固定返回 `ok`。
- `/metrics` — Prometheus 文本，含租约数、成功/失败、池状态分布、P50/P95 拨号耗时、degraded。
  **默认关闭**（返回 404）。到「设置 → 监听地址」勾选开启并填 `metrics_token`，它与面板密码
  不是同一个：抓取配置放在另一台机器上，泄露了不应该连面板一起交出去。支持
  `Authorization: Bearer <token>`、Basic 认证的密码位、以及 `?token=` 三种形式。

  它曾经是唯一绕过面板密码的数据端点——设了密码后 `/api/overview` 返回 401 而 `/metrics`
  返回 200。数据本身只有聚合数字，但"面板受密码保护"是一个承诺。

配置备份：「设置 → 配置备份」可以导出/导入设置。导出的文件里所有密钥都是占位符（面板密码、
指标令牌、代理认证密码、提取地址里的 `vkey`/`token` 类参数、提取请求的自定义头），
所以能安全地存进版本库或发给人。导入时这些占位符保留本机原有的值——换机器需要手填一次密码，
这是刻意的：能还原密码的文件本身就是能泄露密码的文件。

代码结构：

```
cmd/ipproxy/        main、flag、selftest、端到端集成测试
internal/config/    配置结构、默认值、校验、热加载
internal/source/    提取源抽象 + 通用模板（lines/regex/json）
internal/pool/      内存池、Lease、健康分、补货、计费计数
internal/dialer/    核心：预算 + 并行择优 + 重试矩阵 + 明文转发
internal/entry/     HTTP(S) 入口、SOCKS5 入口、鉴权、逐跳头
internal/admin/     面板 + JSON API + WebSocket（含 settings/overview/series/driver/probe）
internal/hijack/    透明劫持：驱动抽象 + Netfilter(cgo)
internal/hijack/nfapi/  netfilter2.sys 的 cgo 绑定与 C 桥接（结构体必须留在 C 侧）
internal/probe/     三种探测模式（none/tcp/syn）+ 原始套接字 SYN 构造
internal/stat/      分钟级时间序列、日租约计数、落盘
internal/errwrap/   仓库级守卫：拒绝 %w/%v 混用，以及用 %v 把 error 压成字符串
internal/webui/     内嵌的 Vue 控制台（dist 纳入版本管理）
internal/applog/    slog + 滚动文件 + 环形缓冲
internal/service/   Windows 服务安装/控制
```

## 透明劫持：让不支持代理的程序也走代理

有些程序根本不读系统代理设置（游戏客户端、某些采集器、命令行工具）。透明劫持在驱动层把这些进程的 TCP 出站连接重定向进代理池，程序本身完全无感。

```yaml
transparent:
  enabled: true
  driver: netfilter          # auto | netfilter（auto 等同 netfilter）
  process_whitelist: ["chrome.exe", "curl.exe"]   # 空 = 不劫持任何进程
```

**默认关闭，且白名单为空 = 不劫持任何进程。** 这是刻意的：进程级白名单是唯一安全的默认值，全局劫持很容易把系统更新、远程桌面、内网访问一起送进代理。

只有一条驱动实现，内置，不需要额外安装或授权文件：

| 驱动 | 原理 | 需要重启 | 验证状态 |
|---|---|---|---|
| `netfilter` | WFP/TDI 驱动在 connect 回调里改写目标地址 | 否 | **已端到端实测**：白名单内进程出口为代理 IP，白名单外仍是真实出口 |
| `auto` | `netfilter` 的别名 | 否 | 旧配置与面板写的就是这个值，因此保留 |

### 已移除：Proxifier（Winsock LSP）驱动

仓库里曾经有第二条驱动：Proxifier 的 Winsock LSP（`PrxerDrv.dll` + `PrxerNsp.dll`，通过
`\\.\pipe\proxifier` 命名管道通信）。它已经被**删除**，不是弃用。

删除的理由有两层，缺一层都不足以构成这个决定：

**一、它没生效过。** 2026-10-29 在真机上完整跑过一轮（装 LSP → 确认驱动 running → 发请求），结论是
**管道协议可用，但 LSP 从不主动调用它**，所以连接仍然直出，白名单形同无效。当时已验证为事实的部分：

| 项 | 结果 |
|---|---|
| LSP 注册进 Winsock 目录 | ✅ 5 条 catalog entry + 1 条 NSP |
| DLL 载入目标进程 | ✅ 28 个进程加载 `PrxerDrv.dll`（含 python/msedge/node） |
| 命名管道可连接 | ✅ `\.\pipe\proxifier` 可打开、可收发 |
| 协议布局正确 | ✅ 发 1332 字节探测包，收回 1020 字节 `fc 03 … [4]=01 [0x3f8]=01`，与参考实现逐字节一致 |
| 互斥体齐全 | ✅ `Global\ProxifierStd300Mutex`、`Global\Proxifier32Mutex1040`、`Global\ProxifierProcIdMutex<PID>` 均存在 |

仍然失败的环节：**LSP 从未 connect 到管道**（独立记录器监听期间连接数 0），因此拿不到请求，
`/api/driver/status` 的 `processes` 始终为空。要找出那个开关（LSP 凭什么决定“这次要问代理”），
需要一个装了正版 Proxifier 的对照环境，用 API Monitor / Process Monitor 抓 `PrxerDrv.dll` 读的
注册表键与文件。在没有对照环境的情况下继续盲试，代价是本机网络栈。

当时排查中修掉的真实缺陷（单看每一条都值得记下来）：漏拷 DLL（`InstallLSP.exe` 只写注册表、
不复制自身载荷）、`il`/`in` 退出码语义反了（**1 表示已安装**）、`l`/`n` 的退出码无意义（成功也非零）、
管道必须给 NULL DACL（否则 LSP 在客户端进程上下文里连接被拒）、缺 `Global\ProxifierProcIdMutex<PID>`、
位数判断错（64 位进程只读 System32）。这些都修对了，驱动依然不拦截——问题不在我们的代码里。

**二、它的代价不是零，而且不局限在本程序。** LSP 会被加载进**每一个创建 socket 的进程**，只要 Winsock
目录里有那条记录。风险在于目录项与 DLL 文件是两个独立的失效点：文件被删、目录项还在，新建 socket
会直接失败，影响的不是本程序而是整台机器（任何用到网络的程序）；反过来目录项被清、DLL 还在，
则是一堆死文件。一个从未生效的功能却要把 DLL 放进全机网络路径，不划算。

更直接的问题是可观测性：装上之后，一台机器上任意程序的网络异常都会多出一个嫌疑对象，而排查它
需要先知道“这台机器装过哪个 LSP”。`netsh winsock show catalog` 是唯一可靠的答案，这件事本身
对一个转发工具来说就是多余的负担。

> **一个诚实的边界**：本机同时装着 LSP 与正常网络时，实测 pi-web（127.0.0.1:30141）仍返回 200，
> 所以我没有把某个具体故障归因于它。这里的主张只是：它没有起到作用，却把 DLL 放进了全机网络路径，
> 而这两点加起来不值得保留。

**升级注意**：旧版本的配置里写着 `driver: proxifier`，启动时会自动改回 `netfilter` 并在日志与
面板里给出 warning（配置文件不会被拒绝，拒绝启动比报一条警告更糟）。**但本程序不会替你删已装的
LSP**：改动 `%SystemRoot%` 与 Winsock 目录比这个问题本身风险更大。清理步骤见下一节。

### 如果装过旧版 Proxifier 驱动

`/api/driver/status` 的 `warnings` 会列出仍在 `System32`/`SysWOW64` 里的 `PrxerDrv.dll`、
`PrxerNsp.dll`；面板的“驱动”页会把它作为红色提示显出来。手动清理（需管理员）：

```powershell
# 1. 删 Winsock 目录项。优先用旧版 InstallLSP.exe un（只动这一项）：
#    \\?\C:\ProgramData\ipproxy\driver\InstallLSP.exe un
#    没有那个文件了就用 netsh 复位（会清掉所有分层提供者）：
netsh winsock reset

# 2. 删残 DLL（文件被映射中时先重启再删）
Remove-Item C:\Windows\System32\PrxerDrv.dll, C:\Windows\System32\PrxerNsp.dll -Force
Remove-Item C:\Windows\SysWOW64\PrxerDrv.dll, C:\Windows\SysWOW64\PrxerNsp.dll -Force

# 3. 重启，然后确认已无 PROXIFIER 条目（应输出 0）
(netsh winsock show catalog | Select-String Prxer).Count
```

`netsh winsock reset` 会一并清掉其它分层提供者；如果机器上装了别的需要 LSP 的软件（VPN、杀软的网络防护），
优先用 `InstallLSP.exe un` 只卸载这一项。残留告警只检查 DLL 文件是否还在，**不检查 Winsock 目录项**——
后者要用 `netsh winsock show catalog` 自己看，务必看一遍：只有一个空目录项而 DLL 不存在时，新建 socket 会失败。

Netfilter 需要管理员权限加载内核驱动；驱动文件（`netfilter2.sys` + `nfapi.dll`）已 `go:embed` 进二进制，运行时释放到 `C:\ProgramData\ipproxy\driver\`，服务名 `ipproxy_nf`（与其它工具不冲突）。

**验证方式**：把 `curl.exe` 加进白名单，然后

```bash
curl --noproxy '*' http://httpbin.org/ip     # 出口变成代理 IP
powershell -c "(iwr http://httpbin.org/ip).Content"   # 不在白名单，仍是真实出口
```

**已知限制**：不接管 UDP，因此 DNS 查询不经过代理，可能暴露真实出口。面板上有明确提示。

## 代次刷新：60 秒有效期的两种处理方式

```yaml
refresh:
  mode: prefetch        # prefetch | strict
  generation_ttl: 60s   # 一批 IP 的有效期
  prefetch_lead: 10s    # 仅 prefetch
  strict_wait_timeout: 15s
```

- **`prefetch`（默认）**：到期前 `prefetch_lead` 秒拉取下一代。新旧短暂共存，请求永远不需要等待。
- **`strict`**：整代到期才拉，新 IP 到手前的请求挂起等待，最多等 `strict_wait_timeout` 后快速失败（HTTP 502 / SOCKS5 `rep=0x04`）。

两种模式下都有一条铁律：**代次到期只影响新连接，绝不切断已建立的隧道**。60 秒 TTL 不会掐死一个正在下载的请求。

## 可用性探测：为什么 SYN 只能做负向过滤

```yaml
probe:
  mode: tcp        # none | tcp | syn
  timeout: 800ms
  concurrency: 8
```

三种模式都能在面板上切换，每种旁边写着能证明什么、不能证明什么。

**一个必须说清的事实**：SYN 或 TCP 探测只能证明「这个 IP:端口 上有 TCP 监听」，**不能证明这个代理愿意转发**。实测数据很直接——某次自检的 3 个 IP 里，1 个 TCP 能连上但 `CONNECT` 返回 503，1 个 TCP 连不上，1 个真能用。SYN 探测会把第一个判成「可用」，假阳性率 33%，而这恰好是本场景最主要的失效模式。

因此代码里强制了三条规则：

1. 探测通过 **只** 用于把 IP 放进候选池，**绝不** 增加成功计数、**绝不** 提升健康分。
2. 探测失败 **只** 做降权，不直接淘汰（避免网络抖动误杀好 IP）。
3. 健康度只能由 `pool.Report` 的真实转发结果驱动。

**关于计费**：`tcp` 与 `syn` 是否计费取决于供应商按什么计费（请求 / 连接 / 流量），代码无法验证。面板上明确提示去供应商后台核对。如果只想要零风险，设成 `none`。

## 构建

```powershell
# 一键构建（自动找 gcc、构建前端、构建后端）
.\build.ps1

# 或分开做
cd web && npm install && npm run build    # 输出到 internal/webui/dist，被 go:embed
$env:CGO_ENABLED=1
$env:CC="C:\TDM-GCC-64\bin\gcc.exe"
go build -trimpath -ldflags "-s -w" -o ipproxy.exe ./cmd/ipproxy
```

**cgo 是 Netfilter 驱动的硬性要求**（`nf_init` 必须把 14 个 C 函数指针交给驱动，且 `NF_RULE` / `NF_TCP_CONN_INFO` 必须定义在 C 侧——`netfilter2.h` 用了 `#pragma pack(push, 1)`，在 Go 里按自然对齐重写会让 `ip_family` 和 `filteringFlag` 偏移错位，规则静默失效）。

TDM-GCC 默认静态链接 GCC 运行时，实测产物只依赖 `KERNEL32.dll` 与 `msvcrt.dll`，目标机器无需额外 DLL。`build.ps1` 会用 `objdump -p` 打印实际导入表并据此判断，不靠猜测。

`build.ps1` 有两种编码要求：**必须保存为 UTF-8 with BOM**，否则 Windows PowerShell 5.1 会按 ANSI 读取并解析失败。

## 附录：为什么不用 WinDivert

早期调研（`docs/archive/sunnynet-drivers.md`）评估过 WinDivert 方案，结论是它的标准用法要求在
用户态重写一遍 TCP 栈，维护成本远超收益；而把目标改写到 `127.0.0.1` 后回程包会变成 loopback，
WinDivert 官方明确说明**不捕获 inbound loopback**，因此还得自己做双边 NAT 与方向翻转注入。
最终改用了 Netfilter（驱动层改 `sockaddr`，不需要碰包）；当时还并行实现了一条 Proxifier LSP 路线，
它从未真正拦到连接，已删除（见上文「已移除：Proxifier（Winsock LSP）驱动」）。

那份文档已归档，作为**历史资料**保留：它是对参考实现（SunnyNet）源码的分析，其中的 Proxifier
协议偏移量已经不存在于本仓库代码里，但如果你将来想重新评估这条路，那些数字的出处仍然在这里。

## 本期不做

- **MITM 解密**：见上文「HTTPS 的重试深度」。
- **WinDivert**：见附录「为什么不用 WinDivert」。
- **UDP 全量接管**：不碰 UDP，DNS 直连（面板标注泄漏点）。
- SOCKS5 `BIND` / `UDP ASSOCIATE`（明确回 `0x07`）。
- 多用户配额、按域名分流、托盘 GUI、配置加密。
