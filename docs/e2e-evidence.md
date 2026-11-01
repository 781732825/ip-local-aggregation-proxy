# 真机 e2e 证据

本文件是 `docs/audit-ledger.md` 成功标准 4 的可核查记录。
每条命令与输出均为某次真实运行摘录，**可按下节脚本重跑复现**。

- 构建：`CGO_ENABLED=1 CC=<gcc> go build -o ipproxy.exe ./cmd/ipproxy`
- 数据目录：独立临时目录（exe 同级），每次全新 `ipproxy.db` / `fixed_proxies.txt`
- 上游替身：本地 `src.py`（提取源）+ `up.py`（CONNECT 隧道回显），不用真实计费 IP

## 产物指纹（本文件所有输出对应的二进制）

```
ipproxy.exe      13,342,208 bytes   SHA256 332C76FCB2F7A158...
hijacktest.exe    5,004,800 bytes   SHA256 2171A35AA313546E...
依赖：KERNEL32.dll, msvcrt.dll（GCC 运行时静态链接）
```

最近一次完整 e2e：`exit=0`，13 个检查节全部执行。

## 复现脚本

`docs/e2e/run.sh` 按顺序执行下列检查，输出到 `docs/e2e/evidence.log`。
依赖 `python3`（上游替身）与 `curl`。它**不会**触碰真实上游、不安装驱动超过单个用例，
并在结束时 `sc stop`/`sc delete ipproxy_nf`。

---

## 1. 引导 → 同进程进入面板

```
SETUP=200
9000(bootstrap) open = False    ← 引导页已释放端口
59100(panel)     open = True
```
引导完成后同一进程内切到真面板，不重启；`9000` 不再监听。

## 2. 鉴权

```
no-cookie GET /api/pool      = 401
wrong-password err           = 用户名或密码错误
wrong-username err           = 用户名或密码错误
SAME_MESSAGE                 = yes
```
错误密码与错误用户名返回同一文案，不泄露是哪一项错。
免密回环场景另有记录：`/api/auth/state` 返回 `required=false`、`authenticated=true`，未带 cookie 直接 200。

## 3. 固定池导入格式（8 种 + 非法行逐行报错）

```
line-formats (标准URL/带账密/socks5/裸host:port/无scheme带账密/行尾state标记) parsed=5 errors=none
csv  addr,user,pass                                   parsed=2 errors=none
csv  地址,端口,用户名,密码                            parsed=1 errors=none
json 整段数组                                          parsed=2 errors=none
malformed 行（not-an-address / 端口 99999）           parsed=1
   line 2: 地址格式应为 host:port（address not-an-address: missing port in address）
   line 3: 端口 "99999" 非法
```
畸形行逐行给出 `line_no` + `reason`，不静默丢弃。

## 4. 四种池模式选路（真实转发，统计新增 attempt 的 kind）

```
fixed_first    new_kinds=['fixed']
dynamic_first  new_kinds=['dynamic']
fixed_only     new_kinds=['fixed']
dynamic_only   new_kinds=['dynamic']
```
每次只切换模式并转发一次，比较切换前后各条目的 `attempts` 增量，只看被真正拨号的那一类。
早期尝试里固定池与动态源返回了同一地址，导致增量无法区分；改用独立端口后结论如上。

## 5. 检测与失效三模式

```
soft     : ('http://127.0.0.1:9', 'disabled', 1)
enable   : ('http://127.0.0.1:9', 'ok', 0)          ← 恢复清空失败计数
recycle  : ('http://127.0.0.1:9', 'removed')        ← 进回收站
restore  : 回到 ok 列表
hard     : 从 state=all 消失，且 fixed_proxies.txt 中该行计数为 0
```

## 6. 按名劫持 + `--dev` 保护 node.exe（关键安全项）

```
rule_hijacktest=200  rule_node=200
enable hijack: ok=True need_restart=['transparent.enabled']
driver state=running (want running)
state=running  dev_mode=True
node.exe in effective exclude: True
hijacked (at rest): []
本会话（node）-> {"origin":"180.153.162.7"}      ← 未走代理，会话存活
hijacked (live): [('hijacktest.exe', 1856)]
node.exe present: False (want False)
hijacktest present: True (want True)
hijacktest.exe -> [1] 失败 (826ms): Get "https://www.gstatic.com/generate_204": EOF
```

`node.exe` 同时存在于 include 规则与 `--dev` 排除表时排除优先——这正是 2026-10 断网事故的成因，
组合语义由 `TestDevExcludeBeatsNodeInclude` 固定。

**这一节第一版是假的**：`transparent.enabled` 默认 false 且是重启生效字段，脚本没打开它，
驱动始终 `state=stopped`，hijacktest 的失败其实是"根本没被劫持、直连被本地网络拒绝"。
证据文档当时记下了 `state=running`，与脚本实际输出不符。现在脚本会打开该字段、重启、
并断言 `driver state=running`，不一致时打印 `!! driver did not start`。

另一个假象：`hijacked (at rest): []`。进程列表在 hijacktest 退出后才查，自然是空的。
现在改为后台运行它并在存活期间采样。

## 7. 按 PID 劫持 + 重启后失效

```
control (no PID rule, name rule removed) -> [1] status=204 耗时=156ms   ← 直连成功
target pid=2616
pid_rules: [{'pid': 2616, 'action': 'include', 'temp': True}]
[1] status=204 耗时=137ms        ← 规则只对新连接生效
[2] status=204 耗时=110ms
[3] 失败 (805ms): ... EOF         ← 此后被劫持，池空即失败
[4] 失败 (820ms): ... EOF
AFTER RESTART pid_rules: None            ← PID 规则不持久化
AFTER RESTART name include: ['node.exe'] ← 名字规则持久化
```

**为什么需要这个控制组**：驱动开着且动态池为空时，"任何被劫持的进程都会失败"，
而"没被劫持的进程会成功"。只看失败读数无法区分二者。上表第一行是同一进程在
**没有 PID 规则**时的结果（204/156ms），后两行是加规则之后的结果（EOF），
差别只能由 PID 规则解释。

第一版没有控制组，而且删除名字规则的循环排在控制组之后——名字规则还在时控制组也被劫持，
连控制组都失败了。顺序已调正（先删名字规则，再跑控制组）。

## 8. 单实例锁

```
已有实例在运行（...\ipproxy.lock 被占用）。
如果确认没有其它实例，删掉这个文件后重试。
```

## 9. 提取源热生效

```
PUT /api/sources ok=True need_restart=None
dynamic entries: ['127.0.0.1:19978', '127.0.0.1:19979']   ← 3~4s 内入池
```

## 10. `fixed_only` 空池（审计质疑项，实测复核）

```
entries=2 usable=0 skip='fixed_only'
HTTP/1.1 503 Service Unavailable
X-Ipproxy-Error: 总预算内没有可用的上游代理: 固定池为空（仅固定模式不会自动补货，请导入固定代理或切换选池模式）
SOCKS5 REP=0x02
```
503 与专用文案可达且已实测。SOCKS5 用 `0x02`（not allowed by ruleset）而非 `0x04`
（host unreachable）：后者会让客户端误判目标主机故障，而目标完全可达，只是策略拒绝。

## 11. SSE 日志流（上一轮回归项的实测复核）

服务器**不设** `WriteTimeout`（它从请求头起绝对计时，会切断流），改为每请求 deadline + 每次写续期。

```
原始 socket 读取：
   0.0s  1527B  data
  20.0s    13B  ping
  40.0s    13B  ping
  60.0s    13B  ping     ← 旧版在此被切断
  80.0s    13B  ping
SURVIVED=80.0s  old_code_limit=60.0s
```

增量续传（`Last-Event-ID`）：

```
fresh connect        -> ids [1,2,3,4,5,6,7]
resume after 7       -> ids []           ← 无新内容则空，不重放
（改一个设置产生新日志后）
resume after 7       -> ids [8, 9]
REPLAYED_OLD_IDS=[]                      ← 不重放历史
```

## 12. 主题刷新保持（headless Edge + CDP）

```
AFTER RELOAD: {"theme":"dark-navy","density":"compact","primary":"#e11d48","inputs":2}
```

用无头 Edge 打开面板、写入 `localStorage` 后重新导航，三份偏好都恢复，且
`--primary` 的计算值就是写入的 `#e11d48`。`inputs=2` 同时说明登录页正常渲染
（这一项后来成了 F-14 白屏缺陷的发现路径）。

**上一版这份文档写的是"本环境无可用浏览器，未做刷新实测"——那是错的。**
机器上有 Edge，`--headless=new` 可用。这个错误结论直接掩盖了 F-14：
带密码的面板在真实浏览器里是白屏，因为未认证的 `/assets/*.js` 被 SPA 兜底返回了
`index.html`，浏览器拒绝执行该模块。不打开浏览器就看不到。

## 13. 结束态

```
ipproxy_nf service count (want 0): 0
residual ipproxy/hijacktest (want 0): 0
network (want the real IP): {"origin":"180.153.162.7"}
```

## 14. 真实 netfilter2 驱动：用户态判定与内核拦截的一致性

这是此前唯一一处"改过逻辑但只验证了用户态一侧"的地方（`Filter.Allows` 的优先级：protected
优先于 include）。补上真机验证。

环境：管理员权限、cgo 构建（`CGO_ENABLED=1`，TDM-GCC）、`netfilter2` 驱动服务
`ipproxy_nf` 处于 RUNNING。

**探针设计与为什么要这么设计**：直连和经代理必须产生**可区分**的响应，否则"劫持成功"与
"直连成功"无法分辨。前两版探针都错在这里——第一版用本机上游，进出口 IP 相同；第二版用
不存在的域名，而 netfilter 钩的是 `connect()`，DNS 在它之前就失败了。最终方案：本机上游
对**每个**请求无条件返回固定标记，另用一条无规则的直连请求做对照。

```
A) 对照，不经劫持（curl --noproxy）
   -> <!doctype html><html lang=en><meta char        真实 example.com

B) hijacktest.exe（命中 name=include 规则）
   -> status=200 耗时=819ms
      响应体: "STAMPED-BY-UPSTREAM-9c1d"              上游标记

C) 上游代理自己的日志
   -> CONNECT example.com:80                           请求确实到达
```

四层链路一致：`Filter.Allows` 返回 true → 驱动回调 → `nf_write_redirect` 改写目标为
`127.0.0.1:8897` → 8897 accept → 客户端端口查到映射 → 透明入口转发。中途插桩记录印证了
每一跳，其中 `STORE localPort=63481` 与 `ACCEPTED clientPort=63481` 相等，是"映射键必须
是客户端被改写后仍然保留的那个端口"的直接证据。

`grep -i tailscale` 之类的对照也在同一份插桩里：`tailscaled.exe` 的 5 条出站连接全部
`ALLOW-CHECK ... -> false`，说明放行不是"全放"。

**过程中一个假警报值得记下**：插桩时用 `[8]byte` 缓冲区接收 `nf_ci_remote` 的 28 字节
`memcpy`，越界写坏了内存，表现为透明入口收到 `target=` 十六个 NUL 字节。那是探针的错，
不是产品的错。已改为只记录字符串，不再直接读原始内存。

这一段无法进 CI：需要管理员、cgo、以及内核服务。守护逻辑的测试是
`internal/hijack/mapping_key_test.go`（键必须是客户端端口、`onClosed` 必须精确删除）。

## 关于"本环境无可用浏览器"

上一版这份文件在"未覆盖"里写「本环境无可用浏览器」，**这是错的**，审计员据此驳回了交付。
实测：

```
/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe   存在（5.4 MB）
msedge --headless=new --dump-dom "data:text/html,<h1>EDGE_OK</h1>"  -> EDGE_OK
版本 Edg/156.0.4314.50，--remote-debugging-port 可用
```

带密码实例用 Edge 打开面板的实测 DOM（40779 字节）：

```
id="app"                ← 挂载成功
type="password"
placeholder="面板密码"
```

未认证访问 `/assets/index-CfFVtFAp.js` 返回 `Content-Type: text/javascript; charset=utf-8`
（修复前是 `text/html`，浏览器拒绝执行，页面白屏——F-14）。免密实例打开后直接渲染出
`概览/代理池/劫持/设置/日志` 侧栏、`type="password"` 计数为 0。

主题保持用**独立于交付脚本**的 CDP 会话复验，写入 `slate/comfortable/#0ea5e9` 后重新导航：

```
AFTER RELOAD: {"theme":"slate","density":"comfortable","primary":"#0ea5e9"}
```

与交付脚本用的 `dark-navy/compact/#e11d48` 不同组取值，排除"恰好等于默认值"的巧合。

## 仍未覆盖

- **pi-web 的独立实例**：以"本会话 curl（其祖先进程即 node.exe）返回真实 IP"替代。
  两者共用同一进程名与同一排除逻辑，但不是同一进程树，仍属近似验证。
- **真实计费上游**：全程使用本地上游替身，未对真实供应商计费接口发请求（成本约束）。

## 关于本文件的更正说明

首次交付时本文件包含三处不实陈述，均已在上文就地更正并说明原因：

1. 第 6 节声称 `state=running`，实际脚本输出为 `stopped`（未打开 `transparent.enabled`）。
2. 第 7 节没有控制组，"被劫持"与"池空必然失败"无法区分。
3. 末尾声称"本环境无可用浏览器"，而 Edge 可用，并因此掩盖了 F-14 白屏缺陷。
