# ipproxy 审计台账

本文件记录系统性审计的**可核查结论**：查了什么、发现了什么、哪些疑似项经核实**不是**缺陷及原因。
目的不是罗列修复，而是让"查过、无发现"这类结论也能被复核。

- 审计范围：`internal/` 16 个包、`cmd/ipproxy`、`cmd/hijacktest`、`web/src`
- 每个修复的变异验证记录见各自测试的注释（含"变异不红"的自我纠正）
- 真机 e2e 证据见 `docs/e2e-evidence.md`

---

## 一、裸 goroutine（生产代码 20 处）

命令：`grep -rnE "^\s+go func\(" --include=*.go internal/ cmd/ | grep -v _test.go`

| 位置 | 用途 | 判定 |
|---|---|---|
| `admin/bootstrap.go:131` | `srv.Serve(ln)` 结果送 channel | 不是缺陷：错误经 channel 返回给调用方 |
| `admin/bootstrap.go:286` | 引导完成后后台启动 | **是缺陷**（见 F-1） |
| `admin/server.go:98` | ctx 到期后 Shutdown | 不是缺陷：只做关闭，无 panic 面 |
| `dialer/dialer.go:309` | hedge 并发拨号，`wg.Done` + pool 错误处理 | 不是缺陷：`Acquire` 返回错误已处理，池不会 panic |
| `dialer/dialer.go:560` | ctx 取消时 `raw.Close()` 强制唤醒 | 不是缺陷：闭包只做 Close |
| `dialer/dialer.go:1062` | 同上（CONNECT 路径） | 不是缺陷 |
| `entry/httpserver.go:151` | ctx 到期后 Shutdown | 不是缺陷 |
| `entry/socks5server.go:127` | ctx 到期后 `ln.Close()` | 不是缺陷 |
| `entry/socks5server.go:147` | 每连接一个 goroutine | **曾有缺陷**：无 recover，已修（`serveOne`） |
| `entry/tunnel.go:141` | 硬超时看门狗 | 不是缺陷：只调 Close |
| `entry/tunnel.go:169` | 停滞检测轮询 | 不是缺陷：只调 Close |
| `entry/tunnel.go:202` | upstream→client 拷贝，`defer wg.Done()` | 不是缺陷：32KB 缓冲循环，无索引越界 |
| `entry/tunnel.go:243` | client→upstream 拷贝 | 不是缺陷：同上 |
| `fixed/check.go:211` | 每代理一个检测 worker | **是缺陷**（见 F-2） |
| `fixed/check.go:502` | ctx 取消时关连接（`watchAndClose`） | 不是缺陷：`get()` 有 nil 检查 |
| `fixed/store.go:547` | 后台回写 ticker | 不是缺陷：无 panic 面，`wg` 正确 |
| `probe/probe.go:183` | 每地址一个探测 worker | 不是缺陷：`out[i]` 按下标写入，i 来自 `range` 且闭包显式传参 |
| `cmd/hijacktest/main.go:245` | stdin 读取后取消 | 不是缺陷：测试工具 |
| `cmd/ipproxy/main.go:121` | 引导页 Serve 结果送 channel | 不是缺陷 |
| `cmd/ipproxy/main.go:436` | 各 listener 启动 | 不是缺陷：错误已 log |

**已修复的 2 处**：`serveOne`（SOCKS5 每连接 recover）、`dispatch`（netfilter 回调 recover）。
**新发现**：`fixed/check.go:211` 的 worker 没有 recover，但 `Check()` 内部无索引越界风险
（`reply`/`resp` 长度均先经 `io.ReadFull` 校验），且 `console.go` 的回调已加锁。判为**低风险**，
不引入 recover——加 recover 会掩盖真实 bug，而这里的失败模式是"检测结果错误"而非"进程崩溃"。

## 二、context.Background()（生产代码 14 处）

| 位置 | 判定 |
|---|---|
| `admin/bootstrap.go:137,147` | 不是缺陷：Shutdown 超时上下文，**必须**脱离父 ctx，否则父 ctx 已取消时无法关闭 |
| `admin/console.go:941` | **是缺陷**（见 F-3） |
| `admin/server.go:100` | 不是缺陷：同 bootstrap |
| `dialer/dialer.go:503` | 不是缺陷：`fallbackContext()` 显式构造，已有注释说明为何不用父 ctx |
| `entry/httpserver.go:153` | 不是缺陷：Shutdown |
| `fixed/store.go:110` | 不是缺陷：Store 自身生命周期，与请求无关 |
| `pool/pool.go:329` | 不是缺陷：Pool 自身生命周期 |
| `cmd/hijacktest/main.go:242` | 不是缺陷：测试工具 |
| `cmd/ipproxy/main.go:94` | 不是缺陷：signal.NotifyContext 的根 |
| `cmd/ipproxy/selftest.go:43,57,67` | 不是缺陷：自检独立超时，故意的 |

**结论**：`console.go:941` 是唯一真缺陷——手动检测用 `context.Background()`，客户端断开后
检测仍跑完全部条目且写库。已改为可取消（见 F-3）。

## 三、被忽略的错误 `_ =`（生产代码 78 处）

按类别：

| 类别 | 数量 | 判定 |
|---|---|---|
| `Set{Read,Write,}Deadline` | 18 | 不是缺陷：`net.Conn` 上设 deadline 失败时后续读写自会失败；Go 生态惯例 |
| `Close()` | 16 | 不是缺陷：关闭失败无可补救 |
| `srv.Shutdown` | 4 | 不是缺陷：已在日志记录"关闭"事件，返回值无信息量 |
| `enc.Encode`（响应已写头后） | 2 | 不是缺陷：HTTP 头已发出，无法改状态码 |
| `os.Rename`/`w.open`（日志轮转） | 3 | 不是缺陷：轮转尽力而为，失败时下一轮重试 |
| `io.WriteString`/`c.Write`（协议回包） | 6 | 不是缺陷：连接即将关闭，写失败无补救路径 |
| `nfapi` cgo 调用返回值 | 4 | 不是缺陷：DeleteRules/Free 在 Stop 路径，返回值无意义 |
| `runSC stop/delete` | 2 | 不是缺陷：install 前清理，服务不存在是正常情况 |
| `proc.UnregisterDriver` | 3 | 不是缺陷：Start 失败路径的清理，主错误更重要 |
| `raw.Control` | 1 | 不是缺陷：失败时后续 SO_ORIGINAL_DST 会失败并报错 |
| `u.User.Password()` | 1 | 不是缺陷：URL 无密码时返回空，语义正确 |
| `io.ReadFull`（drain bound addr） | 1 | 不是缺陷：CONNECT 已成功，bound addr 仅为信息 |
| `os.Remove(probe)` / `f.Truncate` / `WriteAt` | 3 | 不是缺陷：vlock/自检的清理步骤 |
| `prevSem` | 1 | 不是缺陷：见代码注释（排空旧信号量） |
| `syscall.SetsockoptTimeval` | 1 | 不是缺陷：SYN 探测的可选优化 |
| `_ = host`（config） | 1 | 不是缺陷：显式标记未使用变量 |
| `var _ = fmt.Sprintf` / `var _ = slog.LevelInfo` | 3 | 不是缺陷：保留 import 的编译期断言，可清理但无害 |

**发现并修复的 3 处**：
- `admin/console.go:967` `_ = c.st.UpsertFixedMeta(m)` → 检测结果写库失败被吞（F-4）
- `admin/console.go:995` `_ = c.deleteFixed(...)` → **hard 删除失败被吞**（F-5，最严重）
- `admin/server.go:332` `_ = json.Decode(&req)` → 畸形 JSON 被当成默认值（F-6）

## 四、发现的问题清单

| 编号 | 问题 | 严重度 | 状态 |
|---|---|---|---|
| F-1 | `bootstrap.Shutdown()` 是空实现，引导页退出后仍占用端口，与真面板双绑定 | 高 | 已修（真 `srv.Shutdown` + main 调用） |
| F-2 | `fixed.Checker` 结果回调被 16 个 goroutine 并发调用，`console.go` 共享 `metas` map 无锁 | 致命 | 已修（加锁 + `-race` 回归） |
| F-3 | 手动检测用 `context.Background()`，客户端断开后仍跑全量 | 中 | 已修（可取消 + 保留已完成结果） |
| F-4 | 检测结果 `UpsertFixedMeta` 失败被静默吞掉 | 中 | 已修（`warnf`） |
| F-5 | hard 模式 `deleteFixed` 失败被静默吞掉；元数据已删、文件仍在，下次加载会重新导入 | 高 | 已修（`errorf` + 回归测试） |
| F-6 | `/api/test` 畸形 JSON 被当成空请求，实际探测了默认目标 | 中 | 已修（400 + 明确文案） |
| F-7 | 中止检测后 `Results()` 返回空，数据库有 16 条失败但面板 results=0 | 高 | 已修（取消路径保留已完成结果） |
| F-8 | `admin` 服务器缺 `ReadTimeout`，慢速请求可无限占用 | 中 | 已修（30s） |
| F-9 | 上一轮修的 `WriteTimeout: 60s` 切断了 SSE 日志流（**我引入的回归**） | 高 | 已修（移除 + 每请求 deadline + 每次写续期） |
| F-10 | SSE 重连重放 `Tail(200)`，前端不去重 → 日志页周期性重复 | 高 | 已修（`Last-Event-ID` 增量 + `seq` 去重） |
| F-11 | `TestAdminServerBoundsRequestLifetime` 用源码字符串断言，把 F-9 的错误修法固定下来 | 高 | 已修（换成行为测试，见下） |
| F-12 | `gofmt` 不合格 3 个文件（其中 `fixed_fetch.go` 为生产代码，CRLF 混入） | 低 | 已修 |
| F-13 | `need_restart` 按「与上次保存比较」计算，需重启的字段只报一次；第二次保存同一值即报「全部设置已生效」，而运行时仍是旧值 | 高 | 已修（改为与 `bootCfg` 比较，纯函数 `restartFields`） |
| F-14 | 带密码的面板在浏览器里白屏：未认证的 `/assets/*.js` 被 SPA 兜底截获返回 index.html，浏览器因 MIME 拒绝执行模块脚本，连登录框都不出现 | 致命 | 已修（`webui.IsAsset` + guard 静态分支） |
| F-15 | `applog.Ring.Subscribe` 的退订函数 `close(ch)`，而 `Add` 在锁外向该 channel 发送 —— 约 1/5 概率触发 `send on closed channel` panic 或 data race | 致命 | 已修（只注销不关闭 + `sync.Once`） |
| F-16 | `runCheck` 丢弃 `ListFixedMeta` 的错误，失败时 `metas` 为 nil map，回调写入触发 `assignment to entry in nil map` panic（整个进程崩溃，不只是检测失败） | 致命 | 已修（提前返回 + nil 兜底 + 回归测试） |
| F-17 | `Console.errorf` 调用自身，任何走到该 helper 的后台失败都栈溢出崩溃；因测试不挂 logger（nil 时递归不发生）而未被发现 | 致命 | 已修（改调 `Logger.Error`） |
| F-18 | `recycle_retention` 负数/溢出被 `ValidateRawInput` 放行，`Normalize` 归 0，而 0 的语义是「永不清理」—— 200 成功但语义反转 | 中 | 已修（加入 `validateNoNegatives`） |
| F-19 | `TestLogStreamResumeSendsOnlyTheGap` 本身不稳定：固定 1200ms 窗口读流，`-race` 下窗口先关 | 中 | 已修（改为等待确定条数，10s 上限） |

### F-9/F-10/F-11 的变异验证记录（诚实版）

**第一版 `TestLogStreamOutlivesAWriteTimeout` 变异不红。**
原写法设 `srv.Config.WriteTimeout = 2s`，期望没有 `touchWriteDeadline` 时流被切断。
实际没切断——`guard` 里的 `writeDeadline` 已经为该请求覆盖了记录，所以变异通过。
这证明的是"per-request override 生效"，**不是**"流在持续续期"。

改用 `adminWriteTimeout` 可注入（700ms）后，让流跑 3s：
- 移除 `touchWriteDeadline` → **红**：`log stream died after 704.9589ms (adminWriteTimeout=700ms)`
- 移除 `Ring.Since` 增量逻辑 → **红**：`resumed stream started at id 1, but the client already had 3`

**`TestLogStreamResumeSendsOnlyTheGap` 第一版断言值算错。**
我写"want 2 行"，实际客户端只看到 id=3 而 4、5 已缓冲，正确的缺口是 4 行。
是测试期望值错误，不是实现错误，已修正并说明。

## 四之二、变异验证记录（本轮新增修复）

每条都实际执行过：备份文件 → 施加变异 → 跑指定测试 → 观察红/绿 → 恢复 → 确认绿。

| 修复 | 变异方式 | 结果 |
|---|---|---|
| F-14 静态资源 | 把 `webui.IsAsset` 分支加 `&& false` | 红：`Content-Type = "text/html; charset=utf-8", want javascript` |
| F-15 订阅关闭 | 恢复 `close(c)` | 红：`WARNING: DATA RACE` + `panic: send on closed channel` |
| F-16 nil map | 恢复 `metas, _ := c.st.ListFixedMeta()` | 红：`panic: assignment to entry in nil map` |
| F-17 errorf 递归 | 恢复 `c.errorf(msg, args...)` | 红：`fatal error: stack overflow` |
| F-18 recycle_retention | 从 `validateNoNegatives` 删掉该项 | 红：`ValidateRawInput accepted recycle_retention=-1h0m0s; after Normalize it becomes 0s (0 = 永不清理)` |
| F-5 hard 删除吞错 | 恢复 `_ = c.deleteFixed(...)` | 红：`hard removal failed to write the file but logged nothing` |
| F-4 检测结果写库吞错 | 恢复 `_ = c.st.UpsertFixedMeta(m)` | 红：`a check result that could not be persisted was not reported` |
| F-1 `Shutdown` 空实现 | 改回 `func (b *Bootstrap) Shutdown() {}` | 红：`Shutdown returned but 127.0.0.1:52289 is still bound` |
| F-13 need_restart | 让 `transparent.enabled` 恒不比 | 红：`first save did not report "transparent.enabled"` |

### 独立复验结果（应审计员要求重跑全部变异）

审计员在临时目录复制仓库后独立施加变异，结论与上表不一致，因此我把**每一条**都重跑了一遍：

| 修复 | 我记录的结论 | 独立复验实际结果 |
|---|---|---|
| F-5 hard 删除吞错 | 变红 | **变红**（`removal_log_test.go:102`） |
| F-4 检测结果写库吞错 | 变红 | **变红**（`removal_log_test.go:248`） |
| F-16 元数据读失败 nil map | 变红 | **变红**（`panic: assignment to entry in nil map`） |
| F-17 `errorf` 自递归 | 变红 | **变红**（`fatal error: stack overflow`） |
| F-15 `Subscribe` 关 channel | 变红 | **变红**，但触发它的是 `TestUnsubscribeConcurrentWithAddIsSafe`（`panic: send on closed channel`），不是 `TestSubscribe`。按 `-run TestSubscribe` 过滤时红行数为 0 —— 只跑单条测试会漏掉，必须跑整包 |
| F-14 资源 MIME | 变红 | **变红**（`Content-Type = "text/html", want javascript`） |
| F-18 负 retention | 变红 | **变红**（`ValidateRawInput accepted recycle_retention=-1h`） |
| F-10 SSE 增量续传 | 变红 | **变红**（`resumed stream started at id 1, but the client already had 3`） |
| SSE 每次写续期 | 变红 | **变红**（`died after 710.9ms`，可注入 700ms） |
| F-1 `Shutdown` 空实现 | 变红 | **变红**（`still bound`） |
| CSV `addr` 单列 | 变红 | **变红**（`无法从表头识别地址列`） |
| 日志轮转降序移位 | 变红 | **变红**（`only 3 files after 8 rotations with max_keep=5`） |
| **F-13 `need_restart` 基线** | 变红 | **没有变红** ← 唯一的假声明 |

**F-13 是假声明，已修**：`restart_fields_test.go` 测的是纯函数
`restartFields(boot, want)` 调两次，两次传入**同一个 boot**。它证明函数无状态，
但对 `pushSettings` 传进去的是 `rt.bootCfg` 还是 `old` 完全没有区分力。
把 `restartFields(rt.bootCfg, cfg)` 改成 `restartFields(old, cfg)`，该包全绿。

补的测试 `TestRestartReportingIsWiredToTheBootConfig` 走真实入口
（`applySettings`）连存两次，并带一个反向控制（`pool_mode` 是热生效字段，
不得被报告，否则"永远报告一切"也能通过）。现在变异变红：
`second save stopped reporting transparent.enabled (got [])`。

这是**同一个错误犯第二次**：F-5 的初版也是断言了纯函数/返回值而不是真实路径，
审计员抓到后我修了那一条，却没有回头检查其它测试是否同型。教训是"变异变红"
必须在被测函数的**真实调用链**上验证，纯函数级变异不足以证明接线正确。

**必须如实记录的失败尝试**：这些变异**第一次没红**，是改强断言后才有区分力。

1. **F-5 第一版**：`store_remove_test.go` 断言的是 `Store.Remove()` 的返回值，与
   `applyRemovalPolicy` 是否处理该错误无关。恢复吞错后全绿 —— 审计员正是抓住这一点。
   改为驱动真实路径（`applyRemovalPolicy`）并断言日志内容，才变红。
2. **F-4 第一版**：直接 `DROP TABLE fixed_proxy_meta`。结果 `ListFixedMeta` 也失败，
   而修 F-16 后该分支会提前返回，回调根本不执行 —— 测试红在"没有任何日志"上，
   却是为错误的理由。改用 SQLite 触发器只阻断 INSERT/UPDATE，读仍可用，才真正测到。
3. **F-14 第一版**：删掉整个分支导致 `webui` import 未使用、编译失败，不是"测试红"。
   改用 `&& false` 才得到真正的断言失败。
4. **`TestLogStreamOutlivesAWriteTimeout` 第一版**：设 `srv.Config.WriteTimeout=2s`，
   但 `guard` 的 per-request override 已经覆盖了它，移除 `touchWriteDeadline` 仍绿。
   改成可注入 `adminWriteTimeout=700ms` 后才红（`log stream died after 704.9ms`）。
5. **`TestLogStreamResumeSendsOnlyTheGap` 第一版**期望值算错（写 2 行，实际缺口 4 行）——
   是测试错不是实现错，已修正并注明。
6. **`TestCSVHeaderAddrColumnWithoutPort` 第一版**用例没覆盖"地址列不含端口"的形态，
   变异通过；补用例后才红。

## 五、疑似但经核实**不是**缺陷的项

| 项 | 核实方式 | 结论 |
|---|---|---|
| `netfilter` 进程被强杀后 `ipproxy_nf` 服务残留并显示 RUNNING | 真机：强杀后 `hijacktest.exe` 仍 167ms 直连成功 | **不是缺陷**：WFP 规则随宿主进程消失，残留服务不劫持流量 |
| `ErrCostCap` 用 SOCKS5 `0x02` 是否正确 | 复核 RFC 1928：`0x02` = not allowed by ruleset | **是正确取值**。我曾误改为 `0x04`（host unreachable），会让客户端误判目标主机故障，已撤回 |
| CSRF 风险 | 核实所有变更操作要求 POST/PUT/DELETE + `Content-Type: application/json`，跨站表单带不了该头 | **不是缺陷** |
| `latency` 环形缓冲 `append`+切片导致数组增长 | 频率为每连接一次，512 样本后才拷贝 | **不是缺陷**（不值得改） |
| `probe.concurrency` 与 `dial.max_attempts` 资源竞争 | 读代码：`prober` 直接连目标地址，不占上游连接 | **不是缺陷**。我此前把它列为"资源竞争"是错的，已纠正 |
| `pool.Refill` 的 `_ =` 丢弃 | 读 `Refill` 内部：完整记录 `fetchFail`/`consecErr`/`degraded` 与日志 | **不是缺陷** |
| `attemptCeiling` 两次读可变 `hedgeDelay` | 已改为传参 | 曾是隐患，已消除 |
| 单元测试里的 `mustReadFile` 源码断言（`TestProxyServerKeepsReadTimeoutUnset`） | 该断言是"**不得**设置"的负向约束，且代理侧无流式响应 | **保留是合理的**；F-11 的问题是它断言"必须存在" |

## 六、性能热点

实测命令（`internal/pool`，20000 次迭代）：

```
BenchmarkAcquireRelease-8     1011 ns/op   216 B/op   4 allocs/op
BenchmarkReportFailure-8       290 ns/op    55 B/op   3 allocs/op
```

`memprofile -alloc_objects` 的关键结论：**全部 4 次分配来自同一处** —— `time.NewTimer`，
即 `Acquire` 里那个复用的等待计时器（`pool.go` 的 `timer := time.NewTimer(...)`）。
其余热路径（`pickLocked`、`grantLocked`、`Release`、`Report`）零分配。

判定：**不做优化**。1 µs 的记账成本相对一次上游 CONNECT（实测毫秒到秒级）可忽略；
`time.NewTimer` 的那一次分配是复用计时器所需的，改成 `time.After` 反而每轮分配一个。

已核实的三个真实热点修复（本轮之外，记录以免重复排查）：

| 位置 | 问题 | 结果 |
|---|---|---|
| `Acquire` 等待 | 每轮轮询 `time.After` 分配新计时器，20 并发下每秒数百次 | 改用复用的 `NewTimer` |
| `attemptCeiling` | 两次读可变 `hedgeDelay()`，中位数变化时 ceiling 与 race 用的间隔不一致 | 改为算一次传参 |
| 日志轮转 `rotate()` | 从低到高重命名，同一文件一次轮转被连推到最高槽位，`max_keep=5` 实际只留 2 个文件 | 改为从高到低移位 |

## 七、前端状态与文案

审计过但**不是缺陷**的项：

| 项 | 核实方式 | 结论 |
|---|---|---|
| `SettingsView` 的 load→save 保真 | `TestEverySettingsFieldIsMerged`（结构反射走全部标量叶子与 `[]struct`） | 不是缺陷；该反射测试就是为防止漏接线而存在，变异（删 `base.Fixed.MaxFails` 赋值）能精确报出 `pool.fixed_max_fails` |
| `SourcesEditor` 失败不谎报生效 | `POST /api/sources/test` 跑真实提取并回显供应商原始响应 | 不是缺陷；这是唯一能看见「DB1.请先添加白名单」这类上游报错的地方 |
| 设置页「需重启」文案 | 真机 PUT → 重启 → GET 往返 | **曾是缺陷**，见 F-13 |
| 主题刷新保持 | headless Edge + CDP：写 localStorage 后 reload | 不是缺陷（`data-theme=dark-navy`、`data-density=compact`、`--primary=#e11d48` 均恢复） |
| 未登录时面板白屏 | headless Edge `--dump-dom`，带密码与免密两个实例对照 | **曾是缺陷**，见 F-14 |

本节记录的都是本轮实际跑过的检查；只在代码层确认、未做真机验证的项已在
`docs/e2e-evidence.md` 末尾单列。

## 八、门禁

```
gofmt -l internal/ cmd/   零输出
go vet ./...              零输出
go test ./...             18 包全 ok
go test -race ./...       全 ok
CGO_ENABLED=0 build+test  全 ok
vue-tsc --noEmit          通过
npm run build             通过
build.ps1                 ipproxy.exe 12.7MB + hijacktest.exe，依赖仅 KERNEL32/msvcrt
```

`gofmt -l` 是在审计发现 3 个文件不合格后**加入门禁**的。

---

## 九、第二轮：全量修复与传输层重构

本节记录第二轮改动，与前面的章节独立编号。每项都附**能失败的回归测试**和**变异验证**：
把修复改回去，测试必须变红。只写"已修复"而没有红过的测试，不算修完。

### 9.1 缺陷修复

| 编号 | 问题 | 修复 | 回归测试 | 变异是否变红 |
|---|---|---|---|---|
| F-2 | `PidRules` 无锁，并发读写 map 可触发 fatal | 加 `sync.RWMutex`；`AddInclude`/`AddExclude` 互删对侧；`Snapshot` 排序 | `admin/pidrules_race_test.go` | 是（`-race` 直接报） |
| F-1 | HTTP 明文转发丢失请求体 | `ForwardRequest{Head,Body,BodyLength}`；显式输出 `Content-Length`；自写 `chunkedWriter` | `entry/forward_body_test.go` | 是 |
| F-15 | 固定池检测通过后池内 `Fails` 不清零 | `FixedProxy.HealthyAt`；仅当探测时间不早于最后失败才清零 | `pool/verdict_mode_test.go` | 是 |
| F-16 | `Pool.Refill` 在锁外读配置 | `cfgLocked()` 改为返回值；`Refill` 锁内取 `batch` | `pool/configure_race_test.go` | 是 |
| F-17 | `pool.Snapshot` 缺 `mode`，前端两处恒空 | 补 `Mode` 字段 | `pool/verdict_mode_test.go` | 是 |
| F-18 | `clientAlive` 在 Windows 阻塞 | 改 `WSAPoll` 零超时轮询 | `entry/` 相关测试（曾永久卡死） | 是（旧实现会挂住） |
| F-19 | 三处 `hedge_delay` 默认值不一致 | 统一为 800ms | 设置页检查脚本 | 是 |
| F-20 | 设置页缺 10+ 个配置的控件 | 补齐 UI + `check-settings-coverage.mjs` 反查 | 构建即门禁 | 是（删控件则构建失败） |
| F-21 | 手工删 `fixed_proxies.txt` 一行后，任何一次写入都会把它写回 | `mergeExternalEdits` 用 `lastWritten` 区分删除与新增 | `fixed/manual_delete_test.go` | 是（见下） |
| F-22 | `allow_cidrs` 绑定非回环却只允许回环时无提示 | `onlyLoopbackCIDRs` + `Warnings()` | `config/cidr_warning_test.go` | 是 |
| F-23 | `stat` 三个函数生产零调用，字节/进程统计恒空 | `EntryStats` 钩子接线到三个入口 | `entry/stats_hook_test.go` | 是 |
| F-24 | 祖先进程保护未实现，前端恒显示"无法读取" | `winproc.Ancestors` + `hijack.Protected` 优先级高于 PID include | `hijack/protected_test.go` | 是 |
| F-25 | 删死代码 | `randIndex`/`NewLeaseFromEntry`/`ReportByAddr`/`CountOpenConns`/`peerIsLoopback`/`saveCfg` | — | 编译即门禁 |

F-21 记录一次自查：本轮一度补了一条 `TestExternalDeleteTriggersReload`，走的是 `SyncFromDisk`，
而那条路径整体替换内存集合，删除无论如何都生效——把修复回退后测试仍然绿，说明它没有验证任何
东西。真正丢删除的是**写路径**：`Flush` 之前的合并只把文件当"新增来源"，已删的行留在内存里，
下一次写入就写回去了。已有的 `TestManualDeletionIsPropagated` 正是走写路径且更完整，所以重复的
那条被删掉，而不是留下来凑数。

### 9.2 传输层：HTTP + SSE → WebSocket

动机不是"WebSocket 更快"，而是旧结构有三份重复的状态机：

1. 概览页每 2.5s 轮询 `/api/overview`，**每个标签页各一次**，每次重建整份池快照；
2. 日志页另开 SSE，自带重连与 `Last-Event-ID`；
3. 保存设置后要再 GET 一次才知道真正落库的内容。

现在：一条 `/api/ws`，RPC + 服务端推送，同一秒内所有标签页共享一份快照。

#### 关键决定：RPC 方法复用 HTTP handler

`internal/admin/ws.go` 的方法表里每一项都指向一个已有的 `http.HandlerFunc`，通过
`httptest.ResponseRecorder` 在进程内调用。没有第二套实现。

理由是漂移不可见：两套实现会在某个字段上分叉，而"面板显示的和 API 返回的不一致"这种
缺陷，只有两条路径是同一份代码时才会被测试抓住。代价是每次调用一次分配——这条路径
由操作者点击驱动，一秒几次。

`TestRPCReusesTheRealHandlers` 逐方法比对 RPC 结果与直接调用 handler 的结果；
`TestRPCMutationGoesThroughValidation` 用非法 `pool_mode` 证明写路径没有绕过校验。

#### 快照共享

`overviewPayload` 的构建在互斥锁内完成。锁外构建会让每个标签页在同一毫秒各建一份——
推送由 ticker 驱动，恰恰是同时发生的——缓存就只在不并发时生效，等于没有。
`TestOverviewPayloadIsSharedAcrossConnections` 断言 8 个并发调用返回同一个 map 指针；
`TestOverviewPayloadExpires` 断言窗口过期后重建。

#### 仍然走 HTTP 的三处

| 路径 | 原因 |
|---|---|
| `POST /api/auth/login`、`POST /api/auth/logout` | 会话靠 `Set-Cookie`，那是 HTTP 响应头；升级 101 之后没有地方挂头。token 放帧里或重连 URL 里都会让它可被 JS 读到或落进日志 |
| `GET /api/fixed/export` | 浏览器必须导航到 URL 才能下载 |

其余 `/api/*` 保持原语义，供脚本和 curl 使用。

### 9.3 本轮门禁

```
gofmt -l internal/ cmd/              零输出
go vet ./...                         零输出
go test ./...                        19 包全 ok
go test -race ./internal/{admin,ws,pool,entry,fixed,stat}   全 ok
CGO_ENABLED=0 build                  12.85MB
vue-tsc --noEmit                     通过
npm run build                        通过（两脚本 + 类型 + 打包）
```

真机验证（headless Edge + CDP，非单测）：概览页渲染、侧栏"实时连接正常"、
断线后显示"重连中…"、后端恢复后自动重连且数据继续流动、另一标签页保存后本页出现
"另一个标签页修改了设置"提示、本页自身保存后提示消失。全部通过。

### 9.4 跨标签同步（本轮补充）

只把每个页面接到推送还不够：一个标签页保存设置，其它标签页仍然显示旧值，而且更糟——
操作者看到另一个标签页没变，很可能在那里再改一次，用旧值把刚才的改动覆盖掉。

做法是给 RPC 方法表加一个 `notify` 字段，成功调用后向**除调用者外**的连接广播：

| 方法 | topic |
|---|---|
| `settings.save`、`sources.save` | `config` |
| `pool.mode.set` | `pool` |
| `rules.add`、`rules.pid.add` | `driver` |
| `fixed.import`、`fixed.action` | `fixed` |

三条约束和它们的理由：

- **不回显给调用者。** 它已经从应答里拿到结果，再收一份是竞态：哪个先到不确定。
- **读方法不广播。** 否则每个标签页的请求都唤醒其余标签页，刷新又唤醒回去，是风暴。
- **会话列表在锁内复制、锁外写入。** 写一帧可能阻塞在慢客户端上，持锁会连带卡住无关请求。

回归测试 `admin/ws_notify_test.go`：`TestMutationNotifiesOtherTabs`（另一个标签页收到、自己收不到）、
`TestReadsDoNotNotify`、`TestEveryMutationDeclaresATopic`（新增写方法漏配 topic 会失败，
而不是等用户发现两个标签页不一致）。变异（删掉 `settings.save` 的 notify）后前两条都变红。

前端收到 `config` 时**不覆盖表单**，只提示并给一个重新载入按钮。静默重载会丢掉正在输入的内容，
默不作声则让下一次保存用旧值覆盖别人的改动。

### 9.5 自查记录

本轮有三处先写错、再改正，全部记录以免下次重犯：

1. `TestOverviewPayloadIsSharedAcrossConnections` 第一次用锁外构建，8 个并发调用各建一份，测试红。
   这不是测试写错，而是暴露了实现问题：推送由 ticker 驱动，恰恰是同时发生，锁外构建等于没有缓存。
   改为构建在锁内完成。
2. 跨标签广播的第一版验证脚本只订阅了 `config` 而没有先读应答，导致误判为"广播没生效"。
   用完整订阅重测后确认 `B:config` 到达、`A` 无回显。**验证脚本本身也需要验证**，否则它的失败
   会被当成产品缺陷去修。
3. 上一条的根因值得单列：广播的 payload 最初直接转发 handler 的原始返回值，所以 `settings.save`
   发出的事件里根本没有 `changed` 字段——前端按 `changed` 判断，于是横幅永远不出现。Go 测试没抓到，
   因为它断言的是"topic 到了"，不是"payload 可判读"。修法是按 topic 构造 payload
   （`notifyPayload`），让监听方不需要猜哪些字段碰巧存在。

### 9.6 遗留（未在本轮处理）

| 项 | 现状 | 为什么没做 |
|---|---|---|
| bundle 1.6MB | vite 告警，未做 code-splitting | 需要改构建配置并逐页验证路由懒加载，与本轮目标无关 |
| `/api/logs/stream`（SSE） | 保留，仅旧版 HTML 面板（`webui.Built()==false`）使用 | dist 已入库，该路径实际不可达；删掉会连带删 193 行 legacy 页面，应先确认是否还要兼容无 dist 构建 |
| 工作区的 `srv.py`、`pool.test.exe`、`ipproxy.db` | 非本轮产物 | 删除属于破坏性操作，需确认 |

### 9.7 清理与可配置化（2026-11）

#### 清理

| 删除物 | 判据 |
|---|---|
| `srv.py`、`hijacktest.exe`、`ipproxy.exe`、`pool.test.exe`、`ipproxy.lock`、`logs/`、`.pi/goals/` | 零引用；构建产物与运行期残留 |
| `errNotReady`、`consoleReq`、`broadcast`、`notifyConfigChanged`、`tryBusy`/`clearBusy`、`authStatePayload` | staticcheck U1000，零调用点 |
| `minInt`、`minDur`、`startDriverService`、`HTTPServer.pipe`、`attempts` | 同上 |
| 5 个未使用的测试 fixture | 同上（`fakeAPI`/`newFakeAPI`、`poolWithEntries`、`expiredSource`、`failingOnceSource`、多余字段） |

`staticcheck ./...` 从 27 条降到 0 条。`.gitignore` 补上了 `ipproxy.db` 系列、`ipproxy.lock`、
`fixed_proxies.txt`——之前只挡了 `config.yaml`，而数据库里存着提取源 vkey 和面板密码哈希。

#### 清理时发现的真实缺陷

1. **`pool.mode` 路由不存在**。`api.poolMode()` 调用 `pool.mode`，RPC 表只有 `pool.mode.set`。
   `PoolView.loadMode()` 的 catch 是空的，注释写着「选择器显示空白，不致命」——于是选路模式
   选择器从未显示过当前值。空 catch 加一句自我安慰的注释，把一个永久性缺失变成了「设计如此」。
2. **`auth.state` 经 WS 会 panic**。RPC shim 构造的合成请求没有 cookie，`currentAuthState` 读它时
   在没有密码的配置下不 panic（走回环分支），一旦设了面板密码就 nil deref。修复过程中先写了一个
   不设密码的测试，它对坏代码是绿的——因为回环无密码时 `Required=false` 直接令 `Authenticated=true`。
   补上密码才有区分力。
3. **`TestEntryStatsHookIsCalledOnConnect` 依赖外网**。它 `CONNECT example.com:443`，而假上游会
   真的拨号到目标，能否通过取决于本机 DNS/出网。单独跑绿、全量跑红（2/3 概率）。

#### 新增可配置项

| 字段 | 默认 | 作用 |
|---|---|---|
| `server.admin.max_ws_conns` | 32 | 面板实时连接上限。握手前拒绝并返回 503+原因，热生效 |
| `check.canary_probe` | true | 检测前先直连测一次 canary，不可达则本轮降级为 tcp 并在进度里说明 |
| `check.min_interval` | 60s | 检测间隔的下限。之前写死一分钟且静默生效 |

#### 顺带修掉的两个隐藏缺陷

1. **check 调度抖动被应用两次**，且第二次可能把结果拉到下限以下：30s 间隔 + 30s 抖动可以落到
   0s→抬到 60s→再抖到 45s。「下限」不是下限。现在下限先应用，抖动只加不减，区间 `[floor, floor+interval/2)`。
2. **抖动不是随机的**。`time.Now().UnixNano()%j` 是时钟读数，同一时刻启动的两台机器拿到同一个
   偏移——而「同一维护窗口重启」正是机群抖动要打散的全体。换成 `math/rand`。
   原来的测试只断言「落在界内」，时钟值满足该断言，所以一直绿。

#### 性能

`driverStatus()` 每 tick 都做一次 toolhelp 全量进程枚举 + 驱动 per-process 表 + `ResolveProtected`。
旧注释论证「不缓存」的理由（解释规则为何没生效、4 次 `os.Stat`）成立在「2.5s HTTP 轮询单标签页」时代，
而现在是无上限标签页 × 1s ticker。改为 2s TTL 共享缓存，规则变更 / 驱动启停 / 手动刷新时失效。
`LeftoverProxifierLSP` 的 4 次 `os.Stat` 仍然不缓存：缓存会让警告在操作者删掉文件后继续挂着，
而那正是他看到警告后要做的唯一一件事。

#### 门禁

```
gofmt -l internal/ cmd/     零输出
go vet ./...                零输出
staticcheck ./...           0 条
go test ./...               19 包全 ok
go test -race ./internal/admin   ok
CGO_ENABLED=0 build         ok
npm run build               两脚本 + vue-tsc + vite 全过（67 服务端叶子，全部接线）
```

真机验证（临时数据目录 + 真实 WebSocket）：三个新字段读→改→读往返一致、`need_restart` 为空；
`max_ws_conns=7` 时第 8 条连接返回 503。

### 9.8 删除不可达路径 + 前端文案（2026-11）

#### 删掉可证明不可达的 legacy 面板

`internal/webui` 用 `//go:embed all:dist` 内嵌构建产物。实测：把 `dist` 移走后 `go build`
直接报 `pattern all:dist: no matching files found`。也就是说 `webui.Built()==false` 这个分支
在编译期就不存在，`internal/admin/index_html.go`（193 行）和只为它服务的 `/api/logs/stream`
（SSE，约 90 行 + 2 个测试）都是死代码。删除。

顺带修正了 `asset_auth_test.go` 里两处 `if !webui.Built() { t.Skip(...) }`：同一条 embed 指令
保证了它永不为假，跳过条件等于把一个永远不会触发的断言写成「可能不跑」。改成 `t.Fatal`。

#### 后端：用户可见的旧术语

| 位置 | 旧 | 新 |
|---|---|---|
| `driverHint` running 且无连接 | 「驱动已加载，但白名单里的进程还没有发起连接」 | 「已加载。下面「进程规则」里的程序还没有发起连接」 |
| `driverHint` unsupported | 「请改用另一条驱动」 | 「这台机器不支持透明劫持（需要 Windows，且需管理员权限）」 |
| `driverHint` stopped | 「填写进程白名单」 | 「需要先在「设置 → 透明劫持」打开开关」 |
| `netfilter` Status | 「已加载，但没有任何 include 规则」 | 「已加载，但还没有「劫持」规则」 |
| `netfilter` reason | 「已加载，透明端口 …」 | 「已加载，劫持端口 …」 |

「另一条驱动」尤其误导：transparent 只剩 netfilter 一个实现了。

#### `probe.mode = syn` 的实际行为与文案不一致（真缺陷）

`checkSYN` 在原始套接字不可用时返回 `OK:false` + `ErrSYNUnsupported`。非管理员运行是常态，
于是选了 syn 的用户会看到**每一个**地址都探测失败，而设置页当时根本没有 syn 选项。
现在：不可用时回落 `checkTCP`，并在 `Result.Note` 里说明「syn 不可用，已按 tcp 探测」；
面板把这句话提到批次级 note 里。设置页补上 syn 选项并写明需要管理员权限。

测试用可替换的 `dialSYNImpl`，而不是「管理员就 skip」——本机跑测试正是管理员，
那样的 skip 会让分支永远不被执行。变异验证：删掉回落分支，测试立刻红。

#### 前端文案

- 劫持页首屏原来写「只保留 netfilter 驱动（需要 cgo 构建）」。这两件事用户都不需要知道，
  改成「勾选的程序无需任何代理设置，它的外网连接会自动经过代理池」。
- 指标「驱动 / 状态 running」改为「劫持状态 / 已加载」，`driverLabel` + `driverTone` 给出
  已加载 / 未加载 / 加载失败 / 不支持四种说法，颜色随状态。
- 删掉按钮行里重复的 `StatePill` 和 `reason`：指标卡已经说了同一件事。
- 五处说明性长段压缩到原长度的一半以内，删掉「这不是防御性设计」「宁可留着让你自己删」
  这类解释设计动机而不是告诉用户怎么做的句子。
- 侧栏与页面统一用「已加载/未加载」，此前侧栏说「劫持运行中」、页面说「状态 running」。
- `App.vue` 的 `NAV` 数组带 `hint` 字段，从来没被渲染过，删除。
- `PoolView.loadMode()` 的裸 `catch` 改回报错。注释原本写着「选择器显示空白，不致命」，
  正是它掩盖了 `pool.mode` 路由不存在这个缺陷。

#### 后端删除的未使用字段

`driverStatus.assets`（从未赋值，只在构造时初始化空 map）与 `.extra`（从未赋值）。
`dev_mode` / `effective_exclude_names` 保留：它们有注释说明可见性用途，且确实有赋值。

#### 门禁

```
gofmt -l internal/ cmd/     零输出
go vet ./...                零输出
staticcheck ./...           0 条
go test ./...               19 包全 ok
go test -race admin/probe/fixed/pool   ok
CGO_ENABLED=0 build         12.2 MB
npm run build               67 服务端叶子全部接线
```

真机验证（headless Edge + CDP）：五个页面零控制台错误；劫持页显示「劫持状态 | 已加载/未加载」；
驱动启动被 400 拒绝时，前端显示的是服务端给出的具体原因（含「请先在设置页开启」），
不是泛泛的失败；日志页 11 条经 WS 推送到达。

### 9.9 `dial.strategy`：把「一个请求走几个上游」变成可选项（2026-11）

#### 问题

`Dialer.race` 一直是 hedge：首个尝试静默超过 `hedge_delay` 就在另一个 IP 上并行开第二个。
对一个短效 IP 池这是必要的（握手耗时 0.1s~12s，顺序重试会一直踩到慢的），但它有一个没说出口
的副作用：**同一个客户端请求可以同时到达目标站多次**。

对大多数流量无所谓。对下列接口是硬伤，而且失败方式极具误导性：

- 一次性验证码 / 防重放 nonce：第一次投递消费掉 token，其余投递得到「token 无效」，客户端拿到的
  是败者（或胜者的错误页）——用户看到的是「只发了一次却说过期了」。
- 只认第一次请求的活动/秒杀：多次投递触发风控。
- 按并发连接计数的限流：瞬间占用 4 个配额。

更糟的是项目里已经有另一半实现，但选择依据是**请求有没有 body**（`Forward` 的 `Retryable`），
不是使用者的需求：GET 会被 hedge，POST 只试一次。这是「能不能重放」的判断，被误当成「要不要并发」
的开关。

#### 改动

新增 `dial.strategy`：`hedge`（默认）/ `sequential`。

`race()` 改为一个函数两种调度，共用同一个 attempt 闭包和同一套健康上报。**没有写第二份实现**：
草稿里曾经是两份，sequential 那份在「取消的尝试如何上报 pool」上已经和原版不一致了。

关键点：

1. `hedgeC` 在 sequential 下是 nil channel，select 永远不会走那一支。不需要额外的循环分支，
   也就不存在「顺序模式下计时器还在跑」这种半吊子状态。
2. `parallelism()` 取代 `Attempts()` 参与 `attemptCeiling` 计算。hedged 调度要为后续 launch 预留
   `(n-1)*hedge_delay`，sequential 没有后续 launch，预留在就是在预算里凭空砍掉一块——
   实测会让一个 1.8s 应答的、预算 2s 的上游被判超时。
3. `Forward` 的 `Retryable` 分支**不变**。那是「请求能否重放」的问题（body 是一次性 reader、
   DELETE 不可重复），和「能否并发」是两个轴。第一版改动我把两者混在一起，改错了，已回退。
4. `CountRetry` 在两种模式下都记：它的语义是「又碰了一个计费 IP」，顺序切换同样成立。

#### 顺带修掉的缺陷

`Dial.Strategy` 的校验和读取不一致：`ValidateRawInput` 先小写再比较（所以 `"Sequential"` 通过校验），
而 `Dialer.Strategy()` 用精确比较（所以那个值实际按 hedge 跑）。表现是：设置保存成功、重启仍在、
**行为没变**。`Normalize` 现在存规范化后的拼写，下游比较不再需要记得折叠。

这是本项目第 4 次遇到同一形状的问题：校验接受的输入和实际使用的路径对同一个值有不同理解。

#### 测试与变异验证

| 测试 | 断言 | 变异（去掉实现后）|
|---|---|---|
| `TestSequentialNeverOverlapsUpstreams` | 静默上游期间峰值并发 = 1 | 红：`opened 2 upstreams at once` |
| `TestSequentialFailsOverAfterAFailure` | 失败后确实换下一个 | （独立断言，防「只试一次」）|
| `TestSequentialWaitsForTheFirstToFail` | 慢但可用的上游不会被切掉 | — |
| `TestSequentialGetsTheWholeBudgetWhenOnlyOneAttemptIsInFlight` | 不为不存在的 hedge 预留预算 | 红：`an upstream answering inside total_timeout was cut off` |
| `TestSequentialDeliversOneRequestPerClientCall` | 目标站只收到 1 次请求 | 红：`origin received 2 requests for one client call` |
| `TestHedgeCanDeliverTheSameRequestTwice` | 对照组：hedge 确实会重复投递 | （证明上一条不是空转）|
| `TestDialStrategyUppercaseRunsAsSequential` | 大写值真的按 sequential 跑 | 红：`stored strategy = "  Sequential  "` |

两条测试的第一版都是**绿的但没测到东西**，已重写：

- `TestSequentialNeverOverlapsUpstreams` 最初用「立即失败」的假上游。hedge 计时器（30ms）根本等不到
  就进入第二次尝试了，所以把实现改坏成「sequential 也开 hedge 计时器」测试照绿。改成「静默」上游
  才测到真正的输入。
- `TestSequentialGetsTheWholeBudget...` 最初只用 1 个代理、且预算宽松，`attemptCeiling` 的 slack
  计算不改变结果，所以 `parallelism()` 恒返回 `max_attempts` 也不红。改成「4 个槽 + 100ms 间隔 +
  1.8s 应答 + 2s 预算」才让预留量的差异显现。

`TestHedgeCanDeliverTheSameRequestTwice` 只 `t.Logf` 不 `t.Fatalf`：hedge 的重复投递依赖时序，
偶尔不重叠是正常的，把它写成硬断言会变成 flake。它的作用是**存在性证明**——说明这个场景确实能产生
重复投递，从而让 sequential 的保证有意义。

#### 门禁

```
gofmt -l internal/ cmd/     零输出
go vet ./...                零输出
staticcheck ./...           0 条
go test ./...               19 包全 ok
go test -race dialer/entry  全 ok
CGO_ENABLED=0 build         12.3 MB
npm run build               68 服务端叶子全部接线
```

### 9.10 固定池的健康模型：自动退役可逆、失败分类、可手工复检（2026-11）

#### 问题一：检测器的自动退役是单向的

`applyRemovalPolicy` 在连续失败达到阈值时写 `state=disabled`。而 `checkTargets`
明确跳过所有非 ok 行，理由写得很清楚：一次通过的检测会把 `state` 写成 `ok`，
那就等于悄悄推翻了操作者手动关掉的代理。

那个理由是对的，但它把两种来源混成了一种状态，代价是单向的：**检测器自己判死的代理
也永远回不来了**。在从公开代理列表采集固定池的场景下，代理失效是常态，于是池子随时间
单调缩小，只能靠人工点「重新检测失效的」捞回来。

修法是把状态拆开：

| 状态 | 谁写的 | 能自动恢复吗 |
|---|---|---|
| `ok` | 检测通过 / 操作者启用 | — |
| `disabled` | **操作者**点停用 | **不能**。一个通过的探针不能推翻人的意图 |
| `cooldown` | **检测器**判定失败 | 能，`check.cooldown` 之后自动重新入检 |
| `removed` | 回收站 | 只能显式恢复 |

`RemovedAt` 复用为冷却截止时间——它本来就是这个含义（这行离开活跃集合的时刻），
而且已经和 `state` 一起建了索引，不需要加列。

SQLite 不能原地改 CHECK 约束，所以 v1→v2 是重建表。迁移语句全部可重入：`INSERT OR IGNORE`
配合 `DROP TABLE IF EXISTS`，否则「复制」和「改名」之间被杀会丢掉 v2 表里已有的行
（重跑时 CREATE 会先建出一张空表，普通 INSERT 会拿空表覆盖）。

`check.cooldown` 这个配置项此前**只有 Normalize 在读**，生产代码零消费者：退役的代理
只等人。现在它是第一个用户。

#### 问题二：数据路径失败不区分「代理坏了」和「目标站拒绝」

`Pool.Report` 无条件 `e.Fails++`，而 `dialer.race` 里**已经有** `Phase` 却从未传给池。
后果：一个固定代理连 TCP 都连不上（代理死了）和一个固定代理连上了但目标站超时
（代理可能是好的）被同样计数。动态池 `max_fails=1`，所以一次误判 = 这个 IP 在本代次内报废。

`ReportKind(l, dur, err, kind)` 现在区分：

- `PhaseUpstream` / `PhaseTunnel` → `FailProxy`，计数、可致退役；
- `PhaseEstablished` → `FailTransient`，记录 `LastError` 和 `Attempts`，**不计数**。

`Report` 保留为 `ReportKind(..., FailProxy)`：所有不知道自己该算哪类的调用点，
都是在跟这个代理打交道时看到的失败，默认算它的账是保守且正确的选择。如果默认反过来，
每一处未更新的调用点都会静默停止淘汰失效代理。

**明文转发刻意不区分**（注释写在 `failKindOf` 上）：转发代理接了 TCP 然后一直不响应，
是「假通」的特征，这个供应商的死批次里约三分之一是这种。把它归为 transient 会重新
引入「死批次让每个请求都耗尽整个预算」的缺陷。歧义是真的，但不对称也是真的：
「源站可能慢」不支持在同一个死 IP 上反复花 8 秒。

#### 问题三：固定代理数据路径连续失败后没有第二意见

池只能看见失败，检测器只探测 canary，两者都不足以区分上面那件事。所以固定条目
达到失败阈值时，池通过 `SetSuspectHandler` 把条目交给 `Console.VerifyFixed` 去实测。

- 只对 `KindFixed` 生效。动态条目约 60 秒就过期，为它探测是一次对大概率已死 IP 的
  计费请求，成本收益和「操作者自己的代理」完全相反。
- 回调在**锁外**、独立 goroutine 里跑：探针要开真实 socket，可能好几秒，持锁会卡住
  所有 Acquire/Report。带 recover，因为 panic 会以和触发请求无关的方式杀掉进程。
- 探针通过 → 清零 `FailsInRow` 并判定为目标站侧问题；失败 → 计一次失败。这样「第二意见」
  才真正可执行：只记录不生效的话，池下一次请求照样把它退役掉。

#### 问题四：手工批量检测「全部」实际是「全部有效的」

`selectCheckTargets` 的 `all` 分支跳过所有非 ok 行，理由是「通过的检测会写 state=ok，
等于重新启用操作者停掉的代理」。这个顾虑现在由检查回调自己处理了
（`!m.ParkedByOperator()` 才提升状态），所以那个 skip 唯一的效果是让「检测全部」
名不副实——操作者想问「我手上哪些是死的」，得到的却是「我手上活的还活着吗」。

四个范围，语义明确：

| scope | 选什么 |
|---|---|
| `all` | 全部，含已停用/冷却/回收站 |
| `ok` | 仅活跃集合（旧的 `all` 行为，保留为独立选项，因为它是另一个问题） |
| `failed` | 非 ok 的全部 |
| `selected` | 指定的 key |

未识别的 scope 现在返回 400。它原本会穿过 switch 落到默认分支，于是打错一个字就把
「复检坏的那些」变成「探测我全部的代理」——一个更贵、也不是被要求的动作。

#### 问题五（真机发现）：冷却到期时间永不推进

第一次真机联调时看到：代理进了 `cooldown`，`checked_at` 每轮都在更新，但
`removed_at` 停在最初那个已经过期的时刻。原因还是 `applyRemovalPolicy` 里那句
`m.State != FixedOK → continue`：冷却中的条目再次失败时不被它处理，截止时间不推进，
调度器每轮都看到一个过期的截止时间，于是**每轮都重检**。

「30 分钟冷却」实际退化成「每 10 分钟探测一次」，而且面板上显示的是一个小时前的时间戳。

修法：`RetiredByChecker()` 的行再次失败时把截止时间往后推一个 `check.cooldown`。

#### 真机验证（headless，独立数据目录）

```
fail_threshold=1，连续 1 次失败 →  state=cooldown，deadline 5s 后
等 25s（调度器 10s 一轮）      →  checked 8s 前，deadline -3s（= 检测时刻+5s，在推进）
cooldown 调到 60s 后再等 22s   →  checked 仍是 28s 前，deadline +32s（未到期，未重检）
手动 disable 后让端口开放再测  →  ok=true，state 仍是 disabled
                                  note: 这个代理是你手动停用的，检测通过不会自动启用它
```

#### 测试与变异验证

| 测试 | 变异后 |
|---|---|
| `TestOperatorDisableIsPermanentWhileCheckerRetirementExpires` | —（纯谓词，三方向断言）|
| `TestCheckTargetsRetiresByCheckerNotByOperator` | 红：`a checker-retired proxy was scheduled BEFORE its cooldown deadline` |
| `TestTransientFailureDoesNotRetireTheProxy` | 红：`a transient failure incremented Fails to 1` |
| `TestProxyFailureStillRetires` / `TestReportDefaultsToProxyFault` | 对照组，防「分类把淘汰关掉」|
| `TestSuspectHandlerFiresForFixedOnly` | 红：`suspect handler called 1 times for a dynamic proxy` |
| `TestSelectCheckTargetsScopes` | 红：`all selected 1 proxies, want 4` |
| `TestCooldownDeadlineIsPushedOutOnRefailure` | 红：`RemovedAt = ... (was ...): the deadline was not pushed out` |
| `TestFailCooldownInertWarning` | 红：`no warning: ...` |

`TestSelectCheckTargetsScopes` 的第一版变异**没红**:我把过滤条件改成恒真（`if true`），
而 `all` 本来就要包含所有行，所以结果不变。这说明那条断言测的是「all 不跳过」，
而不是「switch 的结构」——要让它有区分力，变异必须还原成 bug 本身
（`if r.State != ok && scope == "all" { continue }`），改完立刻精确报出 `want 4`。

#### 一个只做了说明、没有改行为的设置项

`pool.health.fail_cooldown` 默认 60s，`refresh.generation_ttl` 也默认 60s。动态条目
的复活分支（`pickLocked` 里冷却期满转 fresh）因此几乎永不执行：冷却到期时那一批 IP
已经整体过期了。

这个行为是**对的**（死掉的短效 IP 不该重试，每次重试都计费），但一个默认值让它
永远不生效的旋钮比没有旋钮更糟。`Warnings()` 现在在启动时说明：这个值只对固定池有
可观察效果，想让淘汰的短效 IP 在一个代次内被重试就得把它调到小于 `generation_ttl`。

没有改默认值：改成 15s 会让每个淘汰的动态 IP 在死后再被计费试一次，那是把省钱换成
一个没人要求的特性。

### 9.11 审查后的一批修复：鉴权缺口、资源上限、首次可用性、可观测（2026-11）

#### 一、`/metrics` 是唯一绕过鉴权的数据端点（实测）

设置面板密码之后：

```
GET /api/overview   401
GET /metrics        200
GET /healthz        200   （只回 "ok"，无害）
```

`routes()` 里 `/metrics` 和 `/healthz` 都没有经过 `s.guard`。当时给的理由是"Prometheus 抓取
没有 session cookie"——这个理由成立，但结论错了：`Validate` 强制非回环必须设密码，理由写的是
"否则任何能访问该端口的人都能读到上游代理账号"。既然设计上假设面板端口对内网可见，把计费与
健康数据完全公开就与"面板受密码保护"这个承诺矛盾。

而且 `/metrics` 的代码注释和测试都写着"public by design"，`routes_guard_test.go` 的白名单里
也列着它并附注 "Prometheus scrape"——**一个断言把它固定成了设计**。这类"测试确认了错误前提"
的情况比没有测试更糟：改动它时测试会先失败，而失败的原因看起来像是你破坏了约定。

现在：默认关闭（返回 404，与任何不存在的路径一致，不确认端点存在），开启后必须配
`server.admin.metrics_token`，令牌与面板密码**分开**（抓取配置在另一台机器上，泄露了不应该
连面板一起交出去）。三种传递形式：Bearer、Basic 的密码位、`token` 查询参数。全部用
`subtle.ConstantTimeCompare`——`==` 比较会通过时序泄露前缀，而这个端点不需要任何其他凭据。

顺带发现 `handleTest` 有个同类问题：`json.NewDecoder(...).Decode(&req)` 不拒绝未知字段，
字段名打错就退化成"探测默认目标"，调用方以为自己测了发出去的那个地址。新的 `selftest` 用了
`DisallowUnknownFields`，并且有测试固定它。

#### 二、HTTP / SOCKS5 入口没有并发上限

`transparent.max_connections` 是唯一存在的上限，只作用于劫持。两个普通入口的 Accept 循环
无条件 `go serveOne()`，每个连接一个 goroutine 加（HTTP 的）一个文件描述符。端口扫描或客户端
连接泄漏会耗尽进程的 fd，而**面板共用这些 fd**——面板会在最需要它排查问题的时刻打不开。

实现上有三个决定：

1. **在 Accept 处计数，不在 ServeHTTP 里。** CONNECT 隧道会被 hijack，之后 net/http 不再跟踪
   这个 socket，处理器级别的计数器会漏掉恰好占用最久的那些连接。
2. **拒绝而不是排队。** 用 `netutil.LimitListener` 那样让 Accept 阻塞，新连接会留在内核 backlog
   里——客户端看到一条打开了却永远没响应的连接，与"代理挂了"无法区分，而且掩盖了原因。
3. **拒绝必须可读。** 第一版写完 503 就 `Close()`，测试稳定失败：
   `wsarecv: An existing connection was forcibly closed by the remote host`。原因是关闭一个
   还有未读入站数据的 socket 会让内核发 RST 而不是 FIN，而 RST 会丢弃客户端接收缓冲区里**已经
   收到的 503**。加一次有界的 drain（`io.CopyN` 8KB，200ms 超时）才能让那个 503 真的到达。

SOCKS5 没有版本协商前可以发的帧，所以它的拒绝就是关闭连接——对 SOCKS5 客户端来说这是正确信号
（它会换下一个代理），没有可解释的余地。

#### 三、上限必须先按能生效的方式实现，否则是个假的旋钮

`max_conns` 第一版在 `Serve` 里读一次 `cfg.HTTP.MaxConns`。真机验证时把上限设成 2、占满两条后
第 3 条得到的是 **502 而不是 503**——热更新只改了配置，没有重建 listener，上限从未生效。

改成 `connLimiter.SetLimit` + `HTTPServer.SetConnLimit`，在 `pushSettings` 里调用。理由：运营者
需要调低上限的时刻，正是入口被灌的时刻，那也是最不能重启的时刻。

`SetLimit` 缩小上限时的第一版实现有 bug，被测试抓住：它把存活计数转写进新 channel，但
`min(live, max)` 的预填丢失了超出部分——3 条存活、上限调到 2，第 3 条会被放进来。加了
`overflow` 字段跟踪超出上限的存活连接，它们在关闭前一直计入。

#### 四、池条目没有上限

`refill.batch` 是**请求**多少，不是**接受**多少。提取源忽略 `?num=`（或被误指向全量列表端点）
时返回它全部内容，而每一条都被收下。几千条会让每次 `Snapshot` 都变成全量拷贝，而 `Snapshot`
是每个打开的面板标签页每秒一次。

`pool.max_entries`（默认 2000）超限时**拒绝新条目，保留已有条目**。淘汰最旧的会丢掉已经证明
可用的那些、换成未试过的，对一个按次计费的池子正好是反的。

#### 五、检测调度器的 timer 不响应设置变更

```
timer := NewTimer(30s)
loop:
  <-timer.C
  ...跑一轮...
  timer.Reset(checkInterval(cfg))   // 只在轮次结束后
```

间隔 10 分钟时改成 10 秒，最多要等 10 分钟才生效。与之前修的"隐藏下限"是同一类缺陷：设置页上
一个不按字面意思生效的数字。

加了 `checkWake` channel，`pushSettings` 在 `check.interval`/`jitter`/`min_interval` 变化时唤醒
调度器重排。只在这三个字段变化时唤醒——每次保存都唤醒会把 timer 重置成完整间隔，运营者反复编辑
设置页就会一直推迟下一次检测，池子永远不被检查。

顺带把 `NextCheckAt` 暴露到 overview 推送里：间隔是推导出来的（下限、抖动、重排），运营者无法
从自己填的数字算出下次何时跑。

**这条测试的第一版是无效的。** 它断言 `checkWake` 为空——而"调度器消费了唤醒"和
"pushSettings 根本没发送"两种情况下 channel 都是空的，所以把发送删掉测试仍然绿。改成断言可观测
的 `NextCheckAt` 之后才精确报出 `next check is 10m away`。

（第二条测试也一度无效，因为 `newTestRuntime` 没初始化 `checkWake`：nil channel 上的 send 在
select 里永远走 default，所以整个唤醒路径都没被执行过。加了初始化才让它有意义。）

#### 六、首次引导完成后代理完全不可用

`setupApply` 只有三个 listen 地址加密码。默认 `pool_mode = fixed_first`，固定池为空，提取源为空
——完成引导得到的是一个接受连接、然后把每一个都失败掉的进程，唯一的提示是引导页已经说"完成"
之后打在控制台上的一行 WARN。

引导页现在可以填第一个提取源，且不填时前端会拦一次（"如果确实要稍后配置，请勾选下面的
「我稍后再配置」"）。`skip_source` 被真正使用：勾了就不再重复警告——对一个刚刚说了"我知道"的
人重复警告，训练的是忽略警告。

顺带发现 `source.NewGeneric` 完全不校验 URL：无法解析的地址能编译通过，然后在每次提取时失败，
错误信息是"构造请求失败"，而这是运营者保存设置几分钟之后的事。现在在构造时校验，把失败挪到
表单还在屏幕上的那一刻。

#### 七、`bytes_up` / `bytes_down` 有数据但从不显示

`stat.AddBytes` 上一轮接了线，`Bucket` 有两个字段，`series` 端点会返回，`client.ts` 声明了，
概览图表的三条 series 里没有它。一个算出来、传过来、从不显示的指标。加进图表（按分钟桶换算成
KB/s 虚线）。

#### 八、`hijack.Filter` 表驱动测试

覆盖率最低的包（47.3%），因为它需要 cgo 和真实驱动。但 `Filter.Allows` 是纯逻辑，而且它决定
哪些流量离开机器——判错就是把不该走代理的流量送出去（回环流量被劫持会形成自环）。

32 个用例覆盖整条判定链，重点在**优先级**：protected 优先于 include、deny 优先于 include、
端口/CIDR/回环的边界精确（`10.0.0.0`、`10.255.255.255` 在内，`192.169.0.1` 恰好在外）、
`::ffff:127.0.0.1` 走 Unmap 后仍是回环、`.localhost` 整个 TLD。

三个变异验证有效（删 protected 分支、删 Unmap、删 localhost 判断）。覆盖率没变——这些用例命中
的全是已覆盖的分支，它们固定的是**语义**而非行数。

#### 九、配置导出/导入（默认脱敏）

`fixed/export` 能导出代理列表，但设置本身不能导出，换机器只能重配。直接拷 `ipproxy.db` 会把
提取源 vkey 和密码哈希一起带走。

导出时脱敏：`server.auth.password`、`server.admin.metrics_token`、提取地址里
`key/token/secret/pass/pwd/auth/sign/credential` 这些查询参数（子串匹配，宁可多脱一个无害参数），
以及提取请求的**全部**自定义头（几乎必然是凭据，逐个猜哪个安全不如全脱）。面板密码不导出。

导入时，仍是占位符的字段**保留本机原值**。这条是核心：直接解码落库会把字面量 `__REDACTED__`
写进密码字段，看起来有密码、实际每次登录都失败。被脱敏的 URL 无法还原（不知道是哪个参数被替换），
所以按源名回退到本机的那一条。

代价是换机器要手填一次密码——这是刻意的：能还原密码的文件，本身就是能泄露密码的文件。

#### 十、真机验证

```
引导页填提取源  → /api/sources 有值，提取被真实发起，日志里 vkey 显示为 ***
/metrics 默认   → 404
开启但无 token  → 404（不是 401：不确认端点存在）
有 token 无凭据 → 401 + WWW-Authenticate
错 token        → 401
面板密码当 token → 401
正确 token      → 200
导出配置        → vkey/密码/令牌都不在文件里，Redacted 列表三项
修改 max_entries=3000 后导入 → 3000 生效，vkey 仍是本机的 SECRETKEY，令牌仍是 scrape-abc
自检（池为空）   → stage=acquire，err="总预算内没有可用的上游代理: 代理池不可用（提取持续失败）"
自检 https 目标  → 400，说明"走 CONNECT 隧道，是另一条路径"
max_conns=2 占满 → 第 3 条 503 + Retry-After + 正文提到 max_conns
```

自检的 `stage` 第一版是错的：它匹配错误信息里的中文字词，把空池报成 `upstream`（让运营者去查
代理，而真实问题是从来没有提取到任何东西）。真机第一次运行就暴露了。改成 `errors.Is` 匹配
`pool` 包的导出错误值——面向人的中文文本不能当分类器，它会被改。

#### 测试与变异

| 测试 | 变异后 |
|---|---|
| `TestMetricsRequiresItsOwnToken`（6 个子用例）| 红：`the panel password was accepted as a metrics token` |
| `TestHTTPConnLimitRefusesWith503` | 红（初始版本真机+测试都抓到 RST 问题）|
| `TestConnLimiterReleasesOnClose` | 红：`acquire after release refused` |
| `TestConnLimiterRetunesWhileRunning` | 红：`admitted at 2 held with a cap of 2`（发现 overflow bug）|
| `TestCheckSchedulerReschedulesOnChange` | 红：`next check is 27.9s away` |
| `TestUnrelatedSaveDoesNotReschedule` | 红：`an unrelated settings save rescheduled` |
| `TestWizardSavesTheFirstSource` / `RejectsUnparseable` / `WarnsOnlyWhenSkipped` | 3 条覆盖 |
| `TestNewGenericRejectsUnusableURL` | 6 个子用例 |
| `TestMaxEntriesRefusesNewNotOldest` | 红：`a new entry was admitted past the cap` |
| `TestFilterAllows`（32 个子用例）| 3 个变异均红 |
| `TestExportRedactsEverySecret` | 红：`contains the secret "upstream-secret"` |
| `TestImportKeepsLocalSecrets` | 红：`password = "__REDACTED__"` |
| `TestSelfTest*`（5 条）| 含真机修正的 stage 分类 |

