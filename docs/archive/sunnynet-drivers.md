> **已归档（2026-10）—— 仅作背景资料，不是当前实现依据。**
>
> 这份文档分析了两条第三方驱动路线并推荐 WinDivert。最终实现**只用了 Netfilter**，没有采用
> WinDivert，因此文中 §5.3 的架构建议与现状不符。
>
> 它同时分析过的 Proxifier LSP 路线在当时也被实现过一版，后来**已从仓库删除**：它从未真正
> 拦到连接，而且 LSP 会被加载进全机每个创建 socket 的进程。详见 README 的
> 「已移除：Proxifier（Winsock LSP）驱动」。
>
> 结论部分（§5.2 关于 Netfilter 闭源商业授权、Proxifier 私有协议的判断）仍然成立，也是当时放弃
> WinDivert 之外那两条路的原因；但项目后来不再考虑对外分发驱动，授权问题随之不再适用。
>
> 保留原因：它是这个仓库里唯一一份对参考实现（SunnyNet）源码的逐行分析。原先还提到
> `internal/hijack/proxifier_windows.go` 里的协议偏移量引用了本文——那个文件已删除，所以现在
> 文中那些数字**不再有代码对应物**，仅作为将来重新评估这条路线时的二手资料。

# SunnyNet 的 Windows 进程代理：Netfilter 与 Proxifier 驱动分析

> 分析对象：`SunnyNet/`（qtgolang/SunnyNet，commit `ccbc7fb`）
> 目的：搞清楚它怎么把任意进程的 TCP 流量"骗"进自己的代理端口，并评估对我们 IPProxy 项目的可用性。

## 0. 结论先行

**能。** 这两个驱动都能把**任意进程**（不需要程序配合、不需要设 IE 代理、不认 `HTTP_PROXY`）的 TCP 出站连接强制重定向到本地固定端口，且都能拿到发起连接的 PID 与进程名。它们做的事是同一件：

> 在 **connect 请求发生的瞬间**，把目标地址（`sockaddr`）改写成 `127.0.0.1:<本地端口>`，进程自己完全感知不到。

拿到连接后的处理完全相同：本地监听 → 收字节流 → SunnyNet 内部按 HTTP/SOCKS5/TLS 解析 → 走它自己的上游。**两条路都是 mock（伪服务端），不是转发代理**，所以上游代理只能在 SunnyNet 的 socket 层设（`SetGlobalProxy`），不能在"改写后的目标地址"里带上游信息。

但是：**它们都不适合直接嵌进我们的 Go 网关**，原因见 §5.2：Netfilter 是闭源商业驱动（授权 + 签名），Proxifier 是 LSP + 硬编码偏移的私有协议。我们要的"任意进程透明劫持"在 Windows 上应该用 **WinDivert**——但 SunnyNet 的 WinDivert 实现是**在用户态重写了一个 TCP 栈**，这部分不能照抄，见 §5.3。

---

## 1. 整体架构

```
业务进程 (任意 exe)
      │  connect("api.example.com:443")
      ▼
┌──────────────────────────────────────────────┐
│ 内核层劫持（二选一）                          │
│  A. Netfilter 驱动 (netfilter2.sys + nfapi.dll)│  ← WFP/TDI 层，改 sockaddr
│  B. Proxifier LSP (PrxerDrv.dll + PrxerNsp.dll)│  ← Winsock LSP 层，运行时补丁
└──────────────────────────────────────────────┘
      │  改写为 127.0.0.1:随机端口 (IPv4) / [::1]:随机端口 (IPv6)
      ▼
本地监听 (SunnyNet 自己 Listen 的临时端口)
      │
      ▼
ProcessCheck.Proxy[本地端口] → DrvInfo{pid, 原始目标地址, 端口}
      │
      ▼
Sunny.handleClientConn(conn)          SunnyNet/SunnyNet.go:2579
      ├─ isDriveConn() 命中 → Target = DrvInfo 里的原始目标    :2540, :2607
      ├─ SetHijack 回调（可选，直接接管这个连接）              :2680
      └─ 否则按 0x05 / HTTP 首字节猜协议，MITM 或转发
      ▼
Sunny 自己的出口（可 SetGlobalProxy 指到上游代理）
```

关键代码位置：

| 内容 | 位置 |
|---|---|
| 驱动选型与生命周期 | `SunnyNet/SunnyNet.go:2281` (`UnDrive`)、`:2290` (`OpenDrive`)、`:2321` (`Drive`) |
| 驱动抽象接口 | `src/ProcessDrv/dev.go`（`Install/IsRun/SetHandle/Run/Close/Name/UnInstall`） |
| Windows 实现 | `src/CrossCompiled/windows.go` |
| Netfilter 实现 | `src/ProcessDrv/nfapi/` |
| Proxifier 实现 | `src/ProcessDrv/Proxifier/` |
| 进程白/黑名单 | `src/ProcessDrv/ProcessCheck/main.go` |
| 端口→原始目标 映射 | `ProcessCheck.AddDevObj/GetTcpConnectInfo`，`main.go:163` |
| 进入统一处理 | `Sunny.handleClientConn`，`SunnyNet/SunnyNet.go:2579` |

---

## 2. 驱动 A：Netfilter（NetFilter SDK 2.x / `netfilter2.sys`）

### 2.1 它是什么

第三方商业 SDK（Vitaly Sidorov，`nfapi.h` 头部版权 2009/2013），即很多国产抓包/代理工具（Proxifier 早期版本、netfiltersdk 系列）用的同一套东西。用户态是 `nfapi.dll`，内核是 `netfilter2.sys`。Windows 7 用 **TDI** 版，Win8+ 用 **WFP** 版：

```go
// src/ProcessDrv/nfapi/Release.go:55
if IsWin7 {
    if Info.Is64Windows { WriteFile(DriverFile, Resource.TdiAmd64Netfilter2) } else { ... TdiI386Netfilter2 }
} else {
    if Info.Is64Windows { WriteFile(DriverFile, Resource.WfpAmd64Netfilter2) } else { ... WfpI386Netfilter2 }
}
```

四个 `.sys` 是 `go:embed` 进二进制的（`src/Resource/winAdminRun.go`），运行时按系统版本写到 `C:\Windows\System32\drivers\SunnyFilter2.sys`，`nfapi.dll` 写到 `C:\Windows\SunnyFilter64.dll`。

### 2.2 加载流程（`OpenDrive(1)` → NFAPI）

```
Sunny.OpenDrive(1)                                  SunnyNet.go:2290
 └ divert = &CrossCompiled.NFAPI{...}
   └ divert.Install()  → NFapi2.ApiInit()           CrossCompiled/windows.go:34
     ├ NFapi2.Install()                             nfapi/Release.go:55
     │   ├ deleteOldFiles()  把旧的 .sys 挪到临时目录（占用的文件重启后再删）
     │   ├ WriteFile(System32\drivers\SunnyFilter2.sys, <embed>)
     │   └ WriteFile(C:\Windows\SunnyFilter64.dll,      <embed>) → 返回 dll 路径
     ├ Api.Load(dll)                                nfapi/nfapi.go:81
     │   └ NewLazyDLL + 60 个 NewProc（nf_init / nf_addRule / nf_tcpPostSend ...）
     ├ Api.NfRegisterDriver("SunnyFilter2")         创建并启动内核服务
     ├ Api.NfInit()                                 nfapi/nfapi.go:150
     │   └ 注意：走 CGO 调 nf_init（注释说直接 syscall 调 DLL 在 x86 下回调参数会错）
     └ AddRule(...) × 6                              nfapi/api.go:87-97
         ├ TCP OUT v4/v6 → NF_INDICATE_CONNECT_REQUESTS
         └ UDP OUT/IN v4/v6 → NF_FILTER        （UDP 由驱动过滤全部收发）
   └ divert.SetHandle()  → NFapi2.ProcessPortInt = Sunny.Port()
   └ divert.IsRun() / Run()
```

`nf_init(driverName, &NF_EventHandler)` 的作用是把一组 C 函数指针交给驱动，驱动在过滤线程里回调它们。SunnyNet 用 `Driver.c` 把 C 回调桥接成 Go 的 `//export go_tcpConnectRequest` 等（`nfapi/Driver/Driver.c`、`Driver/Driver.go`）：

```c
// src/ProcessDrv/nfapi/Driver/Driver.c
NF_EventHandler eh = { threadStart, threadEnd,
    tcpConnectRequest, tcpConnected, tcpClosed, tcpReceive, tcpSend, tcpCanReceive, tcpCanSend,
    udpCreated, udpConnectRequest, udpClosed, udpReceive, udpSend, udpCanReceive, udpCanSend };
int NfDriverInit(char *driverName, void *addr) { return ((Fun0)addr)(driverName, &eh); }
```

> 为什么要绕一层 C：Go 的 `//export` 生成的是 C 可调用的符号，但 cgo 不允许把 Go 函数指针直接交给 C 侧长期保存；SunnyNet 的做法是"Go 导出桩函数 + C 侧静态结构体 + C 侧用 `nf_init.Addr()` 间接调用 `nf_init`"。

### 2.3 真正干活的那一步：改写 connect

只有 TCP 用的是 `NF_INDICATE_CONNECT_REQUESTS`（"把出站 connect 请求通知我"），此时驱动阻塞住 connect，等用户态回调返回：

```go
// src/ProcessDrv/nfapi/EventHandler.go:91
func tcpConnectRequest(id uint64, pConnInfo *NF_TCP_CONN_INFO) {
    if ProcessPortInt == 0 { return }
    if pConnInfo.ProcessId.Get() == uint32(ExePid) { return }      // 不能劫持自己

    _, _, ProcessName := Api.NfgetProcessNameA(pConnInfo.ProcessId.Get())
    if ProcessCheck.CheckPidByName(int32(pConnInfo.ProcessId.Get()), ProcessName) {
        _, _ = Api.NfTcpDisableFiltering(id)                       // 不在名单 → 放行
        return
    }
    if IsFilterRequests(ProcessName, pConnInfo.RemoteAddress.String()) { return }  // 微信/Steam 本机回环放行
    if isLocalNetRequest(pConnInfo) { return }                     // 自己连自己 → 放行，防环

    // 记录：本地端口 → {原始目标 IP、端口、pid}
    Process := &ProcessInfo{Pid: ..., RemoteAddress: i.String(), RemotePort: ..., Id: id}
    ProcessCheck.AddDevObj(pConnInfo.LocalAddress.GetPort(), Process)

    // 改写成 127.0.0.1:<Sunny 监听端口>
    pConnInfo.RemoteAddress.SetIP(true, net.ParseIP("127.0.0.1"))
    pConnInfo.RemoteAddress.SetPort(ProcessPortInt)
}
```

要点：

1. **回调里改结构体字段就直接生效**（`NF_TCP_CONN_INFO.remoteAddress` 在驱动侧会被读回，并且驱动会把 connect 重新发到新地址；`NF_TCP_CONN_INFO.filteringFlag` 也可以改成 `NF_ALLOW`/`NF_BLOCK` 直接放行/阻断）。
2. **映射表 key 是本地端口**，这是全流程最关键的设计：改写后本地监听只看到 `127.0.0.1:pp` 上的连接，拿不回原始目标；靠 `LocalAddress.GetPort()` 在改写时预先把原始目标存进 `ProcessCheck.Proxy[localPort]`，等连接进来再按 `conn.RemoteAddr().Port` 反查（`SunnyNet.go:2547`，两边都试一次，因为端口语义可能被系统换掉）。
3. **IPv6 分两种**：真 IPv6 改成 `[本机某个 IPv6]:port`（`getIPV6Lan`），v4-mapped 的 v6 地址则直接按 v4 处理，手写 `Data2[12..15] = 127.0.0.1`。
4. **必须防环**：Sunny 自己出去连上游、以及微信/Steam 连 `127.0.0.1` 的请求都要放行，否则会自己劫持自己。
5. `CheckPidByName` 的语义是「返回 true 表示**不要**继续」（不在名单里），默认名单为空 + `HookProcess=false`，所以**默认一个进程都不劫持**，必须先 `ProcessAddName("chrome.exe")` 或 `ProcessALLName(true, ...)`。

### 2.4 TCP 数据面：SunnyNet 在 netfilter 模式下**不过数据**

`tcpReceive`/`tcpSend`/`tcpCanSend` 全是空函数（`EventHandler.go`），也就是说它没有用 `NF_FILTER`，只是把连接"改道"。所以：

- TCP：性能开销≈0，SunnyNet 只做了一次地址改写，之后是普通的本地 socket 数据流，SunnyNet 在另一端扮演服务端（MITM）或转发器。
- UDP：用了 `NF_FILTER`，每个 UDP 包都过用户态（`udpSend`/`udpReceive` → `nf_udpPostSend/Receive`），代价大，但能拿到目标地址，对应 `SunnyNetUDP` 那套"伪 UDP 连接"。

### 2.5 卸载

`UnDrive()` → `NFAPI.UnInstall()` → `MoveFileToTempDir` 把 `.sys`/`.dll` 挪走（占用中的文件只能重启后删）。这也是为什么 SunnyNet 的卸载函数注释写着"执行成功后会立即重启系统"——Proxifier 那条路的 `UnInstall` 里直接 `shutdown /r /f /t 0`（`Proxifier/Install.go:29`）。

---

## 3. 驱动 B：Proxifier（LSP + 运行时补丁）

### 3.1 它是什么

`PrxerDrv.dll` / `PrxerNsp.dll` 的 PDB 路径是 `D:\Projects\Proxifier\Program\Repo\ProxifierWin\PrxerDrv\x64\Release\PrxerDrv.pdb`——**就是商业软件 Proxifier 的 LSP 模块**。`InstallLSP.exe` 负责注册 LSP/NSP：

```go
// src/ProcessDrv/Proxifier/Install.go:115
func baseInstall(BasePath, installFile string, x86 bool) (bool, bool) {
    lsp := BasePath + "PrxerDrv.dll"   // C:\Windows\System32\PrxerDrv.dll
    nsp := BasePath + "PrxerNsp.dll"   // C:\Windows\System32\PrxerNsp.dll
    Resource.SetAdminRun(installFile)  // 写注册表 AppCompatFlags\Layers 让它"以管理员身份运行"
    a := installLsp(installFile, lsp, x86)  // exe il → 检查已装；否则写 dll；exe l → 安装 LSP
    b := installNsp(installFile, nsp, x86)  // 同理装 NSP（namespace provider，管 DNS）
}
```

`Run(installFile, "il")` 返回 1 表示已安装，`"l"` 安装，`"n"` 装 NSP，`"un"` 卸载。注意它用**注册表 `AppCompatFlags\Layers`** 把 `installPrxer64.exe` 标记为"以管理员身份运行"，从而在非管理员进程里也能弹出 UAC 完成安装（`src/Resource/winAdminRun.go:setCompatibilitySettings`）。

LSP 的特征：`PrxerDrv.dll` 里有 `WS2_32.dll`、`WSPStartup` 一类的导入/导出，以及 `CallNamedPipeW` + `OpenMutexW`——说明它是一个"Winsock 分层服务提供者"：拦到 `connect()` 之后，用命名管道/RPC 问用户态"这条连接怎么办"。

### 3.2 加载流程（`OpenDrive(0)` → Proxifier）

```
Sunny.OpenDrive(0)                            SunnyNet.go:2290
 └ divert = &CrossCompiled.Pr{...}
   └ Install()  → Proxifier.Install()          CrossCompiled/windows.go:64
     ├ Install64() / Install32()               装 System32 和 SysWOW64 两套（32/64 位进程各自加载）
     │   └ 期间 Wow64DisableWow64FsRedirection，避免 32 位进程写 System32 时被重定向到 SysWOW64
     └ 返回 a && b && c && d（四个子步骤全成功才算成功）
   └ SetHandle() → Proxifier.SetHandle(p.TCP)   CrossCompiled/windows.go:71
     └ C.StartProxifier()                       Proxifier/proxifier.cpp:107
   └ IsRun() → Proxifier.IsInit()               OpenMutexW("Global\Proxifier32Mutex1040")
```

`ProxifierInit(myPid)` 在一个 goroutine 里（`Proxifier/main.go:init()`），循环：等 `StartProxifier` 打开 → `WAIT()` 建命名管道 server → 阻塞读一条请求 → 回调 Go → 关管道 → 再来一轮：

```cpp
// src/ProcessDrv/Proxifier/proxifier.cpp:33
static void WAIT() {
    HANDLE hPipe = CreateNamedPipeW(L"\\\\.\\pipe\\proxifier", PIPE_ACCESS_DUPLEX, 6, 1, 0,0,0, &SecurityAttributes);
    ConnectNamedPipe(hPipe, NULL);
    char buffer[BUFFER_SIZE] = {0};   // 0x534 = 1332 字节
    DWORD bytesRead = 0;
    if (ReadFile(hPipe, buffer, BUFFER_SIZE, &bytesRead, NULL)) {
        int receivedValue = *reinterpret_cast<int *>(buffer);
        if (receivedValue == bytesRead) { Call(hPipe, buffer); }   // 首 4 字节 = 本次报文长度
    }
    CloseHandle(hPipe);
}
```

`StartProxifier` 的两个命名互斥体就是"开关"和"单实例锁"：

- `Global\ProxifierStd300Mutex`：永远由本进程创建并持有，用来告诉 **PrxerDrv.dll（LSP）**"有人在监听管道了"，LSP 在 `WSPStartup` 时用 `OpenMutex` 探测它，探测不到就不启用（等于旁路）。
- `Global\Proxifier32Mutex1040`：单实例锁，`ERROR_ALREADY_EXISTS` 说明已有别的 SunnyNet/Proxifier 在接管，本进程放弃。

### 3.3 真正干活的那一步：`Call()` 里手解一块不透明结构体

LSP 通过管道送来一块 1332 字节的结构，SunnyNet 用**硬编码偏移**解析它（`Proxifier/main.go:45`）：

| 偏移 | 含义 |
|---|---|
| `0x4EC` | PID（`uint16`，小端） |
| `+8` | 进程完整路径（`wchar_t*`，UTF-16） |
| `0x419` | `family`（`2`=AF_INET，`23`=AF_INET6） |
| `0x419+2` | 端口（`uint16`，**大端**） |
| `0x419+4` / `0x419+8` | v4 / v6 目标地址原始字节 |
| `528` | 域名（`wchar_t*`，UTF-16；有域名就不用上面的 IP） |

```go
// src/ProcessDrv/Proxifier/main.go:45
__pid := int(binary.LittleEndian.Uint16(CStringToBytes(raw+0x4EC, 2)))
path  := wcharPtrToString(raw + 8)
family := int16(binary.LittleEndian.Uint16(CStringToBytes(raw+0x419, 2)))
if family == 0 { /* 协议探测/保活包，回 1020 字节的 0xfc 0x03 包 */ }
domain := wcharPtrToString(raw + 528)
port   := int(binary.BigEndian.Uint16(CStringToBytes(raw+0x419+2, 2)))
if ProcessCheck.CheckPidByName(int32(__pid), fileName) { return }   // 不在名单 → 什么都不回，LSP 自己直连
listener, _ := net.Listen("tcp", "127.0.0.1:")                       // 或 [::1]:
...
binary.BigEndian.PutUint16(WriteData[10:], uint16(listener.Addr().(*net.TCPAddr).Port))
WriteData[12..15] = 127.0.0.1
Write(hPipe, WriteData)   // 回 1020 字节（0xfc 0x03 0x02 ...）告诉 LSP 往哪儿连
```

所以 Proxifier 模式的协议是：**LSP 把 connect 请求打包 → 命名管道 → SunnyNet 现开一个临时监听端口 → 回包告诉 LSP 连这个端口 → LSP 把 app 的 socket 接到本地临时端口**。之后的处理与 Netfilter 模式完全一样（`handleClientConn`，`ProcessCheck.AddDevObj(connPort, obj)`）。

几个值得注意的细节：

- `WriteData` 里那一堆魔数（`[0]=0xfc [1]=0x03 [4]=0x01 [8]=family [0x1f] [0x3f0] [0x3f8] [1012]=0x06 [1016]=0x02`）是 Proxifier 私有协议的字段，作者自己都注释了"不知道什么玩意"。**这就是这条路不可维护的根本原因**：它依赖 Proxifier 内部实现细节，Proxifier 升级改动结构体布局，这段代码就崩。
- `Accept` 有一个 **3 秒超时**（`context.WithTimeout(..., 3*time.Second)`），超时就把监听关掉——防止 LSP 回了包却不连导致端口泄漏。
- 不支持 UDP（`CrossCompiled/windows.go` 里 `Pr` 的注释："不支持UDP"），`SetHandle` 只传了 `p.TCP`。

---

## 4. 两条路对比

| | Netfilter (`DevMode=1`) | Proxifier (`DevMode=0`) |
|---|---|---|
| 拦截层 | WFP（Win8+）/ TDI（Win7）内核驱动 | Winsock LSP + NSP（用户态分层） |
| 组件 | `netfilter2.sys` + `nfapi.dll` | `PrxerDrv.dll` + `PrxerNsp.dll` + `InstallLSP.exe` |
| 需要管理员 | 是（装驱动/服务） | 是（装 LSP 到 System32） |
| 需要重启 | 不需要（`nf_registerDriver` 当场 `CreateService` + `StartService`） | **必须**——LSP 在进程启动、`WSPStartup` 时按 Winsock 目录链加载；SunnyNet 的 `UnInstall` 甚至直接 `shutdown /r /f /t 0`（`Proxifier/Install.go:29`） |
| TCP | ✅ 只改 connect，数据不过用户态 | ✅ 改 connect，数据不过内核 |
| UDP | ✅（`NF_FILTER`，整包过用户态） | ❌ |
| 能拿 PID/进程名 | ✅ `nf_getProcessNameA` | ✅ 结构体里带 |
| 能知道原始域名 | ❌ 只有 IP（DNS 也是 TCP/UDP，可以另抓） | ✅ 有域名（`raw+528`） |
| 能改/阻断连接 | ✅ 改 `remoteAddress`、`filteringFlag=NF_BLOCK` | ⚠️ 只能在"连哪"上做选择 |
| 抓 127.0.0.1 回环 | ✅ 可（但 SunnyNet 主动放行防环） | ✅ |
| 稳定性 | 一般（README 自评；驱动蓝屏/被安全软件拦） | 一般（依赖 Proxifier 私有协议） |
| 维护性 | 中（API 有公开头文件） | **差**（硬编码偏移 + 魔数） |
| 授权 | **商业 SDK**，嵌入即分发有法律风险 | **商业软件 Proxifier 的组件**，同样有风险 |
| 签名 | 驱动必须带有效签名（Win10 1607+ 需微软签名，否则装不上） | LSP DLL 也需签名（`PrxerDrv.dll` 带 Comodo/Symantec 时间戳） |

`README.md` 里那张表也印证了取舍：

```
| Netfilter | Windows | 127.0.0.1捕获 ✅ | 内网捕获 ✅ | 兼容性 一般 |
| Proxifier | Windows | ✅              | ✅          | 一般       |
| Tun(WinDivert) | Windows | ❌(127.0.0.1) | ✅      | 较好       |
```

---

## 5. 对我们的 IPProxy 项目意味着什么

### 5.1 我们要的东西，这两条路确实能给

我们的网关目前只服务"愿意填代理的程序"（浏览器、curl、爬虫）。真正难搞的是：

- 硬编码直连、忽略系统代理的程序（游戏客户端、Electron 打包的 app、某些采集器）
- 只能设 SOCKS4 的老程序
- 需要按进程分流（Chrome 走 A 池，某采集器走 B 池）

驱动劫持就是解这类问题的标准答案，而且它的语义正好是**连接级重定向**——这和我们 `dialer.Connect` 的粒度完全一致：一条 TCP 连接 = 一次上游 IP 选择 = 一次计费。这一点很关键（见 §5.3）。

### 5.2 但不能直接抄这两条路

| 问题 | Netfilter | Proxifier |
|---|---|---|
| 闭源二进制 | `netfilter2.sys` 是商业 SDK，嵌入分发无授权 | 直接是 Proxifier 商业软件的组件 |
| 无源码 | 出问题只能看黑盒 | 出问题只能看黑盒 |
| 签名 | 驱动签名我们拿不到 | 同上 |
| 可维护 | 中 | 差（硬编码偏移） |
| 与我们技术栈 | 需要 cgo + C 桥接 + 打包 sys/dll | 同左，还要装 LSP + 重启 |

**更重要的**：这两条路都会把连接"变成本地连接"，然后 SunnyNet 在另一端当服务端。我们要的是"透明转发"，不需要 MITM、不需要解析 HTTP，用它们等于背了一个抓包中间件的全部复杂度（证书、TLS 指纹、HTTP/2、脚本引擎……）来干一件只需要 `io.Copy` 的事。

### 5.3 建议：Windows 上用 WinDivert，但别抄 SunnyNet 的 TCP 栈

SunnyNet 有第三条路（`DevMode=2`，`src/ProcessDrv/tun/WinDivert/`）。看完实现后必须说清楚：**它不是在重定向，而是把整条 TCP 连接在用户态重新实现了一遍**。

```go
// src/ProcessDrv/tun/WinDivert/tcp.go:83
if tcp.SYN && !tcp.ACK {
    pid, name := getPidByPort("tcp", uint16(tcp.SrcPort))   // 查 TCP 表拿 PID
    if d.pidFromCheck(pid, name) { h.Send(data, addr); return }
    s := NewDevConn(h, clientIP, clientPort, serverIP, serverPort, v4, addr.Clone(), tcp.Seq)
    sessions[clientPort] = s
    SendSynAckToClient(h, s, addr, tcp.Seq)                 // 伪造 SYN/ACK
    go call(s)                                              // s 实现了 net.Conn
    return
}
```

`DevConn`（`conn.go`）自己维护 `clientNext / serverISN / serverSeqNext`、乱序包重组表 `inChSeg`、超时和 `bytes.Buffer`，才让上层看到的是一个 `net.Conn`。好处是"上层代码零改动"，代价是**我们得自己保证 TCP 语义正确**（重传、窗口、SACK、乱序、时间戳选项、Nagle……）。这不是能"顺手维护"的代码量，而且 SunnyNet 这份还用 `mm.Lock()` 全局锁串行化了所有包处理（`tcp.go:71`）。

**我们该做的是标准 WinDivert NAT 重定向**，而不是重写 TCP：

1. **拦截**：`WinDivertOpen("outbound and tcp and tcp.SYN and !tcp.ACK", ...)`，只关心 SYN。
2. **改写 + 重注入**：把 IP 层 dst 改成 `127.0.0.1`、TCP dstPort 改成 `8899`，重算校验和，`Send()` 注入。客户端的 socket 仍然以为自己在连原始目标。
3. **回程改写**：另开一个 handle 抓本机 listener 出去的包，把源地址改回"该客户端期望的原始目标"再注入。需要一张 `(clientIP:clientPort) ↔ (原始 dst, 本地 sock)` 的 NAT 表。
4. **映射表复用**：这张 NAT 表正好就是 SunnyNet 里 `ProcessCheck.Proxy[localPort] → {原始目标, PID}` 的等价物，也是我们入口层唯一需要新增的东西。

必须知道的现实约束：

- **PID 拿不到现成的**：`WINDIVERT_ADDRESS` 里没有 PID 字段（SunnyNet 也是靠 `getPidByPort` 去查 `GetExtendedTcpTable`，`tcp.go:37`，还加了 TTL 缓存）。每 SYN 一次 O(连接数) 的查表开销，量大时要自己按端口建缓存，或者干脆只按"目标 IP/端口"分流。
- **许可**：WinDivert 是 **LGPLv3 / GPLv2 双许可**（`tun/WinDivert/divert/LICENSE`），不是 BSD。动态链接 `WinDivert.dll` + 单独分发 `.sys` 是 LGPL 的常规用法，但**闭源分发前要确认法务口径**，不要把它的 C 源码静态编进可执行文件。
- **签名**：WinDivert 官方发布的 `WinDivert64.sys` 带有效签名，可以直接 `sc create`（`tun/windows.go:72`）。这是它相对任何自研/第三方内核驱动的决定性优势——**我们不用自己买驱动签名**。
- **不需要装 LSP、不需要重启**：驱动是 demand-start 服务，退出时 `sc stop`/`sc delete`（`tun/windows.go:63`）。比 Proxifier 那条路（必须重启）好一个数量级。
- **域名**：TCP 层只有 IP。要么接受日志里显示 IP，要么同时抓 DNS（SunnyNet 的 `WinDivert/dns.gbak` 就是这个思路，但在本仓库里被改名停用了），要么让客户端走 `socks5h` 语义。

**最省事的架构**（和我们现有代码几乎无缝）：

```
app ──connect(1.2.3.4:443)──► WinDivert 劫持
                                  │ 改写成 127.0.0.1:8899（双向 NAT）
                                  ▼
                        ipproxy HTTP 入口（已有）
                                  │
                                  ▼
                        dialer.Connect(host, port)（已有）
                                  │  ← 这里才是唯一需要改的地方：
                                  ▼    把"原始目标"从 WinDivert 的映射表里取出来
                        上游短效 IP（已有：hedge、预算、计费）
```

我们 `README.md` 的「本期不做」里已经写了对的方向：

> **WinDivert 透明劫持**（强制不支持代理的程序走代理）：入口层已把唯一的出口收敛成 `dialer.Connect` / `dialer.Forward`，后期用 `WinDivert.dll` 的用户态 API 重定向流量进来即可复用全部池与重试逻辑，不需要改核心。

这次分析后要补两句：

- **必须解决"原始目标从哪来"**。改写后本地入口只看到 `127.0.0.1:8899`，和 SunnyNet 遇到的是同一个问题。SunnyNet 的答案是"客户端本地端口 → 原始目标"的映射表（`ProcessCheck.AddDevObj`）。我们同样在 SYN 改写时记 `clientPort → {dstIP, dstPort, pid}`，入口层用 `conn.RemoteAddr().Port` 反查——注意这张表要**同时用于回程改写**，否则客户端会因为"回包源地址不对"直接丢弃。
- **不能只做 RST 注入**：看到 SYN 就回 RST 让 app 重连本地端口，只有愿意重试的客户端才生效，绝大多数程序收到 RST 就当失败。SunnyNet 的 WinDivert 实现选了"伪造 SYN/ACK"也是同一个原因——但那是重写 TCP，代价太大。改包 + 双向 NAT 才是正解。
- **不劫持自己的出站**：ipproxy 自己连上游也会被 WinDivert 拦，必须按 PID 放行（PID 从 `getPidByPort` 那类查表拿）。SunnyNet 在 Netfilter 的 `tcpConnectRequest` 开头就 `return` 掉 `ExePid`，WinDivert 里也有 `_myPid` 判断（`ProcessCheck.go:6`）。
- **回环要放行**：目标是 `127.0.0.1`/`::1` 的连接不能再劫持，否则自己劫持自己（SunnyNet 的 `isLocalNetRequest` 就是为此，`WinDivert/tcp.go:73` 也直接 `h.Send` 放行 loopback）。注意这也意味着 **SunnyNet 的 WinDivert 模式抓不到本机回环**，README 表里那行 `127.0.0.1捕获 ❌` 就是这个原因，不是 WinDivert 的能力限制。
- **UDP 先不做**：WinDivert 抓 UDP 没问题，但 SOCKS5 `UDP ASSOCIATE` 我们本来就没实现（回 `0x07`），DNS 可以单独处理（劫持 53 端口走 `socks5h` 或本地 DNS 转发），不必做完整 UDP 中继。
- **计费口径不变**：一条被劫持的 TCP 连接 = 一次 `dialer.Connect` = 最多 `max_attempts` 个上游 IP。这和我们现有的 hedge 预算天然对齐，`cost.max_leases_per_*` 的保护继续有效。

### 5.4 如果一定要用 Netfilter 这条现成轮子

只有当"必须支持 UDP、必须支持 127.0.0.1 回环、必须支持 Win7"三条同时成立时才值得考虑，且必须：

1. 向 netfiltersdk 官方取得商业授权（SunnyNet 自己也是"SDK 用户"，不是作者）。
2. 自己买代码签名证书给 `.sys` 签名，否则 Win10/11 上装不上（Win10 1607+ 强制要求微软签名，普通 EV 证书只能签"非 PnP"驱动且有条件）。
3. 接受 cgo：`nf_init` 的回调桥接必须走 C（SunnyNet 注释：x86 下直接 syscall 调 DLL 回调参数会错），这意味着我们的"单文件无 CGO 可执行"要破功。
4. 替代方案对比：**WinDivert 的驱动签名由官方提供**（他们持有微软签名），这是它相对一切自研/第三方内核驱动的决定性优势。

---

## 6. 一页速查

**Netfilter 调用链**

```
OpenDrive(1) → NFAPI.Install()
  → nfapi.Install()      写 .sys + .dll（embed）
  → Api.Load(dll)        NewLazyDLL ×60
  → NfRegisterDriver()   建/启内核服务
  → NfInit()             CGO → Driver.c:NfDriverInit → nf_init(name, &eh)
  → AddRule ×6           TCP OUT: NF_INDICATE_CONNECT_REQUESTS
                         UDP OUT/IN: NF_FILTER
  → SetHandle()          ProcessPortInt = Sunny 端口
驱动回调 tcpConnectRequest(id, pConnInfo)
  → 查名单 → 记 ProcessCheck.Proxy[localPort] = {原始 IP, 端口, PID}
  → pConnInfo.RemoteAddress = 127.0.0.1:ProcessPortInt
```

**Proxifier 调用链**

```
OpenDrive(0) → Pr.Install()
  → Proxifier.Install()  写 System32/SysWOW64 两套 DLL，InstallLSP.exe il/l/n
  → SetHandle(TCP)       StartProxifier()：占 Global\ProxifierStd300Mutex（LSP 探测用）
                                            单实例锁 Global\Proxifier32Mutex1040
ProxifierInit goroutine 循环
  → CreateNamedPipe("\\\\.\\pipe\\proxifier") → ReadFile(1332B)
  → Call(raw)            手解偏移：PID@0x4EC、路径@+8、family@0x419、port@0x419+2、域名@528
  → net.Listen("127.0.0.1:") 现开临时端口
  → WriteFile(1020B)     0xfc 0x03 + family + 端口 + 127.0.0.1
  → Accept()             → ProcessCheck.AddDevObj(connPort, {原始目标, PID}) → handleClientConn
```

**最终判断**

| 问题 | 答案 |
|---|---|
| 这两个驱动能强制任意程序走代理吗？ | **能**，且都是 connect 级重定向，粒度和我们 `dialer` 完全对得上 |
| 能拿到原始目标吗？ | Netfilter 只有 IP；Proxifier 有域名（偏移 528 处的 UTF-16） |
| 能只劫持指定进程吗？ | 能，`ProcessCheck` 名单 + PID；默认是"谁都不劫持" |
| 能排除某个域名/端口吗？ | Netfilter 可以在规则里按 remotePort/IP 过滤，也可以在回调里 `NF_ALLOW` |
| 适合嵌进 ipproxy 吗？ | **不适合**：授权、签名、cgo、维护性四重代价 |
| 那用什么？ | **WinDivert**（LGPLv3/GPLv2、官方签名、免重启），做双向 NAT 改写，架构与现有 `dialer` 完全兼容 |
| 最难的一点是什么？ | 改写目标后"原始目标"丢失 → 需要 `localPort → 原始目标` 映射表（SunnyNet 已示范） |
