// Package nfapi binds netfilter2.sys.
//
// Everything structure-related lives in bridge.c on purpose: netfilter2.h wraps
// its structs in #pragma pack(push, 1), and a hand-mirrored Go struct silently
// misaligns ip_family/filteringFlag. When that happens nf_addRule still returns
// success but matches nothing, which is a very expensive bug to chase.
package nfapi

/*
#cgo CFLAGS: -I${SRCDIR}
#include "bridge.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// DriverName is the kernel service name. It is deliberately distinct from
// SunnyNet's "SunnyFilter2" so both can coexist (they never do, but a leftover
// install from another tool must not block us).
const DriverName = "ipproxy_nf"

// Process holds the loaded DLL handles.
type Process struct {
	dll *syscall.LazyDLL

	nfInit       *syscall.LazyProc
	nfFree       *syscall.LazyProc
	nfRegister   *syscall.LazyProc
	nfUnregister *syscall.LazyProc
	nfAddRule    *syscall.LazyProc
	nfDeleteRule *syscall.LazyProc
	nfDisable    *syscall.LazyProc
	nfGetProcNm  *syscall.LazyProc

	mu       sync.Mutex
	loaded   bool
	inited   bool
	initOnce sync.Once
}

// ConnRequest is one outgoing connection the driver is holding while it waits
// for our verdict.
type ConnRequest struct {
	ID     uint64
	PID    uint32
	Family uint16
	Local  Sockaddr
	Remote Sockaddr
}

// Sockaddr is a decoded sockaddr_in / sockaddr_in6 from the driver.
type Sockaddr struct {
	IP   net.IP
	Port uint16
}

func (s Sockaddr) String() string {
	return net.JoinHostPort(s.IP.String(), fmt.Sprint(s.Port))
}

// ConnectHandler decides what to do with a pending connect. Returning true
// means "redirect to localhost:localPort"; the caller must have recorded the
// original destination before returning.
type ConnectHandler func(req ConnRequest) (redirect bool, localPort uint16)

// CloseHandler is called when a connection ends, so the mapping can be dropped.
type CloseHandler func(id uint64, pid uint32, localPort uint16)

// OpenHandler is called once when the driver starts delivering callbacks, on a
// driver thread. It exists so the caller can notice that filtering is live.
type OpenHandler func()

var (
	globalMu       sync.RWMutex
	onConnect      ConnectHandler
	onClose        CloseHandler
	onOpen         OpenHandler
	callbacksAlive int64
)

// CallbackCount reports how many connect callbacks have been delivered. Used to
// prove the driver is actually filtering rather than merely loaded.
func CallbackCount() int64 { return atomic.LoadInt64(&callbacksAlive) }

// SetHandlers installs the callbacks. Must be called before Init.
func SetHandlers(open OpenHandler, connect ConnectHandler, closed CloseHandler) {
	globalMu.Lock()
	onOpen, onConnect, onClose = open, connect, closed
	globalMu.Unlock()
}

// Load reads nfapi.dll from path and resolves its entry points.
func Load(path string) (*Process, error) {
	p := &Process{dll: syscall.NewLazyDLL(path)}
	if err := p.dll.Load(); err != nil {
		return nil, fmt.Errorf("加载 nfapi.dll 失败: %w", err)
	}
	p.nfInit = p.dll.NewProc("nf_init")
	p.nfFree = p.dll.NewProc("nf_free")
	p.nfRegister = p.dll.NewProc("nf_registerDriver")
	p.nfUnregister = p.dll.NewProc("nf_unRegisterDriver")
	p.nfAddRule = p.dll.NewProc("nf_addRule")
	p.nfDeleteRule = p.dll.NewProc("nf_deleteRules")
	p.nfDisable = p.dll.NewProc("nf_tcpDisableFiltering")
	p.nfGetProcNm = p.dll.NewProc("nf_getProcessNameA")

	// Touch every proc we depend on: a missing export only fails at call time,
	// which would surface as a confusing driver error much later.
	for name, proc := range map[string]*syscall.LazyProc{
		"nf_init": p.nfInit, "nf_registerDriver": p.nfRegister,
		"nf_addRule": p.nfAddRule, "nf_tcpDisableFiltering": p.nfDisable,
		"nf_getProcessNameA": p.nfGetProcNm,
	} {
		if err := proc.Find(); err != nil {
			return nil, fmt.Errorf("nfapi.dll 缺少导出函数 %s: %w", name, err)
		}
	}
	p.loaded = true
	return p, nil
}

// RegisterDriver creates and starts the kernel service. The .sys file must
// already exist in System32\drivers.
func (p *Process) RegisterDriver() error {
	nb, err := syscall.BytePtrFromString(DriverName)
	if err != nil {
		return err
	}
	r, _, callErr := p.nfRegister.Call(uintptr(unsafe.Pointer(nb)))
	if r != 0 {
		return fmt.Errorf("注册驱动失败 (ret=%d): %w", r, callErr)
	}
	return nil
}

// UnregisterDriver stops and removes the kernel service.
func (p *Process) UnregisterDriver() error {
	nb, err := syscall.BytePtrFromString(DriverName)
	if err != nil {
		return err
	}
	r, _, callErr := p.nfUnregister.Call(uintptr(unsafe.Pointer(nb)))
	if r != 0 {
		return fmt.Errorf("卸载驱动失败 (ret=%d): %w", r, callErr)
	}
	return nil
}

// Init hands the event handler table to the driver.
//
// This must go through the C bridge: cgo's exported function types differ from
// the driver's expected signatures in const-ness, so assigning go_* pointers
// directly fails to compile.
func (p *Process) Init() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inited {
		return nil
	}
	name := C.CString(DriverName)
	defer C.free(unsafe.Pointer(name))

	rc := C.nf_bridge_init(C.uintptr_t(p.nfInit.Addr()), name)
	if rc != 0 {
		return fmt.Errorf("nf_init 失败 (rc=%d)，可能已有其他程序占用驱动", int32(rc))
	}
	p.inited = true
	return nil
}

// AddTCPConnectRules installs the filter rules that make the driver ask us
// before each outgoing TCP connect.
func (p *Process) AddTCPConnectRules() error {
	const (
		ipprotoTCP                = 6
		directionOut              = 2
		afInet                    = 2
		afInet6                   = 23
		nfIndicateConnectRequests = 16
	)
	for _, family := range []C.int{afInet, afInet6} {
		r := C.nf_bridge_add_rule(
			C.uintptr_t(p.nfAddRule.Addr()),
			ipprotoTCP, directionOut, family, nfIndicateConnectRequests,
		)
		if r != 0 {
			return fmt.Errorf("nf_addRule family=%d 失败 (ret=%d)", int(family), int32(r))
		}
	}
	return nil
}

// DeleteRules removes every rule this process installed.
func (p *Process) DeleteRules() {
	if p.nfDeleteRule == nil {
		return
	}
	_, _, _ = p.nfDeleteRule.Call()
}

// DisableFiltering releases one connection so it goes straight out.
func (p *Process) DisableFiltering(id uint64) {
	if p.nfDisable == nil {
		return
	}
	_, _, _ = p.nfDisable.Call(uintptr(id))
}

// Free releases the driver's callback registration.
func (p *Process) Free() {
	if p.nfFree == nil {
		return
	}
	_, _, _ = p.nfFree.Call()
}

// ProcessName resolves a PID to its exe name via the driver.
//
// nf_getProcessNameA returns BOOL, not a length: a non-zero return means the
// buffer was filled with a NUL-terminated ANSI path. Treating the return value as
// a length silently yields an empty name for every process, which makes the
// whitelist never match and the whole hijack silently do nothing.
func (p *Process) ProcessName(pid uint32) string {
	if p.nfGetProcNm == nil {
		return ""
	}
	buf := make([]byte, 520)
	ok, _, _ := p.nfGetProcNm.Call(
		uintptr(pid),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if ok == 0 {
		return ""
	}
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	return baseName(string(buf[:n]))
}

func baseName(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '\\' || p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

// ErrNotInitialized guards calls made before Init.
var ErrNotInitialized = errors.New("netfilter 驱动未初始化")

//export go_threadStart
func go_threadStart() {}

//export go_threadEnd
func go_threadEnd() {}

//export go_tcpConnectRequest
func go_tcpConnectRequest(id C.uint64_t, p unsafe.Pointer) {
	atomic.AddInt64(&callbacksAlive, 1)
	globalMu.RLock()
	open, h := onOpen, onConnect
	globalMu.RUnlock()
	if open != nil {
		open()
	}
	if h == nil || p == nil {
		return
	}
	req := decodeConnInfo(uint64(id), p)
	redirect, port := h(req)
	if redirect {
		writeRedirect(p, port)
	}
}

//export go_tcpConnected
func go_tcpConnected(id C.uint64_t, p unsafe.Pointer) {}

//export go_tcpClosed
func go_tcpClosed(id C.uint64_t, p unsafe.Pointer) {
	if p == nil {
		return
	}
	globalMu.RLock()
	h := onClose
	globalMu.RUnlock()
	if h == nil {
		return
	}
	var local [28]byte
	C.nf_ci_local(p, (*C.uchar)(unsafe.Pointer(&local[0])))
	h(uint64(id), uint32(C.nf_ci_pid(p)), uint16(C.nf_sock_port((*C.uchar)(unsafe.Pointer(&local[0])))))
}

//export go_tcpReceive
func go_tcpReceive(id C.uint64_t, buf *C.char, l C.int) {}

//export go_tcpSend
func go_tcpSend(id C.uint64_t, buf *C.char, l C.int) {}

//export go_tcpCanReceive
func go_tcpCanReceive(id C.uint64_t) {}

//export go_tcpCanSend
func go_tcpCanSend(id C.uint64_t) {}

//export go_udpCanReceive
func go_udpCanReceive(id C.uint64_t) {}

//export go_udpCanSend
func go_udpCanSend(id C.uint64_t) {}

//export go_udpCreated
func go_udpCreated(id C.uint64_t, p unsafe.Pointer) {}

//export go_udpClosed
func go_udpClosed(id C.uint64_t, p unsafe.Pointer) {}

//export go_udpConnectRequest
func go_udpConnectRequest(id C.uint64_t, p unsafe.Pointer) {}

//export go_udpReceive
func go_udpReceive(id C.uint64_t, remote unsafe.Pointer, buf *C.char, l C.int, opt unsafe.Pointer) {}

//export go_udpSend
func go_udpSend(id C.uint64_t, remote unsafe.Pointer, buf *C.char, l C.int, opt unsafe.Pointer) {}

// decodeConnInfo reads a packed NF_TCP_CONN_INFO through C accessors. Reading
// the packed struct's fields from Go is not reliable, so every layout
// assumption stays in bridge.c.
func decodeConnInfo(id uint64, p unsafe.Pointer) ConnRequest {
	var local, remote [28]byte
	C.nf_ci_local(p, (*C.uchar)(unsafe.Pointer(&local[0])))
	C.nf_ci_remote(p, (*C.uchar)(unsafe.Pointer(&remote[0])))
	return ConnRequest{
		ID:     id,
		PID:    uint32(C.nf_ci_pid(p)),
		Family: uint16(C.nf_ci_family(p)),
		Local:  decodeSockaddr(local[:]),
		Remote: decodeSockaddr(remote[:]),
	}
}

// decodeSockaddr parses sockaddr_in or sockaddr_in6 from a 28-byte buffer.
// Family and port are network byte order on the wire.
func decodeSockaddr(b []byte) Sockaddr {
	if len(b) < 28 {
		return Sockaddr{}
	}
	family := uint16(b[0]) | uint16(b[1])<<8
	port := uint16(b[2])<<8 | uint16(b[3])
	switch family {
	case syscall.AF_INET:
		ip := make(net.IP, 4)
		copy(ip, b[4:8])
		return Sockaddr{IP: ip, Port: port}
	case syscall.AF_INET6:
		ip := make(net.IP, 16)
		copy(ip, b[8:24])
		return Sockaddr{IP: ip, Port: port}
	}
	return Sockaddr{Port: port}
}

// writeRedirect rewrites the destination in place to 127.0.0.1:port. The driver
// reads the struct back after the callback returns, so the mutation is the
// whole mechanism.
func writeRedirect(p unsafe.Pointer, port uint16) {
	C.nf_write_redirect(p, C.ushort(port))
}
