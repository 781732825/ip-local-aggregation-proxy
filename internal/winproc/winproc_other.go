//go:build !windows

package winproc

import "errors"

// errUnsupported is returned on platforms without a process snapshot API.
//
// The panel runs on Windows (the hijack driver does), so this only exists so the
// package compiles on a developer machine of any OS rather than being tangled in
// build tags at every call site.
var errUnsupported = errors.New("当前平台不支持进程枚举")

func list() ([]Process, error) { return nil, errUnsupported }
