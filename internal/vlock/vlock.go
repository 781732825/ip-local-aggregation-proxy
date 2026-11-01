// Package vlock takes a process-wide exclusive lock on a file so a second copy of
// the program refuses to start.
package vlock

import (
	"errors"
	"fmt"
	"os"
)

// ErrAlreadyRunning means another process holds the lock.
var ErrAlreadyRunning = errors.New("已有实例在运行")

// Lock is a held file lock.
type Lock struct {
	f    *os.File
	path string
}

// Path reports the lock file location.
func (l *Lock) Path() string { return l.path }

// Release drops the lock. Safe to call twice.
//
// The file itself is deliberately NOT deleted: on Windows deleting a file that
// another process may be opening to test the lock turns a clean contention into a
// confusing "file in use" error, and a leftover zero-byte lock file costs nothing.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := unlock(l.f)
	cerr := l.f.Close()
	l.f = nil
	if err != nil {
		return err
	}
	return cerr
}

// Acquire takes an exclusive lock on path, creating the file if needed.
//
// ownerPID is written into the file on a best-effort basis so the "already running"
// message can name the other process instead of just failing.
func Acquire(path string, ownerPID int) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("无法打开锁文件 %s: %w（请把程序放到可写目录，或用 --data 指定）", path, err)
	}
	if err := lock(f); err != nil {
		f.Close()
		if errors.Is(err, ErrAlreadyRunning) {
			return nil, fmt.Errorf("%w（%s 已被占用）", ErrAlreadyRunning, path)
		}
		return nil, fmt.Errorf("锁定 %s 失败: %w", path, err)
	}
	// Informational only: another process reading it for the error message must
	// never be able to affect correctness.
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(fmt.Sprintf("%d\n", ownerPID)), 0)
	return &Lock{f: f, path: path}, nil
}
