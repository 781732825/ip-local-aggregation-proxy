//go:build !windows

package vlock

import (
	"os"
	"syscall"
)

// lock uses flock on POSIX, which is released by the kernel when the process exits
// -- the same property the Windows LockFileEx path depends on.
func lock(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if err == syscall.EWOULDBLOCK {
			return ErrAlreadyRunning
		}
		return err
	}
	return nil
}

func unlock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
