//go:build windows

package ops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

// ErrLockTimeout is returned when an exclusive lock cannot be acquired in time.
var ErrLockTimeout = errors.New("lock timeout")

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// FileLock holds an exclusive lock on a local file via Win32 LockFileEx.
type FileLock struct {
	file *os.File
}

// AcquireFileLock acquires an exclusive lock on path using kernel32 LockFileEx.
// Lock files must live on local disk, never on SMB/NFS shares.
func AcquireFileLock(path string, timeoutSec float64) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	var ol syscall.Overlapped
	if timeoutSec < 0 {
		r1, _, e1 := procLockFileEx.Call(
			uintptr(f.Fd()),
			uintptr(lockfileExclusiveLock),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ol)),
		)
		if r1 == 0 {
			_ = f.Close()
			return nil, e1
		}
		return &FileLock{file: f}, nil
	}
	deadline := time.Now().Add(time.Duration(timeoutSec * float64(time.Second)))
	for {
		r1, _, _ := procLockFileEx.Call(
			uintptr(f.Fd()),
			uintptr(lockfileExclusiveLock|lockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ol)),
		)
		if r1 != 0 {
			return &FileLock{file: f}, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s", ErrLockTimeout, path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Release unlocks and closes the lock file.
func (l *FileLock) Release() {
	if l == nil || l.file == nil {
		return
	}
	var ol syscall.Overlapped
	_, _, _ = procUnlockFileEx.Call(
		uintptr(l.file.Fd()),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	_ = l.file.Close()
	l.file = nil
}
