//go:build !windows

package ops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ErrLockTimeout is returned when an exclusive lock cannot be acquired in time.
var ErrLockTimeout = errors.New("lock timeout")

// FileLock holds an advisory exclusive lock on a local file.
type FileLock struct {
	file *os.File
}

// AcquireFileLock acquires an exclusive advisory lock on path.
// If timeoutSec >= 0, it returns ErrLockTimeout after waiting that many seconds.
// Lock files must live on local disk, never on SMB/NFS shares.
func AcquireFileLock(path string, timeoutSec float64) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if timeoutSec < 0 {
		for {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				_ = f.Close()
				return nil, err
			}
			return &FileLock{file: f}, nil
		}
	}
	deadline := time.Now().Add(time.Duration(timeoutSec * float64(time.Second)))
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &FileLock{file: f}, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, err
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
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}
