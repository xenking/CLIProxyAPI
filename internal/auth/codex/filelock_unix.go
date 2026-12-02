//go:build !windows

package codex

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func acquireInterProcessLockFile(authFilePath string) (func(), error) {
	path := canonicalLockPath(authFilePath)
	// The directory inode survives credential replacement and does not require a
	// sidecar file. Do not run old and new gateway builds on the same auth-dir.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		_ = dir.Close()
		return nil, fmt.Errorf("failed to lock credential directory: %w", err)
	}
	release := func() { _ = dir.Close() }
	if err := removeLegacyLock(path + ".lock"); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func removeLegacyLock(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("legacy credential writer is still active: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
