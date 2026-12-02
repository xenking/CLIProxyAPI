package oauthrefresh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

// Replace writes private JSON and makes both its contents and directory entry durable.
func Replace(path string, value any) error {
	return ReplaceWithPrefix(path, ".oauth-write-*", value)
}

func ReplaceWithPrefix(path, pattern string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return replaceCredential(path, pattern, func(temp string) error {
		return os.WriteFile(temp, raw, 0o600)
	})
}

// ReplaceCredential lets a token storage implementation serialize the new
// credential before exposing it to readers.
func ReplaceCredential(path string, write func(string) error) error {
	return replaceCredential(path, ".oauth-write-*", write)
}

func replaceCredential(path, pattern string, write func(string) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Close(); err != nil {
		return err
	}
	if err := write(temp); err != nil {
		return err
	}
	if err := SyncFile(temp); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	return SyncDir(dir)
}

func SyncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	return f.Sync()
}

func SyncDir(path string) error {
	// Windows does not support FlushFileBuffers on directory handles.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
