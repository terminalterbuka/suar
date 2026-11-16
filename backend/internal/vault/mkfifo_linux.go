package vault

import "syscall"

// mkfifo creates a named pipe at path (Linux test helper).
func mkfifo(path string) error {
	return syscall.Mkfifo(path, 0o600)
}
