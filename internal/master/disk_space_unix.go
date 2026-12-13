//go:build !windows

package master

import "syscall"

func availableDiskBytes(dir string) int64 {
	if dir == "" {
		dir = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0
	}
	// Bavail is blocks available to unprivileged users; guard against uint64 overflow.
	avail := uint64(st.Bavail) * uint64(st.Bsize)
	if avail > uint64(1<<62) {
		return int64(1 << 62)
	}
	return int64(avail)
}
