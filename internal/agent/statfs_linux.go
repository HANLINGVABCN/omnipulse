//go:build linux

package agent

import "syscall"

func statfsInfo(path string) (diskStatfsResult, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return diskStatfsResult{}, err
	}
	return diskStatfsResult{
		Total: st.Blocks * uint64(st.Bsize),
		Avail: st.Bavail * uint64(st.Bsize),
		Fsid:  st.Fsid.X__val,
	}, nil
}
