//go:build unix

package proxydeploy

import (
	"os"
	"syscall"
)

func sendSIGHUP(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Signal(syscall.SIGHUP)
}
