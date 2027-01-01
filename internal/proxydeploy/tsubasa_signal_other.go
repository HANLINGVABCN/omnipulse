//go:build !unix

package proxydeploy

import "errors"

func sendSIGHUP(pid int) error {
	return errors.ErrUnsupported
}

func sendSIGTERM(pid int) error {
	return errors.ErrUnsupported
}
