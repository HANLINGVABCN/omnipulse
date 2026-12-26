//go:build !linux && !darwin

package agent

import "errors"

func statfsInfo(_ string) (diskStatfsResult, error) {
	return diskStatfsResult{}, errors.New("statfs unsupported on this OS")
}
