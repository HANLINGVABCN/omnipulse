//go:build !linux

package sshengine

import (
	"context"
	"errors"
	"os/exec"
)

func workspaceSandboxSupported() bool {
	return false
}

func (e *Engine) execWorkspaceCommand(ctx context.Context, cfg WorkspaceConfig, cmdStr string) (int, string, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", cmdStr)
	cmd.Dir = cfg.Directory
	out, runErr := cmd.CombinedOutput()
	if len(out) > maxOutputLimit {
		out = out[:maxOutputLimit]
	}
	code := 0
	if runErr != nil {
		code = 1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		}
	}
	return code, string(out), nil
}
