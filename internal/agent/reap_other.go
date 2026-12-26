//go:build !linux

package agent

import "log/slog"

func reapExecInheritedChildren(_ string, _ *slog.Logger) {}

func reapZombies() {}
