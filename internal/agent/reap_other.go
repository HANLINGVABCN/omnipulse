//go:build !linux

package agent

import "log/slog"

func reapExecInheritedChildren(_ *slog.Logger) {}
