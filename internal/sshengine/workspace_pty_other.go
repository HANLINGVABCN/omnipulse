//go:build !linux

package sshengine

import "net/http"

func (e *Engine) handleWorkspaceTerminalWS(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusNotImplemented, "当前操作系统暂不支持内置本地 PTY 终端")
}
