//go:build linux

package sshengine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"github.com/gorilla/websocket"
)

const (
	ioctlTIOCGPTN   = 0x80045430
	ioctlTIOCSPTLCK = 0x40045431
	ioctlTIOCSWINSZ = 0x5414
)

type winsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

func openLinuxPTY() (master *os.File, slave *os.File, err error) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	var ptyNo uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptyNo))); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, errno
	}
	var unlock int32 = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, errno
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptyNo), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		return nil, nil, err
	}
	return ptmx, pts, nil
}

func setPTYWinSize(f *os.File, cols, rows int) {
	if cols < 20 || cols > 400 {
		cols = 120
	}
	if rows < 6 || rows > 200 {
		rows = 30
	}
	ws := winsize{Rows: uint16(rows), Cols: uint16(cols)}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ioctlTIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

func (e *Engine) handleWorkspaceTerminalWS(w http.ResponseWriter, r *http.Request) {
	if _, err := e.requireWorkspaceEnabled(); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	dir, err := e.resolveWorkspacePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if st, statErr := os.Stat(dir); statErr != nil || !st.IsDir() {
		dir, err = e.resolveWorkspacePath("")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	ptmx, pts, err := openLinuxPTY()
	if err != nil {
		_ = conn.WriteJSON(map[string]any{"type": "error", "message": "无法创建本地 PTY: " + err.Error()})
		return
	}
	setPTYWinSize(ptmx, 120, 30)

	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			_ = ptmx.Close()
			_ = conn.Close()
		})
	}
	termID := e.registerWorkspaceTerm(closeSession)
	defer e.unregisterWorkspaceTerm(termID)

	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/bash"
		if _, err := os.Stat(shell); err != nil {
			shell = "/bin/sh"
		}
	}
	cmd := exec.Command(shell, "-l")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	cmd.Stdin = pts
	cmd.Stdout = pts
	cmd.Stderr = pts
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}

	if err := cmd.Start(); err != nil {
		_ = pts.Close()
		_ = conn.WriteJSON(map[string]any{"type": "error", "message": "无法启动本地 Shell: " + err.Error()})
		closeSession()
		return
	}
	_ = pts.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, rErr := ptmx.Read(buf)
			if n > 0 {
				if wErr := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	for {
		mt, data, rErr := conn.ReadMessage()
		if rErr != nil {
			break
		}
		if mt == websocket.TextMessage {
			var ctrl struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
				Data string `json:"data"`
			}
			if json.Unmarshal(data, &ctrl) == nil && ctrl.Type != "" {
				if ctrl.Type == "resize" {
					setPTYWinSize(ptmx, ctrl.Cols, ctrl.Rows)
					continue
				}
				if ctrl.Type == "input" {
					_, _ = ptmx.Write([]byte(ctrl.Data))
					continue
				}
			}
		}
		_, _ = ptmx.Write(data)
	}

	closeSession()
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()
	<-done
}
