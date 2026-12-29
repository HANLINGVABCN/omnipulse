package agent

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var systemdUnitNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,128}$`)

type SystemdServiceItem struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	UnitFile    string `json:"unit_file"` // enabled | disabled | static | masked | indirect | ""
	Description string `json:"description"`
	Critical    bool   `json:"critical"`
}

func isCriticalSystemdUnit(unit string) bool {
	u := strings.ToLower(strings.TrimSpace(unit))
	switch u {
	case "omnipulse-agent.service", "omnipulse-master.service", "ssh.service", "sshd.service",
		"systemd-networkd.service", "networking.service", "networkmanager.service", "systemd-resolved.service":
		return true
	}
	return false
}

func normalizeSystemdUnit(unit string) (string, error) {
	u := strings.TrimSpace(unit)
	if u == "" || !systemdUnitNameRe.MatchString(u) || strings.Contains(u, "..") {
		return "", fmt.Errorf("无效的服务名称")
	}
	if !strings.HasSuffix(u, ".service") {
		u += ".service"
	}
	return u, nil
}

func ListSystemdServices(ctx context.Context) ([]SystemdServiceItem, error) {
	if !ProbeHasSystemd() {
		return nil, fmt.Errorf("当前节点未运行 systemd（如容器/macOS/Termux），不支持 Systemd 服务管理")
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// 1. Fetch unit-file enablement states
	enableMap := make(map[string]string)
	cmdFiles := exec.CommandContext(runCtx, "systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend")
	if out, err := cmdFiles.Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasSuffix(fields[0], ".service") {
				enableMap[fields[0]] = fields[1]
			}
		}
	}

	// 2. Fetch loaded/active units
	cmdUnits := exec.CommandContext(runCtx, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain")
	out, err := cmdUnits.Output()
	if err != nil {
		return nil, fmt.Errorf("执行 systemctl 失败: %v", err)
	}

	seen := make(map[string]bool)
	items := make([]SystemdServiceItem, 0, 64)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		unit := fields[0]
		if !strings.HasSuffix(unit, ".service") {
			continue
		}
		desc := ""
		if len(fields) > 4 {
			desc = strings.Join(fields[4:], " ")
		}
		seen[unit] = true
		items = append(items, SystemdServiceItem{
			Unit:        unit,
			LoadState:   fields[1],
			ActiveState: fields[2],
			SubState:    fields[3],
			UnitFile:    enableMap[unit],
			Description: desc,
			Critical:    isCriticalSystemdUnit(unit),
		})
	}

	// Include installed but unloaded unit files (e.g. disabled non-running services)
	for unit, state := range enableMap {
		if seen[unit] || strings.Contains(unit, "@.service") {
			continue
		}
		items = append(items, SystemdServiceItem{
			Unit:        unit,
			LoadState:   "unloaded",
			ActiveState: "inactive",
			SubState:    "dead",
			UnitFile:    state,
			Description: "",
			Critical:    isCriticalSystemdUnit(unit),
		})
	}

	// Sort: failed first, then active, then alphabetical
	rank := func(it SystemdServiceItem) int {
		switch it.ActiveState {
		case "failed":
			return 0
		case "activating", "reloading", "deactivating":
			return 1
		case "active":
			return 2
		default:
			return 3
		}
	}
	sort.Slice(items, func(i, j int) bool {
		ri, rj := rank(items[i]), rank(items[j])
		if ri != rj {
			return ri < rj
		}
		return items[i].Unit < items[j].Unit
	})
	return items, nil
}

func ControlSystemdService(ctx context.Context, unit, action string) (string, error) {
	if !ProbeHasSystemd() {
		return "", fmt.Errorf("当前节点不支持 systemd")
	}
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("当前 Agent 非 root 权限，无法控制 systemd 服务")
	}
	normUnit, err := normalizeSystemdUnit(unit)
	if err != nil {
		return "", err
	}
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "start", "stop", "restart", "reload", "enable", "disable":
	default:
		return "", fmt.Errorf("不支持的操作: %s", action)
	}
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "systemctl", act, normUnit)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(buf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("systemctl %s %s 失败: %s", act, normUnit, msg)
	}
	return fmt.Sprintf("已对 %s 执行 %s", normUnit, act), nil
}

func ReadSystemdLogs(ctx context.Context, unit string, lines int) (string, error) {
	if !ProbeHasSystemd() {
		return "", fmt.Errorf("当前节点不支持 systemd / journalctl")
	}
	normUnit, err := normalizeSystemdUnit(unit)
	if err != nil {
		return "", err
	}
	if lines < 20 {
		lines = 100
	}
	if lines > 1000 {
		lines = 1000
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "journalctl", "-u", normUnit, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("读取 journalctl 日志失败: %s", msg)
	}
	return out.String(), nil
}
