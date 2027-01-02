package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func discoverAdminSocketPath(explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	if env := strings.TrimSpace(os.Getenv("OMNIPULSE_ADMIN_SOCKET")); env != "" {
		return env, nil
	}
	candidates := []string{
		"/run/omnipulse/admin.sock",
		"/opt/omnipulse/data/admin.sock",
		"./data/admin.sock",
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("未找到本地 OmniPulse 管理 socket（请确认 omnipulse-master 正在运行，或使用 --socket 指定路径）")
}

func newAdminSocketClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func adminSocketRequest(sockPath, method, reqPath string, payload any) ([]byte, int, error) {
	client := newAdminSocketClient(sockPath)
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://unix"+reqPath, body)
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("连接管理 socket %s 失败: %w", sockPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return out, resp.StatusCode, nil
}

func runNodesCLI(args []string) {
	if err := runNodesCLITo(args, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runNodesCLITo(args []string, out io.Writer) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if sub != "list" && sub != "ls" {
		return fmt.Errorf("未知子命令 %q（用法：omnipulse nodes list [--json] [--socket PATH]）", sub)
	}
	fs := flag.NewFlagSet("nodes list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sockFlag := fs.String("socket", "", "path to master admin unix socket")
	asJSON := fs.Bool("json", false, "output raw JSON")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	sock, err := discoverAdminSocketPath(*sockFlag)
	if err != nil {
		return err
	}
	raw, code, err := adminSocketRequest(sock, http.MethodGet, "/admin/nodes", nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
	}
	if *asJSON {
		_, _ = out.Write(raw)
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			_, _ = fmt.Fprintln(out)
		}
		return nil
	}
	var parsed struct {
		Nodes []struct {
			NodeID        string `json:"node_id"`
			Alias         string `json:"alias"`
			Status        string `json:"status"`
			Online        bool   `json:"online"`
			PublicIPv4    string `json:"public_ipv4"`
			SSHPort       int    `json:"ssh_port"`
			ProtectedLock bool   `json:"protected_lock"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%-16s %-22s %-8s %-16s %-6s %s\n", "NODE_ID", "ALIAS", "STATUS", "IPV4", "SSH", "LOCK")
	for _, n := range parsed.Nodes {
		st := n.Status
		if n.Online {
			st = "online"
		}
		lock := "-"
		if n.ProtectedLock {
			lock = "locked"
		}
		_, _ = fmt.Fprintf(out, "%-16s %-22s %-8s %-16s %-6d %s\n", n.NodeID, n.Alias, st, n.PublicIPv4, n.SSHPort, lock)
	}
	return nil
}

func runFirewallCLI(args []string) {
	if err := runFirewallCLITo(args, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runFirewallCLITo(args []string, out io.Writer) error {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(out, `Usage:
  omnipulse fw list [node] [--json] [--socket PATH]
  omnipulse fw set-ports <node> --json '[...]' [--commit] [--socket PATH]
  omnipulse fw del-port <node> <port> [--proto tcp|udp|both] [--commit] [--socket PATH]
  omnipulse fw commit <node> [--socket PATH]
  omnipulse fw rollback <node> [--socket PATH]`)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list", "ls", "get":
		fs := flag.NewFlagSet("fw list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sockFlag := fs.String("socket", "", "path to master admin unix socket")
		asJSON := fs.Bool("json", false, "output raw JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		sock, err := discoverAdminSocketPath(*sockFlag)
		if err != nil {
			return err
		}
		if fs.NArg() > 0 {
			nodeQ := fs.Arg(0)
			raw, code, err := adminSocketRequest(sock, http.MethodGet, "/admin/firewall/nodes/"+url.PathEscape(nodeQ)+"/detail", nil)
			if err != nil {
				return err
			}
			if code >= 400 {
				return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
			}
			if *asJSON {
				_, _ = out.Write(raw)
				if len(raw) == 0 || raw[len(raw)-1] != '\n' {
					_, _ = fmt.Fprintln(out)
				}
				return nil
			}
			var det struct {
				NodeID          string                      `json:"node_id"`
				Alias           string                      `json:"alias"`
				State           string                      `json:"state"`
				TakeoverEnabled bool                        `json:"takeover_enabled"`
				AppliedRevision int64                       `json:"applied_revision"`
				PublicPorts     []protocol.FirewallPortRule `json:"public_ports"`
			}
			if err := json.Unmarshal(raw, &det); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "%s (%s) | state=%s takeover=%v rev=%d\n", det.Alias, det.NodeID, det.State, det.TakeoverEnabled, det.AppliedRevision)
			for _, p := range det.PublicPorts {
				portStr := strconv.Itoa(p.Port)
				if p.PortEnd > p.Port {
					portStr = fmt.Sprintf("%d-%d", p.Port, p.PortEnd)
				}
				_, _ = fmt.Fprintf(out, "  %-7s %-11s %-7s %-7s %s\n", p.Source, portStr+"/"+p.Proto, p.Action, p.IPFamily, p.Remark)
			}
			return nil
		}
		raw, code, err := adminSocketRequest(sock, http.MethodGet, "/admin/firewall/overview", nil)
		if err != nil {
			return err
		}
		if code >= 400 {
			return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
		}
		if *asJSON {
			_, _ = out.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				_, _ = fmt.Fprintln(out)
			}
			return nil
		}
		var ov struct {
			Nodes []struct {
				NodeID          string                      `json:"node_id"`
				Alias           string                      `json:"alias"`
				State           string                      `json:"state"`
				TakeoverEnabled bool                        `json:"takeover_enabled"`
				ManualPorts     []protocol.FirewallPortRule `json:"manual_ports"`
				ProxyPorts      []protocol.FirewallPortRule `json:"proxy_ports"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal(raw, &ov); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "%-16s %-20s %-10s %-8s %-8s %s\n", "NODE_ID", "ALIAS", "STATE", "TAKEOVER", "MANUAL", "PROXY")
		for _, n := range ov.Nodes {
			_, _ = fmt.Fprintf(out, "%-16s %-20s %-10s %-8v %-8d %d\n", n.NodeID, n.Alias, n.State, n.TakeoverEnabled, len(n.ManualPorts), len(n.ProxyPorts))
		}
		return nil

	case "set-ports":
		fs := flag.NewFlagSet("fw set-ports", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sockFlag := fs.String("socket", "", "path to master admin unix socket")
		portsJSON := fs.String("json", "", "JSON array of manual port rules (e.g. '[]')")
		doCommit := fs.Bool("commit", false, "also commit firewall revision immediately")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 || strings.TrimSpace(*portsJSON) == "" {
			return errors.New("用法：omnipulse fw set-ports <node> --json '[...]' [--commit]")
		}
		nodeQ := fs.Arg(0)
		var ports []protocol.FirewallPortRule
		if err := json.Unmarshal([]byte(*portsJSON), &ports); err != nil {
			return fmt.Errorf("解析 --json 失败: %w", err)
		}
		sock, err := discoverAdminSocketPath(*sockFlag)
		if err != nil {
			return err
		}
		raw, code, err := adminSocketRequest(sock, http.MethodPost, "/admin/firewall/nodes/"+url.PathEscape(nodeQ)+"/ports", map[string]any{"ports": ports})
		if err != nil {
			return err
		}
		if code >= 400 {
			return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
		}
		_, _ = out.Write(raw)
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			_, _ = fmt.Fprintln(out)
		}
		if *doCommit {
			cRaw, cCode, cErr := adminSocketRequest(sock, http.MethodPost, "/admin/firewall/nodes/"+url.PathEscape(nodeQ)+"/commit", nil)
			if cErr != nil {
				return cErr
			}
			if cCode >= 400 {
				return fmt.Errorf("commit HTTP %d: %s", cCode, strings.TrimSpace(string(cRaw)))
			}
			_, _ = out.Write(cRaw)
		}
		return nil

	case "del-port":
		fs := flag.NewFlagSet("fw del-port", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sockFlag := fs.String("socket", "", "path to master admin unix socket")
		protoFlag := fs.String("proto", "", "optional protocol filter (tcp|udp|both); empty deletes all matching manual rules on that port")
		doCommit := fs.Bool("commit", false, "also commit firewall revision immediately")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("用法：omnipulse fw del-port <node> <port> [--proto tcp|udp|both] [--commit]")
		}
		nodeQ := fs.Arg(0)
		targetPort, err := strconv.Atoi(fs.Arg(1))
		if err != nil || targetPort <= 0 || targetPort > 65535 {
			return fmt.Errorf("无效端口号: %s", fs.Arg(1))
		}
		wantProto := strings.ToLower(strings.TrimSpace(*protoFlag))
		sock, err := discoverAdminSocketPath(*sockFlag)
		if err != nil {
			return err
		}
		raw, code, err := adminSocketRequest(sock, http.MethodGet, "/admin/firewall/nodes/"+url.PathEscape(nodeQ)+"/detail", nil)
		if err != nil {
			return err
		}
		if code >= 400 {
			return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
		}
		var det struct {
			ManualPorts []protocol.FirewallPortRule `json:"manual_ports"`
		}
		if err := json.Unmarshal(raw, &det); err != nil {
			return err
		}
		nextManual := make([]protocol.FirewallPortRule, 0, len(det.ManualPorts))
		removed := 0
		for _, p := range det.ManualPorts {
			if p.Port == targetPort && (wantProto == "" || strings.EqualFold(p.Proto, wantProto)) {
				removed++
				continue
			}
			nextManual = append(nextManual, p)
		}
		if removed == 0 {
			return fmt.Errorf("节点 %s 未找到端口 %d 的手动规则", nodeQ, targetPort)
		}
		pRaw, pCode, err := adminSocketRequest(sock, http.MethodPost, "/admin/firewall/nodes/"+url.PathEscape(nodeQ)+"/ports", map[string]any{"ports": nextManual})
		if err != nil {
			return err
		}
		if pCode >= 400 {
			return fmt.Errorf("HTTP %d: %s", pCode, strings.TrimSpace(string(pRaw)))
		}
		_, _ = fmt.Fprintf(out, "deleted %d manual rule(s) on %s port %d\n", removed, nodeQ, targetPort)
		if *doCommit {
			cRaw, cCode, cErr := adminSocketRequest(sock, http.MethodPost, "/admin/firewall/nodes/"+url.PathEscape(nodeQ)+"/commit", nil)
			if cErr != nil {
				return cErr
			}
			if cCode >= 400 {
				return fmt.Errorf("commit HTTP %d: %s", cCode, strings.TrimSpace(string(cRaw)))
			}
			_, _ = out.Write(cRaw)
		}
		return nil

	case "commit", "rollback":
		fs := flag.NewFlagSet("fw "+sub, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sockFlag := fs.String("socket", "", "path to master admin unix socket")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("用法：omnipulse fw %s <node>", sub)
		}
		sock, err := discoverAdminSocketPath(*sockFlag)
		if err != nil {
			return err
		}
		raw, code, err := adminSocketRequest(sock, http.MethodPost, "/admin/firewall/nodes/"+url.PathEscape(fs.Arg(0))+"/"+sub, nil)
		if err != nil {
			return err
		}
		if code >= 400 {
			return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
		}
		_, _ = out.Write(raw)
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			_, _ = fmt.Fprintln(out)
		}
		return nil

	default:
		return fmt.Errorf("未知 fw 子命令 %q（支持 list / set-ports / del-port / commit / rollback）", sub)
	}
}
