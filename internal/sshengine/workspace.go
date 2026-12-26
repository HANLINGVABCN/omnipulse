package sshengine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type WorkspaceConfig struct {
	Enabled   bool   `json:"enabled"`
	Directory string `json:"directory"`
	Network   bool   `json:"network"`
}

type workspaceManager struct {
	engine *Engine
	mu     sync.Mutex
	cfg    WorkspaceConfig
}

func newWorkspaceManager(engine *Engine) *workspaceManager {
	defDir := filepath.Join(engine.store.dir, "workspace")
	cfg := WorkspaceConfig{
		Enabled:   false,
		Directory: defDir,
		Network:   true,
	}
	if ok, _ := engine.store.readJSON("workspace.json", &cfg); ok {
		if strings.TrimSpace(cfg.Directory) == "" {
			cfg.Directory = defDir
		}
	}
	return &workspaceManager{engine: engine, cfg: cfg}
}

func (e *Engine) WorkspaceStatus() map[string]any {
	e.workspace.mu.Lock()
	cfg := e.workspace.cfg
	e.workspace.mu.Unlock()
	if cfg.Enabled {
		_ = os.MkdirAll(cfg.Directory, 0755)
	}
	st, err := os.Stat(cfg.Directory)
	exists := err == nil && st.IsDir()
	return map[string]any{
		"enabled":        cfg.Enabled,
		"directory":      cfg.Directory,
		"network":        cfg.Network,
		"exists":         exists,
		"engine":         "native",
		"platform":       runtime.GOOS,
		"linuxInstalled": runtime.GOOS == "linux" || runtime.GOOS == "darwin",
		"linuxRunning":   cfg.Enabled && (runtime.GOOS == "linux" || runtime.GOOS == "darwin"),
	}
}

func (e *Engine) ConfigureWorkspace(enabled *bool, dir string, network *bool) (map[string]any, error) {
	e.workspace.mu.Lock()
	next := e.workspace.cfg
	if enabled != nil {
		next.Enabled = *enabled
	}
	if strings.TrimSpace(dir) != "" {
		clean := filepath.Clean(strings.TrimSpace(dir))
		if !filepath.IsAbs(clean) {
			e.workspace.mu.Unlock()
			return nil, errors.New("工作区目录必须为绝对路径")
		}
		next.Directory = clean
	}
	if network != nil {
		next.Network = *network
	}
	if next.Enabled {
		if err := os.MkdirAll(next.Directory, 0755); err != nil {
			e.workspace.mu.Unlock()
			return nil, fmt.Errorf("创建工作区目录失败: %w", err)
		}
	}
	e.workspace.cfg = next
	e.workspace.mu.Unlock()
	_ = e.store.writeJSON("workspace.json", next)
	return e.WorkspaceStatus(), nil
}

func (e *Engine) resolveWorkspacePath(rel string) (string, error) {
	e.workspace.mu.Lock()
	root := filepath.Clean(e.workspace.cfg.Directory)
	e.workspace.mu.Unlock()
	if err := os.MkdirAll(root, 0755); err != nil {
		return "", err
	}
	cleanRel := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/")), "/")
	full := filepath.Join(root, filepath.FromSlash(cleanRel))
	absRoot, _ := filepath.Abs(root)
	absFull, _ := filepath.Abs(full)
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(os.PathSeparator)) {
		return "", errors.New("路径超出工作区边界")
	}
	return absFull, nil
}

func (e *Engine) WorkspaceListFiles(rel string) ([]map[string]any, error) {
	full, err := e.resolveWorkspacePath(rel)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(entries))
	for _, ent := range entries {
		info, iErr := ent.Info()
		if iErr != nil {
			continue
		}
		typ := "f"
		if ent.IsDir() {
			typ = "d"
		}
		out = append(out, map[string]any{
			"name":      ent.Name(),
			"type":      typ,
			"isDir":     ent.IsDir(),
			"directory": ent.IsDir(),
			"size":      info.Size(),
			"mtime":     info.ModTime().UnixMilli(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		di, _ := out[i]["isDir"].(bool)
		dj, _ := out[j]["isDir"].(bool)
		if di != dj {
			return di
		}
		return stringVal(out[i]["name"]) < stringVal(out[j]["name"])
	})
	return out, nil
}

func (e *Engine) WorkspaceBrowseHost(dir string) (map[string]any, error) {
	if strings.TrimSpace(dir) == "" {
		dir, _ = os.UserHomeDir()
		if dir == "" {
			dir = "/"
		}
	}
	clean := filepath.Clean(dir)
	entries, err := os.ReadDir(clean)
	if err != nil {
		return nil, err
	}
	dirs := make([]map[string]any, 0)
	for _, ent := range entries {
		if ent.IsDir() {
			dirs = append(dirs, map[string]any{
				"name": ent.Name(),
				"path": filepath.Join(clean, ent.Name()),
			})
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return stringVal(dirs[i]["name"]) < stringVal(dirs[j]["name"]) })
	return map[string]any{
		"path":   clean,
		"parent": filepath.Dir(clean),
		"dirs":   dirs,
	}, nil
}

func (e *Engine) WorkspaceAction(action string, body map[string]any) (map[string]any, error) {
	action = strings.TrimPrefix(action, "workspace_")
	switch action {
	case "mkdir":
		full, err := e.resolveWorkspacePath(stringVal(body["path"]))
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(full, 0755); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "write":
		full, err := e.resolveWorkspacePath(stringVal(body["path"]))
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			return nil, err
		}
		content := stringVal(body["content"])
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "read":
		full, err := e.resolveWorkspacePath(stringVal(body["path"]))
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, err
		}
		if len(raw) > 2*1024*1024 {
			return nil, errors.New("文件超过 2MB，请直接下载")
		}
		return map[string]any{"path": stringVal(body["path"]), "content": string(raw), "size": len(raw)}, nil
	case "delete":
		rel := strings.TrimSpace(stringVal(body["path"]))
		if rel == "" || rel == "/" || rel == "." {
			return nil, errors.New("不能删除工作区根目录")
		}
		full, err := e.resolveWorkspacePath(rel)
		if err != nil {
			return nil, err
		}
		if err := os.RemoveAll(full); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "rename":
		fromRel := firstNonEmpty(stringVal(body["from"]), stringVal(body["path"]))
		from, err := e.resolveWorkspacePath(fromRel)
		if err != nil {
			return nil, err
		}
		to, err := e.resolveWorkspacePath(stringVal(body["to"]))
		if err != nil {
			return nil, err
		}
		if err := os.Rename(from, to); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "copy":
		destDir, err := e.resolveWorkspacePath(stringVal(body["path"]))
		if err != nil {
			return nil, err
		}
		move := boolArg(body, "move", false)
		rawPaths, _ := body["paths"].([]any)
		for _, rp := range rawPaths {
			rel, _ := rp.(string)
			src, err := e.resolveWorkspacePath(rel)
			if err != nil {
				return nil, err
			}
			dst := filepath.Join(destDir, filepath.Base(src))
			if src == dst {
				continue
			}
			if move {
				if err := os.Rename(src, dst); err != nil {
					return nil, err
				}
			} else {
				if err := copyPathRecursive(src, dst); err != nil {
					return nil, err
				}
			}
		}
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf("未知工作区操作: %s", action)
	}
}

func copyPathRecursive(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, ent := range entries {
			if err := copyPathRecursive(filepath.Join(src, ent.Name()), filepath.Join(dst, ent.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode())
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	_, err = io.Copy(out, in)
	return err
}

func (e *Engine) ServeWorkspaceDownload(w http.ResponseWriter, rel string) {
	full, err := e.resolveWorkspacePath(rel)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		writeErr(w, http.StatusBadRequest, "文件不存在或是目录")
		return
	}
	f, err := os.Open(full)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename*=UTF-8''%s", url.PathEscape(filepath.Base(full))))
	_, _ = io.Copy(w, f)
}

func (e *Engine) WorkspaceUploadBase64(relDir, name, b64Data string, appendMode bool) error {
	if !validFileName(name) {
		return errors.New("文件名不合法")
	}
	dirFull, err := e.resolveWorkspacePath(relDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dirFull, 0755); err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Data))
	if err != nil {
		return errors.New("base64 数据无效")
	}
	target := filepath.Join(dirFull, name)
	flags := os.O_CREATE | os.O_WRONLY
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(target, flags, 0644)
	if err != nil {
		return err
	}
	_, wErr := f.Write(raw)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

func workspaceToolSchemas() []map[string]any {
	add := func(name, desc string, props map[string]any, req []string) map[string]any {
		return map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        name,
				"description": desc,
				"parameters": map[string]any{
					"type":       "object",
					"properties": props,
					"required":   req,
				},
			},
		}
	}
	return []map[string]any{
		add("workspace_list", "列出本机工作区目录文件", map[string]any{"path": map[string]any{"type": "string"}}, []string{}),
		add("workspace_read", "读取本机工作区文本文件", map[string]any{"path": map[string]any{"type": "string"}}, []string{"path"}),
		add("workspace_write", "写入本机工作区文件", map[string]any{"path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}}, []string{"path", "content"}),
		add("workspace_mkdir", "在本机工作区创建目录", map[string]any{"path": map[string]any{"type": "string"}}, []string{"path"}),
		add("workspace_delete", "删除本机工作区文件或目录", map[string]any{"path": map[string]any{"type": "string"}}, []string{"path"}),
		add("workspace_exec", "在本机工作区目录内执行命令", map[string]any{"command": map[string]any{"type": "string"}, "timeout": map[string]any{"type": "integer"}}, []string{"command"}),
		add("workspace_upload_to_server", "将本机工作区文件上传到远端 SSH 主机", map[string]any{
			"host": map[string]any{"type": "string"}, "localPath": map[string]any{"type": "string"}, "remotePath": map[string]any{"type": "string"},
		}, []string{"host", "localPath", "remotePath"}),
		add("workspace_download_from_server", "将远端 SSH 主机文件下载到本机工作区", map[string]any{
			"host": map[string]any{"type": "string"}, "remotePath": map[string]any{"type": "string"}, "localPath": map[string]any{"type": "string"},
		}, []string{"host", "remotePath", "localPath"}),
	}
}

func (e *Engine) callWorkspaceTool(ctx context.Context, tc *ToolContext, name string, args map[string]any) (map[string]any, error) {
	ws := e.WorkspaceStatus()
	if !boolArg(ws, "enabled", false) {
		return nil, errors.New("本机工作区未启用，请先在工作区页面启用")
	}
	switch name {
	case "workspace_list":
		entries, err := e.WorkspaceListFiles(stringVal(args["path"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"entries": entries}, nil
	case "workspace_read":
		return e.WorkspaceAction("read", args)
	case "workspace_write":
		return e.WorkspaceAction("write", args)
	case "workspace_mkdir":
		return e.WorkspaceAction("mkdir", args)
	case "workspace_delete":
		return e.WorkspaceAction("delete", args)
	case "workspace_exec":
		cmdStr, err := textArg(args, "command")
		if err != nil {
			return nil, err
		}
		if chk := CheckCommandSafety(cmdStr); chk.Mode == "block" {
			return nil, errors.New("命令被安全策略拦截：" + chk.Reason)
		}
		tSec := intArg(args, "timeout", 60, 1, 300)
		cctx, cancel := context.WithTimeout(ctx, time.Duration(tSec)*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, "/bin/sh", "-c", cmdStr)
		cmd.Dir = stringVal(ws["directory"])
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
		return map[string]any{"exitCode": code, "stdout": string(out)}, nil
	case "workspace_upload_to_server":
		host, err := resolveHostInScope(e.ListHosts(), tc.Scope, stringVal(args["host"]))
		if err != nil {
			return nil, err
		}
		localFull, err := e.resolveWorkspacePath(stringVal(args["localPath"]))
		if err != nil {
			return nil, err
		}
		remotePath, err := textArg(args, "remotePath")
		if err != nil || !validRemotePath(remotePath) {
			return nil, errors.New("无效的远端路径")
		}
		if _, err := tc.authorize(ctx, host, fmt.Sprintf("从工作区上传 %s 到 %s", localFull, remotePath), nil); err != nil {
			return nil, err
		}
		f, err := os.Open(localFull)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		sfs, _, err := e.OpenCrossDriveFS(host.ID)
		if err != nil {
			return nil, err
		}
		if err := sfs.WriteFile(ctx, remotePath, f, -1); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "host": host.Name, "remotePath": remotePath}, nil
	case "workspace_download_from_server":
		host, err := resolveHostInScope(e.ListHosts(), tc.Scope, stringVal(args["host"]))
		if err != nil {
			return nil, err
		}
		remotePath, err := textArg(args, "remotePath")
		if err != nil || !validRemotePath(remotePath) {
			return nil, errors.New("无效的远端路径")
		}
		localFull, err := e.resolveWorkspacePath(stringVal(args["localPath"]))
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(localFull), 0755); err != nil {
			return nil, err
		}
		sfs, _, err := e.OpenCrossDriveFS(host.ID)
		if err != nil {
			return nil, err
		}
		rc, _, err := sfs.OpenRead(ctx, remotePath)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		outF, err := os.Create(localFull)
		if err != nil {
			return nil, err
		}
		n, copyErr := io.Copy(outF, rc)
		_ = outF.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		return map[string]any{"ok": true, "bytes": n, "localPath": localFull}, nil
	default:
		return nil, fmt.Errorf("未知工作区工具: %s", name)
	}
}
