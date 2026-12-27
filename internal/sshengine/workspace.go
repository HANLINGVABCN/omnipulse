package sshengine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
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
	engine      *Engine
	defaultDir  string
	mu          sync.Mutex
	cfg         WorkspaceConfig
	termSeq     uint64
	termCancels map[uint64]func()
}

func absCleanDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) {
		if abs, err := filepath.Abs(clean); err == nil {
			clean = filepath.Clean(abs)
		}
	}
	return clean
}

func newWorkspaceManager(engine *Engine) *workspaceManager {
	defDir := absCleanDir(filepath.Join(engine.store.dir, "workspace"))
	cfg := WorkspaceConfig{
		Enabled:   false,
		Directory: defDir,
		Network:   true,
	}
	if ok, _ := engine.store.readJSON("workspace.json", &cfg); ok {
		if strings.TrimSpace(cfg.Directory) == "" {
			cfg.Directory = defDir
		} else {
			cfg.Directory = absCleanDir(cfg.Directory)
		}
	}
	return &workspaceManager{
		engine:      engine,
		defaultDir:  defDir,
		cfg:         cfg,
		termCancels: map[uint64]func(){},
	}
}

func (e *Engine) registerWorkspaceTerm(cancel func()) uint64 {
	e.workspace.mu.Lock()
	defer e.workspace.mu.Unlock()
	e.workspace.termSeq++
	id := e.workspace.termSeq
	e.workspace.termCancels[id] = cancel
	return id
}

func (e *Engine) unregisterWorkspaceTerm(id uint64) {
	e.workspace.mu.Lock()
	delete(e.workspace.termCancels, id)
	e.workspace.mu.Unlock()
}

func (e *Engine) requireWorkspaceEnabled() (WorkspaceConfig, error) {
	e.workspace.mu.Lock()
	cfg := e.workspace.cfg
	e.workspace.mu.Unlock()
	dir := strings.TrimSpace(cfg.Directory)
	if !cfg.Enabled || dir == "" || !filepath.IsAbs(filepath.Clean(dir)) {
		return WorkspaceConfig{}, errors.New("工作区未启用，请先配置目录并启用工作区")
	}
	cfg.Directory = filepath.Clean(dir)
	return cfg, nil
}

func (e *Engine) WorkspaceStatus() map[string]any {
	e.workspace.mu.Lock()
	cfg := e.workspace.cfg
	defDir := e.workspace.defaultDir
	e.workspace.mu.Unlock()
	dir := strings.TrimSpace(cfg.Directory)
	if dir == "" {
		dir = defDir
	} else {
		dir = absCleanDir(dir)
	}
	enabled := cfg.Enabled && dir != "" && filepath.IsAbs(dir)
	if enabled {
		_ = os.MkdirAll(dir, 0755)
	}
	st, err := os.Stat(dir)
	exists := err == nil && st.IsDir()
	return map[string]any{
		"enabled":          enabled,
		"directory":        dir,
		"defaultDirectory": defDir,
		"network":          cfg.Network,
		"exists":           exists,
		"engine":           "native",
		"native":           true,
		"supported":        true,
		"sandbox":          workspaceSandboxSupported(),
		"isolation":        func() string { if workspaceSandboxSupported() { return "linux-namespace" }; return "path-only" }(),
		"platform":         runtime.GOOS,
		"linuxInstalled":   runtime.GOOS == "linux" || runtime.GOOS == "darwin",
		"linuxRunning":     enabled && (runtime.GOOS == "linux" || runtime.GOOS == "darwin"),
	}
}

func (e *Engine) ConfigureWorkspace(enabled *bool, dir string, network *bool) (map[string]any, error) {
	e.workspace.mu.Lock()
	prev := e.workspace.cfg
	next := prev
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
	} else if strings.TrimSpace(next.Directory) != "" {
		next.Directory = absCleanDir(next.Directory)
	} else {
		next.Directory = e.workspace.defaultDir
	}
	if next.Enabled && (strings.TrimSpace(next.Directory) == "" || !filepath.IsAbs(filepath.Clean(next.Directory))) {
		e.workspace.mu.Unlock()
		return nil, errors.New("工作区目录必须为绝对路径")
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
	var toClose []func()
	if (!next.Enabled && prev.Enabled) || (next.Directory != prev.Directory) || (next.Network != prev.Network) {
		for id, cancel := range e.workspace.termCancels {
			toClose = append(toClose, cancel)
			delete(e.workspace.termCancels, id)
		}
	}
	e.workspace.cfg = next
	e.workspace.mu.Unlock()

	for _, cancel := range toClose {
		if cancel != nil {
			cancel()
		}
	}
	_ = e.store.writeJSON("workspace.json", next)
	st := e.WorkspaceStatus()
	e.BroadcastAll(map[string]any{"type": "workspace-changed", "workspace": st})
	return st, nil
}

func (e *Engine) resolveWorkspacePath(rel string) (string, error) {
	cfg, err := e.requireWorkspaceEnabled()
	if err != nil {
		return "", err
	}
	root := filepath.Clean(cfg.Directory)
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
	// Resolve symlinks on the root and the deepest existing ancestor/target so
	// symlinks created inside /workspace pointing outside can never escape via file APIs.
	realRoot, rErr := filepath.EvalSymlinks(absRoot)
	if rErr != nil {
		realRoot = absRoot
	}
	check := absFull
	for {
		fi, sErr := os.Lstat(check)
		if sErr == nil {
			resolved, eErr := filepath.EvalSymlinks(check)
			if eErr != nil {
				// Broken symlink: check where the symlink itself points.
				if fi.Mode()&os.ModeSymlink != 0 {
					if target, lErr := os.Readlink(check); lErr == nil {
						var absTarget string
						if filepath.IsAbs(target) {
							absTarget = filepath.Clean(target)
						} else {
							absTarget = filepath.Clean(filepath.Join(filepath.Dir(check), target))
						}
						if absTarget != realRoot && !strings.HasPrefix(absTarget, realRoot+string(os.PathSeparator)) {
							return "", errors.New("路径超出工作区边界")
						}
					}
				}
				break
			}
			if resolved != realRoot && !strings.HasPrefix(resolved, realRoot+string(os.PathSeparator)) {
				return "", errors.New("路径超出工作区边界")
			}
			break
		}
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		check = parent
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
	e.workspace.mu.Lock()
	defDir := e.workspace.defaultDir
	curDir := e.workspace.cfg.Directory
	e.workspace.mu.Unlock()

	if strings.TrimSpace(dir) == "" {
		for _, cand := range []string{curDir, defDir, filepath.Dir(defDir)} {
			if cand != "" {
				if st, err := os.Stat(cand); err == nil && st.IsDir() {
					dir = cand
					break
				}
			}
		}
		if dir == "" {
			dir, _ = os.UserHomeDir()
		}
		if dir == "" {
			dir = "/"
		}
	}
	clean := absCleanDir(dir)
	if clean == "" {
		clean = "/"
	}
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

	shortcuts := make([]map[string]any, 0, 5)
	seen := map[string]bool{}
	addShortcut := func(label, p string) {
		p = absCleanDir(p)
		if p == "" || seen[p] {
			return
		}
		if st, sErr := os.Stat(p); sErr == nil && st.IsDir() {
			seen[p] = true
			shortcuts = append(shortcuts, map[string]any{"label": label, "path": p})
		}
	}
	addShortcut("默认工作区", defDir)
	addShortcut("数据目录", filepath.Dir(defDir))
	if home, hErr := os.UserHomeDir(); hErr == nil {
		addShortcut("主目录", home)
	}
	addShortcut("/opt", "/opt")
	addShortcut("/tmp", "/tmp")
	addShortcut("根目录 /", "/")

	return map[string]any{
		"path":      clean,
		"parent":    filepath.Dir(clean),
		"dirs":      dirs,
		"shortcuts": shortcuts,
	}, nil
}

func (e *Engine) WorkspaceBrowseMkdir(parentDir, name string) (map[string]any, error) {
	cleanParent := filepath.Clean(strings.TrimSpace(parentDir))
	if !filepath.IsAbs(cleanParent) {
		return nil, errors.New("上级目录必须为绝对路径")
	}
	trimmedName := strings.TrimSpace(name)
	if !validFileName(trimmedName) {
		return nil, errors.New("文件夹名称不合法")
	}
	st, err := os.Stat(cleanParent)
	if err != nil || !st.IsDir() {
		return nil, errors.New("上级目录不存在")
	}
	target := filepath.Join(cleanParent, trimmedName)
	if err := os.MkdirAll(target, 0755); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "path": target}, nil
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
		e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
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
		e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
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
		e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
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
		e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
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
		e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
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
	if cErr != nil {
		return cErr
	}
	e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
	return nil
}

func (e *Engine) WorkspaceUploadMultipart(relDir string, r *http.Request) error {
	if _, err := e.requireWorkspaceEnabled(); err != nil {
		return err
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		return fmt.Errorf("解析上传表单失败: %w", err)
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	var manifest struct {
		Files       []string `json:"files"`
		Directories []string `json:"directories"`
	}
	if raw := strings.TrimSpace(r.FormValue("manifest")); raw != "" {
		_ = json.Unmarshal([]byte(raw), &manifest)
	}
	baseRel := strings.Trim(strings.ReplaceAll(strings.TrimSpace(relDir), "\\", "/"), "/")
	joinRel := func(sub string) string {
		cleanSub := strings.Trim(strings.ReplaceAll(strings.TrimSpace(sub), "\\", "/"), "/")
		if baseRel == "" {
			return cleanSub
		}
		if cleanSub == "" {
			return baseRel
		}
		return baseRel + "/" + cleanSub
	}
	for _, d := range manifest.Directories {
		if strings.TrimSpace(d) == "" {
			continue
		}
		full, err := e.resolveWorkspacePath(joinRel(d))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(full, 0755); err != nil {
			return err
		}
	}
	files := r.MultipartForm.File["files"]
	for i, fh := range files {
		relPath := fh.Filename
		if i < len(manifest.Files) && strings.TrimSpace(manifest.Files[i]) != "" {
			relPath = manifest.Files[i]
		}
		targetFull, err := e.resolveWorkspacePath(joinRel(relPath))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(targetFull), 0755); err != nil {
			return err
		}
		src, err := fh.Open()
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(targetFull, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			_ = src.Close()
			return err
		}
		_, copyErr := io.Copy(dst, src)
		closeErr := dst.Close()
		_ = src.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
	return nil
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
		cfg, err := e.requireWorkspaceEnabled()
		if err != nil {
			return nil, err
		}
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
		code, stdout, execErr := e.execWorkspaceCommand(cctx, cfg, cmdStr)
		if execErr != nil {
			return nil, execErr
		}
		return map[string]any{"exitCode": code, "stdout": stdout}, nil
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
		e.BroadcastAll(map[string]any{"type": "workspace-files-changed"})
		return map[string]any{"ok": true, "bytes": n, "localPath": localFull}, nil
	default:
		return nil, fmt.Errorf("未知工作区工具: %s", name)
	}
}
