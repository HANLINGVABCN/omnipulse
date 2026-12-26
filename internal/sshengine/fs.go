package sshengine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
)

const remoteTrashExpr = `"$HOME/.omnipulse-trash"`

type FSEntry struct {
	Type  string `json:"type"` // "d" | "f" | "l" | ...
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix ms
	Name  string `json:"name"`
	Mode  string `json:"mode,omitempty"`
}

type TrashMetaItem struct {
	TrashPath string `json:"trashPath"`
	OrigPath  string `json:"origPath"`
	Name      string `json:"name"`
	DeletedAt int64  `json:"deletedAt"`
}

func trashMetaFile(hostID string) string {
	clean := strings.TrimSpace(hostID)
	safe := len(clean) > 0 && len(clean) <= 64
	if safe {
		for i := 0; i < len(clean); i++ {
			c := clean[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				safe = false
				break
			}
		}
	}
	if safe {
		return "trash-" + clean + ".json"
	}
	return "trash-" + sha256Hex([]byte(clean)) + ".json"
}

func (e *Engine) FSHome(ctx context.Context, hostID string) (string, error) {
	out, err := e.pool.ExecString(ctx, hostID, `echo "$HOME"`, 15*time.Second)
	if err != nil {
		e.pool.CloseHost(hostID)
		return "", err
	}
	home := strings.TrimSpace(out)
	if home == "" || !strings.HasPrefix(home, "/") {
		home = "/root"
	}
	return home, nil
}

func (e *Engine) FSList(ctx context.Context, hostID, dirPath string) ([]FSEntry, error) {
	if !validRemotePath(dirPath) {
		return nil, errors.New("路径不合法")
	}
	// GNU find -printf with fallback to POSIX ls/stat on busybox/macOS/BSD
	qp := shq(dirPath)
	cmd := fmt.Sprintf(`if find %s -maxdepth 0 -printf '' 2>/dev/null; then
  find %s -maxdepth 1 -mindepth 1 -printf '%%y\t%%s\t%%T@\t%%m\t%%f\n'
else
  cd %s && for f in .* *; do
    [ "$f" = "." ] || [ "$f" = ".." ] || [ ! -e "$f" ] && [ ! -L "$f" ] && continue
    t="f"; [ -L "$f" ] && t="l" || { [ -d "$f" ] && t="d"; }
    sz=$(stat -c '%%s' -- "$f" 2>/dev/null || stat -f '%%z' -- "$f" 2>/dev/null || echo 0)
    mt=$(stat -c '%%Y' -- "$f" 2>/dev/null || stat -f '%%m' -- "$f" 2>/dev/null || echo 0)
    md=$(stat -c '%%a' -- "$f" 2>/dev/null || stat -f '%%Lp' -- "$f" 2>/dev/null || echo "")
    printf '%%s\t%%s\t%%s\t%%s\t%%s\n' "$t" "$sz" "$mt" "$md" "$f"
  done
fi`, qp, qp, qp)
	out, err := e.pool.ExecString(ctx, hostID, cmd, 30*time.Second)
	if err != nil {
		e.pool.CloseHost(hostID)
		return nil, err
	}
	entries := make([]FSEntry, 0)
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 5 {
			continue
		}
		sz, _ := strconv.ParseInt(strings.TrimSpace(cols[1]), 10, 64)
		mtFloat, _ := strconv.ParseFloat(strings.TrimSpace(cols[2]), 64)
		entries = append(entries, FSEntry{
			Type:  strings.TrimSpace(cols[0]),
			Size:  sz,
			MTime: int64(mtFloat * 1000),
			Mode:  strings.TrimSpace(cols[3]),
			Name:  strings.Join(cols[4:], "\t"),
		})
	}
	return entries, nil
}

func (e *Engine) FSMkdir(ctx context.Context, hostID, p string) error {
	if !validRemotePath(p) {
		return errors.New("路径不合法")
	}
	qp := shq(p)
	_, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("mkdir -p -- %s && [ -d %s ]", qp, qp), 30*time.Second)
	return err
}

func (e *Engine) FSNewFile(ctx context.Context, hostID, p string) error {
	if !validRemotePath(p) {
		return errors.New("路径不合法")
	}
	qp := shq(p)
	_, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("[ -e %s ] && { echo EXISTS >&2; exit 1; } || { : > %s; }", qp, qp), 30*time.Second)
	return err
}

func (e *Engine) FSDelete(ctx context.Context, hostID string, paths []string) error {
	if len(paths) == 0 {
		return errors.New("路径不能为空")
	}
	for _, p := range paths {
		if !validRemotePath(p) || p == "/" {
			return errors.New("路径不合法")
		}
	}
	trashDir, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("mkdir -p %s && echo %s", remoteTrashExpr, remoteTrashExpr), 15*time.Second)
	if err != nil {
		return err
	}
	trashDir = strings.TrimSpace(trashDir)
	stamp := randomID("trash")
	metaFile := trashMetaFile(hostID)
	var meta []TrashMetaItem
	_, _ = e.store.readJSON(metaFile, &meta)
	nowMs := time.Now().UnixMilli()
	for i, p := range paths {
		tPath := fmt.Sprintf("%s/%s-%d", trashDir, stamp, i)
		if _, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("mv -- %s %s", shq(p), shq(tPath)), 60*time.Second); err != nil {
			return err
		}
		meta = append(meta, TrashMetaItem{
			TrashPath: tPath,
			OrigPath:  p,
			Name:      path.Base(p),
			DeletedAt: nowMs,
		})
	}
	_ = e.store.writeJSON(metaFile, meta)
	return nil
}

func (e *Engine) FSTrashList(ctx context.Context, hostID string) ([]TrashMetaItem, error) {
	metaFile := trashMetaFile(hostID)
	var meta []TrashMetaItem
	_, _ = e.store.readJSON(metaFile, &meta)
	if len(meta) == 0 {
		return []TrashMetaItem{}, nil
	}
	// Verify still present on remote trash dir
	out, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("ls -1A %s 2>/dev/null || true", remoteTrashExpr), 15*time.Second)
	if err != nil {
		return meta, nil
	}
	present := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			present[s] = true
		}
	}
	alive := make([]TrashMetaItem, 0, len(meta))
	for _, item := range meta {
		if present[path.Base(item.TrashPath)] {
			alive = append(alive, item)
		}
	}
	if len(alive) != len(meta) {
		_ = e.store.writeJSON(metaFile, alive)
	}
	return alive, nil
}

func (e *Engine) FSTrashRestore(ctx context.Context, hostID string, trashPaths []string) error {
	metaFile := trashMetaFile(hostID)
	var meta []TrashMetaItem
	_, _ = e.store.readJSON(metaFile, &meta)
	wanted := map[string]bool{}
	for _, tp := range trashPaths {
		wanted[tp] = true
	}
	remaining := make([]TrashMetaItem, 0, len(meta))
	for _, item := range meta {
		if !wanted[item.TrashPath] {
			remaining = append(remaining, item)
			continue
		}
		parent := path.Dir(item.OrigPath)
		cmd := fmt.Sprintf("mkdir -p -- %s && mv -- %s %s", shq(parent), shq(item.TrashPath), shq(item.OrigPath))
		if _, err := e.pool.ExecString(ctx, hostID, cmd, 60*time.Second); err != nil {
			return err
		}
	}
	_ = e.store.writeJSON(metaFile, remaining)
	return nil
}

func (e *Engine) FSTrashPurge(ctx context.Context, hostID string, trashPaths []string, all bool) error {
	metaFile := trashMetaFile(hostID)
	var meta []TrashMetaItem
	_, _ = e.store.readJSON(metaFile, &meta)
	if all {
		if _, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("rm -rf -- %s/* %s/.[!.]* 2>/dev/null || true", remoteTrashExpr, remoteTrashExpr), 60*time.Second); err != nil {
			return err
		}
		_ = e.store.writeJSON(metaFile, []TrashMetaItem{})
		return nil
	}
	wanted := map[string]bool{}
	for _, tp := range trashPaths {
		if validRemotePath(tp) && strings.Contains(tp, ".omnipulse-trash/") {
			wanted[tp] = true
		}
	}
	remaining := make([]TrashMetaItem, 0, len(meta))
	for _, item := range meta {
		if !wanted[item.TrashPath] {
			remaining = append(remaining, item)
			continue
		}
		if _, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("rm -rf -- %s", shq(item.TrashPath)), 60*time.Second); err != nil {
			return err
		}
	}
	_ = e.store.writeJSON(metaFile, remaining)
	return nil
}

func (e *Engine) FSRename(ctx context.Context, hostID, from, to string) error {
	if !validRemotePath(from) || !validRemotePath(to) {
		return errors.New("路径不合法")
	}
	_, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("mv -- %s %s", shq(from), shq(to)), 30*time.Second)
	return err
}

func (e *Engine) FSChmod(ctx context.Context, hostID, p, mode string, recursive bool) error {
	if !validRemotePath(p) || p == "/" {
		return errors.New("路径不合法")
	}
	mode = strings.TrimSpace(mode)
	if len(mode) < 3 || len(mode) > 4 {
		return errors.New("权限值应为 3-4 位八进制数字（如 644 / 755）")
	}
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return errors.New("权限值仅支持八进制数字 0-7")
		}
	}
	flag := ""
	if recursive {
		flag = "-R "
	}
	_, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("chmod %s%s -- %s", flag, mode, shq(p)), 30*time.Second)
	return err
}

func (e *Engine) FSStat(ctx context.Context, hostID, p string) (map[string]any, error) {
	if !validRemotePath(p) {
		return nil, errors.New("路径不合法")
	}
	out, err := e.pool.ExecString(ctx, hostID, fmt.Sprintf("stat -c '%%A|%%a|%%U|%%G|%%s|%%Y' -- %s", shq(p)), 15*time.Second)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimSpace(out), "|")
	if len(parts) < 6 {
		return nil, errors.New("无法读取属性")
	}
	sz, _ := strconv.ParseInt(parts[4], 10, 64)
	mt, _ := strconv.ParseInt(parts[5], 10, 64)
	return map[string]any{
		"perms":      parts[0],
		"permsOctal": parts[1],
		"owner":      parts[2],
		"group":      parts[3],
		"size":       sz,
		"mtime":      mt * 1000,
		"path":       p,
		"name":       path.Base(p),
	}, nil
}

func (e *Engine) FSReadBase64(ctx context.Context, hostID, p string) (string, error) {
	if !validRemotePath(p) {
		return "", errors.New("路径不合法")
	}
	qp := shq(p)
	cmd := fmt.Sprintf(`sz=$(wc -c < %s) && [ "$sz" -le 3145728 ] && base64 < %s || { echo FILE_TOO_LARGE >&2; exit 2; }`, qp, qp)
	out, err := e.pool.ExecString(ctx, hostID, cmd, 60*time.Second)
	if err != nil {
		if strings.Contains(err.Error(), "FILE_TOO_LARGE") {
			return "", errors.New("文件超过 3MB，请用下载")
		}
		return "", err
	}
	if len(out) > 4*1024*1024+65536 {
		return "", errors.New("文件超过 3MB，请用下载")
	}
	return strings.TrimSpace(out), nil
}

func (e *Engine) FSWriteBase64(ctx context.Context, hostID, p, b64Data string) error {
	if !validRemotePath(p) {
		return errors.New("路径不合法")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Data))
	if err != nil {
		return errors.New("base64 内容格式无效")
	}
	_, err = e.pool.ExecStdin(ctx, hostID, fmt.Sprintf("cat > %s", shq(p)), raw, 120*time.Second)
	return err
}

func (e *Engine) FSUpload(ctx context.Context, hostID, dir, name, b64Data string, appendChunk bool) error {
	if !validRemotePath(dir) || !validFileName(name) {
		return errors.New("目录或文件名不合法")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Data))
	if err != nil {
		return errors.New("上传内容 base64 编码无效")
	}
	dest := strings.TrimRight(dir, "/") + "/" + name
	op := "cat >"
	if appendChunk {
		op = "cat >>"
	}
	timeout := 10 * time.Minute
	if appendChunk {
		timeout = 2 * time.Minute
	}
	_, err = e.pool.ExecStdin(ctx, hostID, fmt.Sprintf("%s %s", op, shq(dest)), raw, timeout)
	return err
}

type FSPasteItem struct {
	SrcHost string
	Path    string
	Op      string // "copy" | "cut"
	AsName  string // optional deduplicated target leaf name
}

func (e *Engine) FSPaste(ctx context.Context, srcHost, dstHost, dstDir, op string, items []string) error {
	req := make([]FSPasteItem, 0, len(items))
	for _, p := range items {
		req = append(req, FSPasteItem{
			SrcHost: srcHost,
			Path:    p,
			Op:      op,
		})
	}
	return e.FSPasteItems(ctx, dstHost, dstDir, req)
}

func (e *Engine) FSPasteItems(ctx context.Context, dstHost, dstDir string, items []FSPasteItem) error {
	if !validRemotePath(dstDir) || len(items) == 0 || strings.TrimSpace(dstHost) == "" {
		return errors.New("粘贴参数不合法")
	}
	for _, it := range items {
		if !validRemotePath(it.Path) || it.Path == "/" {
			return errors.New("源路径不合法")
		}
		if it.AsName != "" && !validFileName(it.AsName) {
			return errors.New("目标文件名不合法")
		}
	}

	dstDirClean := strings.TrimRight(dstDir, "/")
	joinDst := func(name string) string {
		if dstDirClean == "" {
			return "/" + name
		}
		return dstDirClean + "/" + name
	}

	for _, it := range items {
		srcHost := strings.TrimSpace(it.SrcHost)
		if srcHost == "" {
			srcHost = dstHost
		}
		op := strings.ToLower(strings.TrimSpace(it.Op))
		if op != "cut" && op != "move" {
			op = "copy"
		}
		src := it.Path
		base := path.Base(src)
		targetName := strings.TrimSpace(it.AsName)
		if targetName == "" {
			targetName = base
		}
		dst := joinDst(targetName)

		// Same-host fast path
		if srcHost == dstHost {
			if src == dst {
				if op == "cut" || op == "move" {
					continue
				}
				dst = joinDst(base + ".copy")
			}
			var cmd string
			if op == "cut" || op == "move" {
				cmd = fmt.Sprintf("mv -- %s %s", shq(src), shq(dst))
			} else {
				cmd = fmt.Sprintf("cp -a -- %s %s", shq(src), shq(dst))
			}
			if _, err := e.pool.ExecString(ctx, dstHost, cmd, 5*time.Minute); err != nil {
				return err
			}
			continue
		}

		// Cross-host streaming tar pipe (zero temp disk on Master!)
		parent := path.Dir(src)
		sess, stdout, stderr, err := e.pool.OpenExecPipe(ctx, srcHost, fmt.Sprintf("tar -cf - -C %s -- %s", shq(parent), shq(base)))
		if err != nil {
			return err
		}
		var errBuf strings.Builder
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, _ := io.ReadAll(io.LimitReader(stderr, 4096))
			errBuf.Write(b)
		}()
		var dstCmd string
		if targetName == base {
			dstCmd = fmt.Sprintf("tar -xf - -C %s", shq(dstDir))
		} else {
			// Stage into temp dir inside dstDir so an existing file named `base` is never clobbered
			dstCmd = fmt.Sprintf(
				`set -e; tmp=$(mktemp -d -- %s/.op-paste-XXXXXX); trap 'rm -rf -- "$tmp"' EXIT; tar -xf - -C "$tmp"; mv -- "$tmp/"%s %s`,
				shq(dstDir), shq(base), shq(dst),
			)
		}
		writeErr := e.pool.StreamWriteCommand(ctx, dstHost, dstCmd, stdout)
		waitErr := sess.Wait()
		_ = sess.Close()
		wg.Wait()
		if writeErr != nil {
			return writeErr
		}
		if waitErr != nil {
			msg := strings.TrimSpace(errBuf.String())
			if msg == "" {
				msg = waitErr.Error()
			}
			return errors.New(msg)
		}
		if op == "cut" || op == "move" {
			if _, err := e.pool.ExecString(ctx, srcHost, fmt.Sprintf("rm -rf -- %s", shq(src)), 60*time.Second); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) FSCompress(ctx context.Context, hostID string, paths []string, destFile string) error {
	if len(paths) == 0 || !validRemotePath(destFile) {
		return errors.New("参数不合法")
	}
	parent := path.Dir(strings.TrimRight(paths[0], "/"))
	names := make([]string, 0, len(paths))
	for _, p := range paths {
		if !validRemotePath(p) {
			return errors.New("路径不合法")
		}
		clean := strings.TrimRight(p, "/")
		if path.Dir(clean) != parent || !validFileName(path.Base(clean)) {
			return errors.New("请选择同一目录下的文件或文件夹")
		}
		names = append(names, shq(path.Base(clean)))
	}
	cmd := fmt.Sprintf("tar -czf %s -C %s -- %s", shq(destFile), shq(parent), strings.Join(names, " "))
	_, err := e.pool.ExecString(ctx, hostID, cmd, 5*time.Minute)
	return err
}

func (e *Engine) FSExtract(ctx context.Context, hostID, archivePath, destDir string) error {
	if !validRemotePath(archivePath) || !validRemotePath(destDir) {
		return errors.New("路径不合法")
	}
	low := strings.ToLower(archivePath)
	var cmd string
	switch {
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		cmd = fmt.Sprintf("tar -xzf %s -C %s", shq(archivePath), shq(destDir))
	case strings.HasSuffix(low, ".tar.bz2") || strings.HasSuffix(low, ".tbz2"):
		cmd = fmt.Sprintf("tar -xjf %s -C %s", shq(archivePath), shq(destDir))
	case strings.HasSuffix(low, ".tar.xz") || strings.HasSuffix(low, ".txz"):
		cmd = fmt.Sprintf("tar -xJf %s -C %s", shq(archivePath), shq(destDir))
	case strings.HasSuffix(low, ".tar"):
		cmd = fmt.Sprintf("tar -xf %s -C %s", shq(archivePath), shq(destDir))
	case strings.HasSuffix(low, ".zip"):
		cmd = fmt.Sprintf("unzip -o -d %s -- %s", shq(destDir), shq(archivePath))
	default:
		return errors.New("只支持 .tar.gz / .tar.bz2 / .tar.xz / .tar / .zip")
	}
	_, err := e.pool.ExecString(ctx, hostID, cmd, 10*time.Minute)
	return err
}

func (e *Engine) ServeFSDownload(w http.ResponseWriter, r *http.Request, hostID, remotePath string) {
	if !validRemotePath(remotePath) {
		writeErr(w, http.StatusBadRequest, "路径不合法")
		return
	}
	isDirOut, err := e.pool.ExecString(r.Context(), hostID, fmt.Sprintf("[ -d %s ] && echo D || echo F", shq(remotePath)), 15*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(isDirOut) == "D" {
		writeErr(w, http.StatusBadRequest, "目录请用压缩后再下载")
		return
	}
	sess, stdout, stderr, err := e.pool.OpenExecPipe(r.Context(), hostID, fmt.Sprintf("cat -- %s", shq(remotePath)))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer func() { _ = sess.Close() }()

	// Read first chunk before sending 200 OK so immediate errors return JSON 400
	first := make([]byte, 32*1024)
	n, rErr := stdout.Read(first)
	if n == 0 && rErr != nil && rErr != io.EOF {
		errMsg, _ := io.ReadAll(io.LimitReader(stderr, 1024))
		msg := strings.TrimSpace(string(errMsg))
		if msg == "" {
			msg = rErr.Error()
		}
		writeErr(w, http.StatusBadRequest, msg)
		return
	}

	fileName := path.Base(remotePath)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename*=UTF-8''%s", url.PathEscape(fileName)))
	w.WriteHeader(http.StatusOK)
	if n > 0 {
		_, _ = w.Write(first[:n])
	}
	if rErr == nil {
		_, _ = io.Copy(w, stdout)
	}
	_ = sess.Wait()
}

// ---------- Cross-Drive Streaming Adapter (Connects ANY SSH Host <-> OmniPulse Drive Shelf & Transfer Engine) ----------

// SSHCrossDriveFS implements the crossDriveFS contract in master/api_drive_transfer.go
// so any SSH host (OmniPulse-managed or external manual host) seamlessly participates in
// Drive Shelf staging and background streaming transfers with Google Drive, OneDrive, WebDAV, S3, and Node Disks.
type SSHCrossDriveFS struct {
	engine *Engine
	hostID string
}

func (e *Engine) OpenCrossDriveFS(hostID string) (*SSHCrossDriveFS, string, error) {
	h, ok := e.GetHost(hostID)
	if !ok {
		return nil, "", fmt.Errorf("SSH 主机 %s 不存在", hostID)
	}
	name := h.Name
	if name == "" {
		name = h.ID
	}
	return &SSHCrossDriveFS{engine: e, hostID: h.ID}, name, nil
}

func normalizeSSHAbsPath(rel string) string {
	p := strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/")
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func (s *SSHCrossDriveFS) List(ctx context.Context, relPath string) ([]drive.CloudEntry, error) {
	abs := normalizeSSHAbsPath(relPath)
	entries, err := s.engine.FSList(ctx, s.hostID, abs)
	if err != nil {
		return nil, err
	}
	out := make([]drive.CloudEntry, 0, len(entries))
	for _, ent := range entries {
		full := path.Join(abs, ent.Name)
		out = append(out, drive.CloudEntry{
			Name:    ent.Name,
			Path:    strings.TrimPrefix(full, "/"),
			IsDir:   ent.Type == "d",
			Size:    ent.Size,
			ModTime: time.UnixMilli(ent.MTime),
		})
	}
	return out, nil
}

func (s *SSHCrossDriveFS) Mkdir(ctx context.Context, relPath string) error {
	return s.engine.FSMkdir(ctx, s.hostID, normalizeSSHAbsPath(relPath))
}

func (s *SSHCrossDriveFS) OpenRead(ctx context.Context, relPath string) (io.ReadCloser, int64, error) {
	abs := normalizeSSHAbsPath(relPath)
	var size int64 = -1
	if szOut, err := s.engine.pool.ExecString(ctx, s.hostID, fmt.Sprintf("stat -c '%%s' -- %s 2>/dev/null || stat -f '%%z' -- %s 2>/dev/null || wc -c < %s", shq(abs), shq(abs), shq(abs)), 15*time.Second); err == nil {
		if n, pErr := strconv.ParseInt(strings.TrimSpace(szOut), 10, 64); pErr == nil && n >= 0 {
			size = n
		}
	}
	sess, stdout, stderr, err := s.engine.pool.OpenExecPipe(ctx, s.hostID, fmt.Sprintf("cat -- %s", shq(abs)))
	if err != nil {
		return nil, 0, err
	}
	pr, pw := io.Pipe()
	go func() {
		var errBuf strings.Builder
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, _ := io.ReadAll(io.LimitReader(stderr, 2048))
			errBuf.Write(b)
		}()
		_, copyErr := io.Copy(pw, stdout)
		waitErr := sess.Wait()
		_ = sess.Close()
		wg.Wait()
		if copyErr != nil {
			_ = pw.CloseWithError(copyErr)
			return
		}
		if waitErr != nil {
			msg := strings.TrimSpace(errBuf.String())
			if msg == "" {
				msg = waitErr.Error()
			}
			_ = pw.CloseWithError(errors.New(msg))
			return
		}
		_ = pw.Close()
	}()
	return pr, size, nil
}

func (s *SSHCrossDriveFS) WriteFile(ctx context.Context, relPath string, r io.Reader, size int64) error {
	abs := normalizeSSHAbsPath(relPath)
	parent := path.Dir(abs)
	tmp := fmt.Sprintf("%s.opxfr.%s.tmp", abs, randomHex(4))
	cmd := fmt.Sprintf("set -e; mkdir -p -- %s; cat > %s; mv -f -- %s %s", shq(parent), shq(tmp), shq(tmp), shq(abs))
	err := s.engine.pool.StreamWriteCommand(ctx, s.hostID, cmd, r)
	if err != nil {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		_, _ = s.engine.pool.ExecResult(cleanCtx, s.hostID, fmt.Sprintf("rm -f -- %s", shq(tmp)), 6*time.Second, 1024)
		cancel()
		return err
	}
	return nil
}

func (s *SSHCrossDriveFS) Delete(ctx context.Context, relPath string) error {
	abs := normalizeSSHAbsPath(relPath)
	if abs == "/" {
		return errors.New("禁止删除根目录")
	}
	_, err := s.engine.pool.ExecString(ctx, s.hostID, fmt.Sprintf("rm -rf -- %s", shq(abs)), 60*time.Second)
	return err
}
