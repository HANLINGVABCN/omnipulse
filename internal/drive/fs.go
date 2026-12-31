package drive

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)


type Entry struct {
	Name    string    `json:"name"`
	RelPath string    `json:"rel_path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

type TrashMeta struct {
	ID           string    `json:"id"`
	OrigRelPath  string    `json:"orig_rel_path"`
	Name         string    `json:"name"`
	IsDir        bool      `json:"is_dir"`
	Size         int64     `json:"size"`
	DeletedAt    time.Time `json:"deleted_at"`
}

type DiskStats struct {
	DiskUsed    uint64 `json:"disk_used"`
	DiskTotal   uint64 `json:"disk_total"`
	RootSize    uint64 `json:"root_size,omitempty"`
	HasRootSize bool   `json:"has_root_size,omitempty"`
	FileCount   int    `json:"file_count"`
}

type speedExpiry struct {
	absPath   string
	expiresAt time.Time
}

// FS provides safe, path-jailed file management operations inside rootDir.
// Its recycle bin lives strictly outside rootDir so users never see or accidentally delete it.
type FS struct {
	mu            sync.Mutex
	rootDir       string
	trashDir      string
	speeds        map[string]time.Time
	rootSizeMu    sync.Mutex
	rootSizeBytes uint64
	rootSizeReady bool
	rootSizeAt    time.Time
}

func isPathWithin(target, base string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func NewFS(rootDir string) (*FS, error) {
	return NewFSWithTrash(rootDir, "")
}

func NewFSWithTrash(rootDir, trashDir string) (*FS, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("rootDir is required")
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	var absTrash string
	if strings.TrimSpace(trashDir) != "" {
		if t, err := filepath.Abs(trashDir); err == nil && !isPathWithin(t, abs) {
			absTrash = t
		}
	}
	if absTrash == "" {
		absTrash = filepath.Join(filepath.Dir(abs), "."+filepath.Base(abs)+"_trash")
	}
	f := &FS{
		rootDir:  abs,
		trashDir: absTrash,
		speeds:   make(map[string]time.Time),
	}
	if err := f.AutoInit(); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *FS) RootDir() string {
	return f.rootDir
}

func (f *FS) TrashDir() string {
	return f.trashDir
}

func (f *FS) AutoInit() error {
	if err := os.MkdirAll(f.rootDir, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(f.trashDir, 0755); err != nil {
		return err
	}
	return nil
}

// Resolve safely resolves a relative path inside rootDir, rejecting traversal or symlink escapes
// (including dangling symlinks whose non-existent target lies outside rootDir).
func (f *FS) Resolve(relPath string) (string, string, error) {
	if strings.ContainsRune(relPath, '\x00') {
		return "", "", errors.New("path contains null byte")
	}
	clean := filepath.Clean("/" + strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"))
	rel := strings.TrimPrefix(clean, "/")
	if rel == "." {
		rel = ""
	}
	joined := filepath.Join(f.rootDir, rel)
	absRoot, err := filepath.EvalSymlinks(f.rootDir)
	if err != nil {
		absRoot = f.rootDir
	}
	withinRoot := func(p string) bool {
		return p == absRoot || strings.HasPrefix(p, absRoot+string(filepath.Separator))
	}
	// Check existing ancestors and any dangling symlinks along the path.
	checkPath := joined
	for {
		if resolved, err := filepath.EvalSymlinks(checkPath); err == nil {
			if !withinRoot(resolved) {
				return "", "", errors.New("path escapes root directory")
			}
			break
		}
		if fi, lErr := os.Lstat(checkPath); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			linkTarget, rErr := os.Readlink(checkPath)
			if rErr != nil {
				return "", "", errors.New("dangling symlink blocked")
			}
			if !filepath.IsAbs(linkTarget) {
				linkTarget = filepath.Join(filepath.Dir(checkPath), linkTarget)
			}
			linkTarget = filepath.Clean(linkTarget)
			if !withinRoot(linkTarget) {
				return "", "", errors.New("dangling symlink escapes root directory")
			}
			anc := linkTarget
			for {
				if res, e := filepath.EvalSymlinks(anc); e == nil {
					if !withinRoot(res) {
						return "", "", errors.New("dangling symlink escapes root directory")
					}
					break
				}
				p := filepath.Dir(anc)
				if p == anc {
					break
				}
				anc = p
			}
			break
		}
		parent := filepath.Dir(checkPath)
		if parent == checkPath {
			break
		}
		checkPath = parent
	}
	if joined != f.rootDir && !strings.HasPrefix(joined, f.rootDir+string(filepath.Separator)) {
		return "", "", errors.New("path traversal blocked")
	}
	return joined, rel, nil
}

const fsRootSizeCacheTTL = 15 * time.Second

func (f *FS) InvalidateRootSize() {
	f.rootSizeMu.Lock()
	f.rootSizeAt = time.Time{}
	f.rootSizeMu.Unlock()
}

func (f *FS) computeRootSize(force bool) (uint64, bool) {
	f.rootSizeMu.Lock()
	if !force && f.rootSizeReady && time.Since(f.rootSizeAt) < fsRootSizeCacheTTL {
		v := f.rootSizeBytes
		f.rootSizeMu.Unlock()
		return v, true
	}
	prevVal := f.rootSizeBytes
	prevOK := f.rootSizeReady
	f.rootSizeMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	var sum uint64
	var steps int
	errTimedOut := errors.New("root size walk timed out")
	lostFoundPath := filepath.Join(f.rootDir, "lost+found")

	walkErr := filepath.WalkDir(f.rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p != f.rootDir {
			name := d.Name()
			if isHiddenDriveArtifact(name) || (d.IsDir() && p == lostFoundPath) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
		}
		steps++
		if steps&511 == 0 && time.Now().After(deadline) {
			return errTimedOut
		}
		if d.Type().IsRegular() {
			if info, iErr := d.Info(); iErr == nil && info.Size() > 0 {
				sum += uint64(info.Size())
			}
		}
		return nil
	})
	if errors.Is(walkErr, errTimedOut) {
		return prevVal, prevOK
	}

	f.rootSizeMu.Lock()
	f.rootSizeBytes = sum
	f.rootSizeReady = true
	f.rootSizeAt = time.Now()
	f.rootSizeMu.Unlock()
	return sum, true
}

func (f *FS) Stats() (DiskStats, error) {
	var st syscall.Statfs_t
	var ds DiskStats
	if err := syscall.Statfs(f.rootDir, &st); err == nil {
		ds.DiskTotal = st.Blocks * uint64(st.Bsize)
		avail := st.Bavail * uint64(st.Bsize)
		if ds.DiskTotal >= avail {
			ds.DiskUsed = ds.DiskTotal - avail
		}
	}
	entries, err := os.ReadDir(f.rootDir)
	if err == nil {
		for range entries {
			ds.FileCount++
		}
	}
	f.rootSizeMu.Lock()
	if f.rootSizeReady && time.Since(f.rootSizeAt) < fsRootSizeCacheTTL {
		ds.RootSize = f.rootSizeBytes
		ds.HasRootSize = true
	}
	f.rootSizeMu.Unlock()
	return ds, nil
}

func (f *FS) StatsWithRootSize(forceRefresh bool) (DiskStats, error) {
	ds, err := f.Stats()
	if err != nil {
		return ds, err
	}
	if rs, ok := f.computeRootSize(forceRefresh); ok {
		ds.RootSize = rs
		ds.HasRootSize = true
	}
	return ds, nil
}

func isHiddenDriveArtifact(name string) bool {
	if name == ".trash" {
		return true
	}
	if strings.HasPrefix(name, ".op-xfr-") {
		return true
	}
	if strings.HasSuffix(name, ".part") {
		return true
	}
	return false
}

func (f *FS) List(relPath string) ([]Entry, error) {
	abs, rel, err := f.Resolve(relPath)
	if err != nil {
		return nil, err
	}
	items, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(items))
	for _, it := range items {
		if isHiddenDriveArtifact(it.Name()) {
			continue
		}
		info, err := it.Info()
		if err != nil {
			continue
		}
		childRel := it.Name()
		if rel != "" {
			childRel = rel + "/" + it.Name()
		}
		out = append(out, Entry{
			Name:    it.Name(),
			RelPath: childRel,
			IsDir:   it.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (f *FS) Mkdir(relPath string) error {
	abs, _, err := f.Resolve(relPath)
	if err != nil {
		return err
	}
	return os.MkdirAll(abs, 0755)
}

func (f *FS) CreateText(relPath, content string) error {
	abs, _, err := f.Resolve(relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		return err
	}
	return os.WriteFile(abs, []byte(content), 0644)
}

func (f *FS) ReadText(relPath string, maxBytes int64) (string, error) {
	abs, _, err := f.Resolve(relPath)
	if err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", errors.New("cannot read directory as text")
	}
	if info.Size() > maxBytes {
		return "", fmt.Errorf("file too large (%d bytes)", info.Size())
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (f *FS) SaveText(relPath, content string) error {
	return f.CreateText(relPath, content)
}

func (f *FS) CreateSpeedFile(relPath string, sizeMB int, ttlMinutes int) (string, error) {
	if sizeMB <= 0 || sizeMB > 10240 {
		return "", errors.New("size_mb must be between 1 and 10240")
	}
	abs, rel, err := f.Resolve(relPath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		return "", err
	}
	file, err := os.OpenFile(abs, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}
	if err := file.Truncate(int64(sizeMB) * 1024 * 1024); err != nil {
		_ = file.Close()
		return "", err
	}
	_ = file.Close()
	if ttlMinutes > 0 {
		f.mu.Lock()
		f.speeds[abs] = time.Now().UTC().Add(time.Duration(ttlMinutes) * time.Minute)
		f.mu.Unlock()
	}
	return rel, nil
}

func (f *FS) CleanupExpiredSpeedFiles(now time.Time) {
	f.mu.Lock()
	var expired []string
	for p, exp := range f.speeds {
		if now.After(exp) {
			expired = append(expired, p)
			delete(f.speeds, p)
		}
	}
	f.mu.Unlock()
	for _, p := range expired {
		_ = os.Remove(p)
	}
}

func (f *FS) UploadChunk(relPath string, offset int64, data []byte, overwrite bool) (string, error) {
	if offset < 0 {
		return "", errors.New("offset must be non-negative")
	}
	abs, rel, err := f.Resolve(relPath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		return "", err
	}
	if offset == 0 && !overwrite {
		if _, err := os.Stat(abs); err == nil {
			abs, rel = f.uniquePath(abs, rel)
		}
	}
	flags := os.O_CREATE | os.O_WRONLY
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	fh, err := os.OpenFile(abs, flags, 0644)
	if err != nil {
		return "", err
	}
	defer func() { _ = fh.Close() }()
	if offset > 0 {
		if _, err := fh.Seek(offset, io.SeekStart); err != nil {
			return "", err
		}
	}
	if _, err := fh.Write(data); err != nil {
		return "", err
	}
	return rel, nil
}

func (f *FS) DownloadChunk(relPath string, offset, length int64) ([]byte, int64, error) {
	if offset < 0 {
		return nil, 0, errors.New("offset must be non-negative")
	}
	abs, _, err := f.Resolve(relPath)
	if err != nil {
		return nil, 0, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, 0, err
	}
	if info.IsDir() {
		return nil, 0, errors.New("cannot download directory directly")
	}
	fh, err := os.Open(abs)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = fh.Close() }()
	if offset > 0 {
		if _, err := fh.Seek(offset, io.SeekStart); err != nil {
			return nil, info.Size(), err
		}
	}
	if length <= 0 || length > 4*1024*1024 {
		length = 4 * 1024 * 1024
	}
	buf := make([]byte, length)
	n, err := io.ReadFull(fh, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, info.Size(), err
	}
	return buf[:n], info.Size(), nil
}

func (f *FS) Rename(srcRel, dstRel string) error {
	srcAbs, _, err := f.Resolve(srcRel)
	if err != nil {
		return err
	}
	dstAbs, _, err := f.Resolve(dstRel)
	if err != nil {
		return err
	}
	if srcAbs == f.rootDir {
		return errors.New("cannot rename root directory")
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0755); err != nil {
		return err
	}
	return os.Rename(srcAbs, dstAbs)
}

func (f *FS) Copy(srcRel, dstRel string) (string, error) {
	srcAbs, _, err := f.Resolve(srcRel)
	if err != nil {
		return "", err
	}
	dstAbs, outRel, err := f.Resolve(dstRel)
	if err != nil {
		return "", err
	}
	if isPathWithin(dstAbs, srcAbs) {
		return "", errors.New("cannot copy directory into itself")
	}
	if _, err := os.Stat(dstAbs); err == nil {
		dstAbs, outRel = f.uniquePath(dstAbs, outRel)
	}
	if err := copyAny(srcAbs, dstAbs); err != nil {
		return "", err
	}
	return outRel, nil
}

func (f *FS) Move(srcRel, dstRel string) (string, error) {
	srcAbs, _, err := f.Resolve(srcRel)
	if err != nil {
		return "", err
	}
	if srcAbs == f.rootDir {
		return "", errors.New("cannot move root directory")
	}
	dstAbs, outRel, err := f.Resolve(dstRel)
	if err != nil {
		return "", err
	}
	if isPathWithin(dstAbs, srcAbs) {
		return "", errors.New("cannot move directory into itself")
	}
	if srcAbs == dstAbs {
		return outRel, nil
	}
	if _, err := os.Stat(dstAbs); err == nil {
		dstAbs, outRel = f.uniquePath(dstAbs, outRel)
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0755); err != nil {
		return "", err
	}
	if err := os.Rename(srcAbs, dstAbs); err != nil {
		return "", err
	}
	return outRel, nil
}

func (f *FS) HardDelete(relPath string) error {
	abs, rel, err := f.Resolve(relPath)
	if err != nil {
		return err
	}
	if rel == "" || abs == f.rootDir {
		return errors.New("cannot delete root directory")
	}
	if err := os.RemoveAll(abs); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (f *FS) DeleteToTrash(relPath string) (TrashMeta, error) {
	abs, rel, err := f.Resolve(relPath)
	if err != nil || rel == "" {
		if err == nil {
			err = errors.New("cannot delete root directory")
		}
		return TrashMeta{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return TrashMeta{}, err
	}
	id := fmt.Sprintf("%d-%s", time.Now().UnixNano(), sanitizeID(filepath.Base(rel)))
	tDir := f.trashDir
	_ = os.MkdirAll(tDir, 0755)
	payloadPath := filepath.Join(tDir, id+".data")
	metaPath := filepath.Join(tDir, id+".meta.json")
	if err := movePath(abs, payloadPath); err != nil {
		return TrashMeta{}, err
	}
	meta := TrashMeta{
		ID:          id,
		OrigRelPath: rel,
		Name:        filepath.Base(rel),
		IsDir:       info.IsDir(),
		Size:        info.Size(),
		DeletedAt:   time.Now().UTC(),
	}
	raw, _ := json.Marshal(meta)
	_ = os.WriteFile(metaPath, raw, 0644)
	return meta, nil
}

func (f *FS) ListTrash() ([]TrashMeta, error) {
	tDir := f.trashDir
	items, err := os.ReadDir(tDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []TrashMeta
	for _, it := range items {
		if !strings.HasSuffix(it.Name(), ".meta.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(tDir, it.Name()))
		if err != nil {
			continue
		}
		var m TrashMeta
		if json.Unmarshal(raw, &m) == nil {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DeletedAt.After(out[j].DeletedAt)
	})
	return out, nil
}

func (f *FS) RestoreTrash(id string) (string, error) {
	if strings.ContainsAny(id, "/\\") || id == "" || id == "." || strings.Contains(id, "..") {
		return "", errors.New("invalid trash id")
	}
	tDir := f.trashDir
	metaPath := filepath.Join(tDir, id+".meta.json")
	payloadPath := filepath.Join(tDir, id+".data")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return "", err
	}
	var m TrashMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", err
	}
	dstAbs, dstRel, err := f.Resolve(m.OrigRelPath)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(dstAbs); err == nil {
		dstAbs, dstRel = f.uniquePath(dstAbs, dstRel)
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0755); err != nil {
		return "", err
	}
	if err := movePath(payloadPath, dstAbs); err != nil {
		return "", err
	}
	_ = os.Remove(metaPath)
	return dstRel, nil
}

func (f *FS) PurgeTrash(id string) error {
	if strings.ContainsAny(id, "/\\") || id == "" || id == "." || strings.Contains(id, "..") {
		return errors.New("invalid trash id")
	}
	tDir := f.trashDir
	_ = os.RemoveAll(filepath.Join(tDir, id+".data"))
	_ = os.Remove(filepath.Join(tDir, id+".meta.json"))
	return nil
}

func (f *FS) EmptyTrash() error {
	tDir := f.trashDir
	_ = os.RemoveAll(tDir)
	return os.MkdirAll(tDir, 0755)
}

// movePath performs atomic os.Rename when possible, and falls back to recursive copy + remove
// when src and dst reside on different filesystems/mount points (EXDEV).
func movePath(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyPathRecursive(src, dst); err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	return os.RemoveAll(src)
}

func copyPathRecursive(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(link, dst)
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyPathRecursive(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func (f *FS) CompressZip(relPaths []string, outRelPath string) (string, error) {
	outAbs, outRel, err := f.Resolve(outRelPath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(outAbs), 0755); err != nil {
		return "", err
	}
	fh, err := os.Create(outAbs)
	if err != nil {
		return "", err
	}
	defer func() { _ = fh.Close() }()
	zw := zip.NewWriter(fh)
	defer func() { _ = zw.Close() }()

	for _, rp := range relPaths {
		srcAbs, _, err := f.Resolve(rp)
		if err != nil {
			return "", err
		}
		baseDir := filepath.Dir(srcAbs)
		err = filepath.Walk(srcAbs, func(path string, info os.FileInfo, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return errors.New("symlink archive blocked")
			}
			relName, err := filepath.Rel(baseDir, path)
			if err != nil {
				return err
			}
			relName = filepath.ToSlash(relName)
			if info.IsDir() {
				if relName != "." {
					_, _ = zw.Create(relName + "/")
				}
				return nil
			}
			w, err := zw.Create(relName)
			if err != nil {
				return err
			}
			rf, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(w, rf)
			_ = rf.Close()
			return err
		})
		if err != nil {
			return "", err
		}
	}
	return outRel, nil
}

func (f *FS) ExtractZip(zipRelPath, destRelDir string) error {
	zipAbs, _, err := f.Resolve(zipRelPath)
	if err != nil {
		return err
	}
	destAbs, _, err := f.Resolve(destRelDir)
	if err != nil {
		return err
	}
	r, err := zip.OpenReader(zipAbs)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	const (
		maxExtractFiles = 5000
		maxExtractBytes = int64(512 * 1024 * 1024) // 512MB total uncompressed cap (zip-bomb defense)
	)
	if len(r.File) > maxExtractFiles {
		return fmt.Errorf("zip archive has too many entries (%d > %d)", len(r.File), maxExtractFiles)
	}
	if err := os.MkdirAll(destAbs, 0755); err != nil {
		return err
	}
	realDest, err := filepath.EvalSymlinks(destAbs)
	if err != nil {
		realDest = destAbs
	}
	var totalWritten int64
	for _, zf := range r.File {
		// Reject symlink entries inside zip archives
		if zf.Mode()&os.ModeSymlink != 0 {
			return errors.New("zip symlink entry blocked")
		}
		cleanZipName := filepath.Clean(strings.ReplaceAll(zf.Name, "\\", "/"))
		if strings.HasPrefix(cleanZipName, "/") || cleanZipName == ".." || strings.HasPrefix(cleanZipName, "../") {
			return errors.New("zip slip path blocked")
		}
		target := filepath.Join(destAbs, cleanZipName)
		if target != destAbs && !strings.HasPrefix(target, destAbs+string(filepath.Separator)) {
			return errors.New("zip slip path blocked")
		}
		if ti, lErr := os.Lstat(target); lErr == nil && ti.Mode()&os.ModeSymlink != 0 {
			return errors.New("zip symlink target blocked")
		}
		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		parentDir := filepath.Dir(target)
		if err := os.MkdirAll(parentDir, 0755); err != nil {
			return err
		}
		// Verify resolved parent directory cannot escape via pre-existing symlink
		if realParent, pErr := filepath.EvalSymlinks(parentDir); pErr == nil {
			if realParent != realDest && !strings.HasPrefix(realParent, realDest+string(filepath.Separator)) {
				return errors.New("zip symlink parent escape blocked")
			}
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		wf, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			_ = rc.Close()
			return err
		}
		rem := maxExtractBytes - totalWritten
		if rem <= 0 {
			_ = wf.Close()
			_ = rc.Close()
			return errors.New("zip extract size limit exceeded")
		}
		n, err := io.Copy(wf, io.LimitReader(rc, rem+1))
		_ = wf.Close()
		_ = rc.Close()
		totalWritten += n
		if totalWritten > maxExtractBytes {
			_ = os.Remove(target)
			return errors.New("zip extract size limit exceeded")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (f *FS) uniquePath(absPath, relPath string) (string, string) {
	dirAbs := filepath.Dir(absPath)
	dirRel := filepath.Dir(relPath)
	base := filepath.Base(absPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 1; i < 1000; i++ {
		candName := fmt.Sprintf("%s (%d)%s", stem, i, ext)
		candAbs := filepath.Join(dirAbs, candName)
		if _, err := os.Stat(candAbs); os.IsNotExist(err) {
			candRel := candName
			if dirRel != "." && dirRel != "" {
				candRel = filepath.ToSlash(filepath.Join(dirRel, candName))
			}
			return candAbs, candRel
		}
	}
	return absPath, relPath
}

func copyAny(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink copy blocked")
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0755); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyAny(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	sf, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = sf.Close() }()
	df, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer func() { _ = df.Close() }()
	_, err = io.Copy(df, sf)
	return err
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "item"
	}
	if b.Len() > 24 {
		return b.String()[:24]
	}
	return b.String()
}
