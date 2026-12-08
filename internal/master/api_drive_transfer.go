package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	crossDriveMaxItems     = 500
	crossDriveMaxDepth     = 12
	crossDriveMaxFileBytes = 4 << 30 // 4 GiB per file streaming cap
)

type crossDriveFS interface {
	List(ctx context.Context, relPath string) ([]drive.CloudEntry, error)
	Mkdir(ctx context.Context, relPath string) error
	OpenRead(ctx context.Context, relPath string) (io.ReadCloser, int64, error)
	WriteFile(ctx context.Context, relPath string, r io.Reader, size int64) error
}

// ---- Cloud adapter ----

type cloudCrossDriveFS struct {
	prov drive.CloudProvider
}

func (c *cloudCrossDriveFS) List(ctx context.Context, relPath string) ([]drive.CloudEntry, error) {
	return c.prov.List(ctx, relPath)
}

func (c *cloudCrossDriveFS) Mkdir(ctx context.Context, relPath string) error {
	return c.prov.Mkdir(ctx, relPath)
}

func (c *cloudCrossDriveFS) OpenRead(ctx context.Context, relPath string) (io.ReadCloser, int64, error) {
	rc, _, sz, err := c.prov.Download(ctx, relPath)
	return rc, sz, err
}

func (c *cloudCrossDriveFS) WriteFile(ctx context.Context, relPath string, r io.Reader, size int64) error {
	return c.prov.Upload(ctx, relPath, r, size)
}

// ---- Node (Agent RPC) adapter ----

type nodeCrossDriveFS struct {
	srv    *Server
	nodeID string
}

func (n *nodeCrossDriveFS) List(ctx context.Context, relPath string) ([]drive.CloudEntry, error) {
	resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "list",
		Params:  map[string]string{"path": relPath},
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%s", resp.Error)
	}
	raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Entries []drive.Entry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	out := make([]drive.CloudEntry, 0, len(payload.Entries))
	for _, e := range payload.Entries {
		p := strings.TrimPrefix(strings.ReplaceAll(e.RelPath, "\\", "/"), "/")
		if p == "" {
			if relPath != "" {
				p = relPath + "/" + e.Name
			} else {
				p = e.Name
			}
		}
		out = append(out, drive.CloudEntry{
			Name:    e.Name,
			Path:    p,
			IsDir:   e.IsDir,
			Size:    e.Size,
			ModTime: e.ModTime,
		})
	}
	return out, nil
}

func (n *nodeCrossDriveFS) Mkdir(ctx context.Context, relPath string) error {
	resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "mkdir",
		Params:  map[string]string{"path": relPath},
	})
	if err != nil {
		return err
	}
	if !resp.OK && !strings.Contains(strings.ToLower(resp.Error), "exist") {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

func (n *nodeCrossDriveFS) OpenRead(ctx context.Context, relPath string) (io.ReadCloser, int64, error) {
	const chunkSize = 512 * 1024
	// Fetch first chunk synchronously so we know total_size and surface immediate 404/errors
	firstResp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "download_chunk",
		Params: map[string]string{
			"path":   relPath,
			"offset": "0",
			"length": strconv.Itoa(chunkSize),
		},
	})
	if err != nil {
		return nil, 0, err
	}
	if !firstResp.OK {
		return nil, 0, fmt.Errorf("%s", firstResp.Error)
	}
	firstChunk, err := base64.StdEncoding.DecodeString(firstResp.BodyBase64)
	if err != nil {
		return nil, 0, err
	}
	totalSize, _ := strconv.ParseInt(firstResp.Meta["total_size"], 10, 64)

	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		var offset int64
		if len(firstChunk) > 0 {
			if _, wErr := pw.Write(firstChunk); wErr != nil {
				return
			}
			offset += int64(len(firstChunk))
		}
		if len(firstChunk) == 0 || (totalSize > 0 && offset >= totalSize) || len(firstChunk) < chunkSize {
			return
		}
		for {
			resp, rErr := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
				Service: "drive",
				Method:  "download_chunk",
				Params: map[string]string{
					"path":   relPath,
					"offset": strconv.FormatInt(offset, 10),
					"length": strconv.Itoa(chunkSize),
				},
			})
			if rErr != nil {
				_ = pw.CloseWithError(rErr)
				return
			}
			if !resp.OK {
				_ = pw.CloseWithError(fmt.Errorf("%s", resp.Error))
				return
			}
			chunk, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64)
			if dErr != nil {
				_ = pw.CloseWithError(dErr)
				return
			}
			if len(chunk) > 0 {
				if _, wErr := pw.Write(chunk); wErr != nil {
					return
				}
				offset += int64(len(chunk))
			}
			if len(chunk) == 0 || (totalSize > 0 && offset >= totalSize) || len(chunk) < chunkSize {
				return
			}
		}
	}()
	return pr, totalSize, nil
}

func (n *nodeCrossDriveFS) WriteFile(ctx context.Context, relPath string, r io.Reader, size int64) error {
	const chunkSize = 512 * 1024
	buf := make([]byte, chunkSize)
	var offset int64
	activeRel := relPath
	wroteAny := false

	for {
		nr, rErr := io.ReadFull(r, buf)
		if nr > 0 {
			wroteAny = true
			resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
				Service: "drive",
				Method:  "upload_chunk",
				Params: map[string]string{
					"path":      activeRel,
					"offset":    strconv.FormatInt(offset, 10),
					"overwrite": "1",
				},
				BodyBase64: base64.StdEncoding.EncodeToString(buf[:nr]),
			})
			if err != nil {
				return err
			}
			if !resp.OK {
				return fmt.Errorf("%s", resp.Error)
			}
			offset += int64(nr)
		}
		if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
			break
		}
		if rErr != nil {
			return rErr
		}
	}
	if !wroteAny {
		resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
			Service: "drive",
			Method:  "upload_chunk",
			Params: map[string]string{
				"path":      activeRel,
				"offset":    "0",
				"overwrite": "1",
			},
		})
		if err != nil {
			return err
		}
		if !resp.OK {
			return fmt.Errorf("%s", resp.Error)
		}
	}
	return nil
}

func (s *Server) openCrossDriveFS(mount *storage.DriveMountRecord) (crossDriveFS, error) {
	if mount == nil {
		return nil, fmt.Errorf("驱动器不存在")
	}
	if mount.Kind == "node" {
		inst, err := s.store.GetDriveInstance(mount.NodeID)
		if err != nil || inst == nil || !inst.Enabled {
			return nil, fmt.Errorf("机器「%s」尚未启用网盘", mount.MountName)
		}
		return &nodeCrossDriveFS{srv: s, nodeID: mount.NodeID}, nil
	}
	if !mount.Enabled {
		return nil, fmt.Errorf("外部网盘「%s」当前已停用", mount.MountName)
	}
	prov, err := s.openCloudMountProvider(mount)
	if err != nil {
		return nil, err
	}
	return &cloudCrossDriveFS{prov: prov}, nil
}

// ---- Cross-drive Transfer Job Manager ----

type driveTransferItemReq struct {
	MountID string `json:"mount_id"`
	Path    string `json:"path"`
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
}

type driveTransferJob struct {
	mu          sync.Mutex
	ID          string    `json:"id"`
	Status      string    `json:"status"` // running | done | error
	DestMountID string    `json:"dest_mount_id"`
	DestName    string    `json:"dest_name"`
	DestDir     string    `json:"dest_dir"`
	TotalFiles  int       `json:"total_files"`
	DoneFiles   int       `json:"done_files"`
	BytesDone   int64     `json:"bytes_done"`
	CurrentItem string    `json:"current_item"`
	Errors      []string  `json:"errors,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	FinishedAt  time.Time `json:"finished_at,omitempty"`
}

func (j *driveTransferJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	errs := append([]string(nil), j.Errors...)
	return map[string]any{
		"id":            j.ID,
		"status":        j.Status,
		"dest_mount_id": j.DestMountID,
		"dest_name":     j.DestName,
		"dest_dir":      j.DestDir,
		"total_files":   j.TotalFiles,
		"done_files":    j.DoneFiles,
		"bytes_done":    j.BytesDone,
		"current_item":  j.CurrentItem,
		"errors":        errs,
		"created_at":    j.CreatedAt,
		"finished_at":   j.FinishedAt,
	}
}

func pickUniqueTransferName(baseName string, existing map[string]bool) string {
	if !existing[baseName] {
		existing[baseName] = true
		return baseName
	}
	ext := path.Ext(baseName)
	stem := strings.TrimSuffix(baseName, ext)
	if stem == "" {
		stem = baseName
		ext = ""
	}
	for i := 1; i <= 999; i++ {
		cand := fmt.Sprintf("%s (%d)%s", stem, i, ext)
		if !existing[cand] {
			existing[cand] = true
			return cand
		}
	}
	cand := fmt.Sprintf("%s_%d%s", stem, time.Now().Unix(), ext)
	existing[cand] = true
	return cand
}

func ensureCrossParentDirs(ctx context.Context, fs crossDriveFS, fullRel string) {
	dir := path.Dir(fullRel)
	if dir == "." || dir == "/" || dir == "" {
		return
	}
	parts := strings.Split(dir, "/")
	acc := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		if acc == "" {
			acc = p
		} else {
			acc += "/" + p
		}
		_ = fs.Mkdir(ctx, acc)
	}
}

func copyCrossEntryRecursive(
	ctx context.Context,
	srcFS crossDriveFS,
	dstFS crossDriveFS,
	srcRel string,
	dstRel string,
	isDir bool,
	depth int,
	job *driveTransferJob,
) error {
	if depth > crossDriveMaxDepth {
		return fmt.Errorf("目录层级超过上限 (%d)", crossDriveMaxDepth)
	}
	job.mu.Lock()
	overLimit := job.DoneFiles >= crossDriveMaxItems
	job.mu.Unlock()
	if overLimit {
		return fmt.Errorf("单次跨盘传输文件数超过上限 (%d)", crossDriveMaxItems)
	}

	if !isDir {
		job.mu.Lock()
		job.CurrentItem = path.Base(dstRel)
		job.mu.Unlock()
		rc, sz, err := srcFS.OpenRead(ctx, srcRel)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		if sz > crossDriveMaxFileBytes {
			return fmt.Errorf("单文件超过跨盘传输上限 (%s)", formatCloudSize(crossDriveMaxFileBytes))
		}
		ensureCrossParentDirs(ctx, dstFS, dstRel)
		if err := dstFS.WriteFile(ctx, dstRel, io.LimitReader(rc, crossDriveMaxFileBytes), sz); err != nil {
			return err
		}
		job.mu.Lock()
		job.DoneFiles++
		if sz > 0 {
			job.BytesDone += sz
		}
		job.mu.Unlock()
		return nil
	}

	// Directory: create destination directory and copy children recursively
	job.mu.Lock()
	job.CurrentItem = path.Base(dstRel) + "/"
	job.mu.Unlock()
	if err := dstFS.Mkdir(ctx, dstRel); err != nil {
		return err
	}
	children, err := srcFS.List(ctx, srcRel)
	if err != nil {
		return err
	}
	job.mu.Lock()
	job.TotalFiles += len(children)
	job.mu.Unlock()
	for _, ch := range children {
		childSrc := strings.TrimPrefix(strings.ReplaceAll(ch.Path, "\\", "/"), "/")
		if childSrc == "" {
			if srcRel != "" {
				childSrc = srcRel + "/" + ch.Name
			} else {
				childSrc = ch.Name
			}
		}
		childDst := dstRel + "/" + ch.Name
		if err := copyCrossEntryRecursive(ctx, srcFS, dstFS, childSrc, childDst, ch.IsDir, depth+1, job); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) resolveDriveMountAny(key string) *storage.DriveMountRecord {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	if m, err := s.store.GetDriveMountByID(key); err == nil && m != nil {
		return m
	}
	if m, err := s.store.GetDriveMountByNodeID(key); err == nil && m != nil {
		return m
	}
	if m, err := s.store.GetDriveMountByName(key); err == nil && m != nil {
		return m
	}
	return nil
}

func (s *Server) handleDriveTransfer(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing job id"})
			return
		}
		s.transferMu.Lock()
		job := s.transferJobs[id]
		s.transferMu.Unlock()
		if job == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "transfer job not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": job.snapshot()})

	case http.MethodPost:
		var req struct {
			Items       []driveTransferItemReq `json:"items"`
			DestMountID string                 `json:"dest_mount_id"`
			DestDir     string                 `json:"dest_dir"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		if len(req.Items) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "没有需要传输的文件或文件夹"})
			return
		}
		dstMount := s.resolveDriveMountAny(req.DestMountID)
		if dstMount == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "目标驱动器不存在"})
			return
		}
		dstRelDir, ok := cleanCloudFMPath(req.DestDir)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "目标目录路径非法"})
			return
		}
		dstFS, err := s.openCrossDriveFS(dstMount)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}

		jobID := "xfr_" + randomCloudTaskID()[4:]
		now := time.Now()
		job := &driveTransferJob{
			ID:          jobID,
			Status:      "running",
			DestMountID: dstMount.ID,
			DestName:    dstMount.MountName,
			DestDir:     "/" + dstRelDir,
			TotalFiles:  len(req.Items),
			CreatedAt:   now,
		}
		if dstRelDir == "" {
			job.DestDir = "/"
		}

		s.transferMu.Lock()
		if s.transferJobs == nil {
			s.transferJobs = make(map[string]*driveTransferJob)
		}
		// Prune old completed jobs (> 1h)
		for k, j := range s.transferJobs {
			j.mu.Lock()
			stale := j.Status != "running" && now.Sub(j.FinishedAt) > time.Hour
			j.mu.Unlock()
			if stale {
				delete(s.transferJobs, k)
			}
		}
		s.transferJobs[jobID] = job
		s.transferMu.Unlock()

		itemsCopy := append([]driveTransferItemReq(nil), req.Items...)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()

			// List destination directory once to safely avoid clobbering existing names
			existingNames := make(map[string]bool)
			if entries, lErr := dstFS.List(ctx, dstRelDir); lErr == nil {
				for _, e := range entries {
					existingNames[e.Name] = true
				}
			}

			srcFSMap := make(map[string]crossDriveFS)
			var errs []string
			for _, it := range itemsCopy {
				srcRel, srcOK := cleanCloudFMPath(it.Path)
				if !srcOK || srcRel == "" {
					errs = append(errs, fmt.Sprintf("%s: 源路径非法", it.Path))
					continue
				}
				srcMount := s.resolveDriveMountAny(it.MountID)
				if srcMount == nil {
					errs = append(errs, fmt.Sprintf("%s: 源驱动器不存在", it.Name))
					continue
				}
				srcFS, has := srcFSMap[srcMount.ID]
				if !has {
					var oErr error
					srcFS, oErr = s.openCrossDriveFS(srcMount)
					if oErr != nil {
						errs = append(errs, fmt.Sprintf("%s: %s", it.Name, oErr.Error()))
						continue
					}
					srcFSMap[srcMount.ID] = srcFS
				}

				baseName := strings.TrimSpace(it.Name)
				if !validCloudLeafName(baseName) {
					baseName = path.Base(srcRel)
				}
				// Prevent copying a directory into itself on the same drive
				if srcMount.ID == dstMount.ID && it.IsDir {
					if dstRelDir == srcRel || strings.HasPrefix(dstRelDir, srcRel+"/") {
						errs = append(errs, fmt.Sprintf("%s: 不能复制到自身或子目录中", baseName))
						continue
					}
				}
				targetName := pickUniqueTransferName(baseName, existingNames)
				dstRel := targetName
				if dstRelDir != "" {
					dstRel = dstRelDir + "/" + targetName
				}

				// Fast local shortcut: same-machine copy via Agent native disk Copy RPC (zero network relay!)
				if srcMount.Kind == "node" && dstMount.Kind == "node" && srcMount.NodeID == dstMount.NodeID {
					job.mu.Lock()
					job.CurrentItem = targetName
					job.mu.Unlock()
					if dstRelDir != "" {
						_ = dstFS.Mkdir(ctx, dstRelDir)
					}
					cResp, cErr := s.hub.SendRPC(ctx, dstMount.NodeID, protocol.RPCRequestPayload{
						Service: "drive",
						Method:  "copy",
						Params:  map[string]string{"src": srcRel, "dst": dstRel},
					})
					if cErr != nil {
						errs = append(errs, fmt.Sprintf("%s: %s", baseName, cErr.Error()))
					} else if !cResp.OK {
						errs = append(errs, fmt.Sprintf("%s: %s", baseName, cResp.Error))
					} else {
						job.mu.Lock()
						job.DoneFiles++
						job.mu.Unlock()
					}
					continue
				}

				if err := copyCrossEntryRecursive(ctx, srcFS, dstFS, srcRel, dstRel, it.IsDir, 0, job); err != nil {
					errs = append(errs, fmt.Sprintf("%s: %s", baseName, err.Error()))
				}
			}

			if dstMount.Kind != "node" {
				s.invalidateCloudMountQuota(dstMount.ID)
			}
			job.mu.Lock()
			job.Errors = errs
			job.CurrentItem = ""
			job.FinishedAt = time.Now()
			if len(errs) > 0 && job.DoneFiles == 0 {
				job.Status = "error"
			} else {
				job.Status = "done"
			}
			job.mu.Unlock()
		}()

		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job_id": jobID, "job": job.snapshot()})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
