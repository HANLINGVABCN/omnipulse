package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"sort"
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
	Delete(ctx context.Context, relPath string) error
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
	err := c.prov.Upload(ctx, relPath, r, size)
	if err != nil || ctx.Err() != nil {
		// Best-effort cleanup of any partially uploaded object (e.g. WebDAV PUT)
		cleanCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		_ = c.prov.Delete(cleanCtx, relPath)
		cancel()
		if err != nil {
			return err
		}
		return ctx.Err()
	}
	return nil
}

func (c *cloudCrossDriveFS) Delete(ctx context.Context, relPath string) error {
	return c.prov.Delete(ctx, relPath)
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

func (n *nodeCrossDriveFS) Delete(ctx context.Context, relPath string) error {
	resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "delete",
		Params:  map[string]string{"path": relPath},
	})
	if err != nil {
		return err
	}
	if !resp.OK {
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
			if ctx.Err() != nil {
				_ = pw.CloseWithError(ctx.Err())
				return
			}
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

func (n *nodeCrossDriveFS) hardDeleteStage(stageRel string) {
	if stageRel == "" {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, _ = n.srv.hub.SendRPC(cleanCtx, n.nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "delete",
		Params:  map[string]string{"path": stageRel, "hard": "1"},
	})
}

func (n *nodeCrossDriveFS) WriteFile(ctx context.Context, relPath string, r io.Reader, size int64) error {
	const chunkSize = 512 * 1024
	buf := make([]byte, chunkSize)
	var offset int64
	// Stage all in-flight bytes into a hidden root temp file (.op-xfr-*.part) so
	// incomplete / paused / canceled transfers NEVER appear in the target folder.
	stageRel := ".op-xfr-" + randomCloudTaskID()[4:] + ".part"
	wroteAny := false
	committed := false
	defer func() {
		if wroteAny && !committed {
			n.hardDeleteStage(stageRel)
		}
	}()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		nr, rErr := io.ReadFull(r, buf)
		if nr > 0 {
			wroteAny = true
			resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
				Service: "drive",
				Method:  "upload_chunk",
				Params: map[string]string{
					"path":      stageRel,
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
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !wroteAny {
		wroteAny = true
		resp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
			Service: "drive",
			Method:  "upload_chunk",
			Params: map[string]string{
				"path":      stageRel,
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
	// Atomically promote completed temp file to final destination path (also creates parent dirs).
	mvResp, err := n.srv.hub.SendRPC(ctx, n.nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "rename",
		Params: map[string]string{
			"src": stageRel,
			"dst": relPath,
		},
	})
	if err != nil {
		return err
	}
	if !mvResp.OK {
		return fmt.Errorf("%s", mvResp.Error)
	}
	committed = true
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

// ---- Independent Cross-drive Transfer Job Manager ----

type driveTransferItemReq struct {
	MountID string `json:"mount_id"`
	Path    string `json:"path"`
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size,omitempty"`
}

type driveTransferFileItem struct {
	ID           string `json:"id"`
	SrcMountID   string `json:"src_mount_id"`
	SrcMountName string `json:"src_mount_name"`
	SrcPath      string `json:"src_path"`
	DstPath      string `json:"dst_path"`
	Name         string `json:"name"`
	IsDir        bool   `json:"is_dir"`
	Size         int64  `json:"size"`
	Done         int64  `json:"done"`
	Status       string `json:"status"` // queued | running | paused | done | error | canceled
	Error        string `json:"error,omitempty"`
}

type driveTransferSpeedSample struct {
	T   float64 `json:"t"`
	Bps float64 `json:"bps"`
}

type driveTransferJob struct {
	mu          sync.Mutex
	pauseCond   *sync.Cond
	cancelFn    context.CancelFunc
	paused      bool
	canceled    bool

	ID              string                     `json:"id"`
	Mode            string                     `json:"mode"` // copy | move
	Status          string                     `json:"status"` // running | paused | done | error | canceled
	SourceSummary   string                     `json:"source_summary"`
	DestMountID     string                     `json:"dest_mount_id"`
	DestName        string                     `json:"dest_name"`
	DestDir         string                     `json:"dest_dir"`
	TotalFiles      int                        `json:"total_files"`
	DoneFiles       int                        `json:"done_files"`
	FailedFiles     int                        `json:"failed_files"`
	BytesTotal      int64                      `json:"bytes_total"`
	BytesDone       int64                      `json:"bytes_done"`
	CurrentItem     string                     `json:"current_item"`
	CurrentFileSize int64                      `json:"current_file_size"`
	CurrentFileDone int64                      `json:"current_file_done"`
	CurrentBps      float64                    `json:"current_bps"`
	MaxBps          float64                    `json:"max_bps"`
	Samples         []driveTransferSpeedSample `json:"samples"`
	Files           []*driveTransferFileItem   `json:"files"`
	Errors          []string                   `json:"errors,omitempty"`
	CreatedAt       time.Time                  `json:"created_at"`
	FinishedAt      time.Time                  `json:"finished_at,omitempty"`

	// Internal metering & retry state
	origItems      []driveTransferItemReq
	activeMs       float64
	lastResumeAt   time.Time
	lastSpeedT     time.Time
	lastSpeedBytes int64
}

func newDriveTransferJob(id, mode, destMountID, destName, destDir string, items []driveTransferItemReq) *driveTransferJob {
	now := time.Now()
	if mode != "move" {
		mode = "copy"
	}
	j := &driveTransferJob{
		ID:             id,
		Mode:           mode,
		Status:         "running",
		DestMountID:    destMountID,
		DestName:       destName,
		DestDir:        destDir,
		TotalFiles:     len(items),
		CreatedAt:      now,
		lastResumeAt:   now,
		lastSpeedT:     now,
		origItems:      append([]driveTransferItemReq(nil), items...),
		Samples:        make([]driveTransferSpeedSample, 0, 32),
		Files:          make([]*driveTransferFileItem, 0, len(items)),
	}
	j.pauseCond = sync.NewCond(&j.mu)
	return j
}

func (j *driveTransferJob) activeElapsedSecLocked() float64 {
	ms := j.activeMs
	if j.Status == "running" && !j.lastResumeAt.IsZero() {
		ms += float64(time.Since(j.lastResumeAt).Milliseconds())
	}
	if ms < 0 {
		ms = 0
	}
	return ms / 1000.0
}

func (j *driveTransferJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	errs := append([]string(nil), j.Errors...)
	samples := make([]driveTransferSpeedSample, len(j.Samples))
	copy(samples, j.Samples)
	files := make([]driveTransferFileItem, len(j.Files))
	for i, f := range j.Files {
		if f != nil {
			files[i] = *f
		}
	}
	elapsed := j.activeElapsedSecLocked()
	avgBps := 0.0
	if elapsed > 0.05 && j.BytesDone > 0 {
		avgBps = float64(j.BytesDone) / elapsed
	}
	curBps := j.CurrentBps
	if j.Status != "running" {
		curBps = 0
	} else if !j.lastSpeedT.IsZero() && time.Since(j.lastSpeedT) > 2500*time.Millisecond {
		curBps = 0
	}
	etaSec := 0.0
	if j.Status == "running" && j.BytesTotal > j.BytesDone {
		rate := curBps
		if rate <= 0 {
			rate = avgBps
		}
		if rate > 0 {
			etaSec = float64(j.BytesTotal-j.BytesDone) / rate
		}
	}
	return map[string]any{
		"id":                j.ID,
		"mode":              j.Mode,
		"status":            j.Status,
		"source_summary":    j.SourceSummary,
		"dest_mount_id":     j.DestMountID,
		"dest_name":         j.DestName,
		"dest_dir":          j.DestDir,
		"total_files":       j.TotalFiles,
		"done_files":        j.DoneFiles,
		"failed_files":      j.FailedFiles,
		"bytes_total":       j.BytesTotal,
		"bytes_done":        j.BytesDone,
		"current_item":      j.CurrentItem,
		"current_file_size": j.CurrentFileSize,
		"current_file_done": j.CurrentFileDone,
		"current_bps":       curBps,
		"avg_bps":           avgBps,
		"max_bps":           j.MaxBps,
		"elapsed_sec":       elapsed,
		"eta_sec":           etaSec,
		"samples":           samples,
		"files":             files,
		"errors":            errs,
		"created_at":        j.CreatedAt,
		"finished_at":       j.FinishedAt,
	}
}

func (j *driveTransferJob) pause() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Status != "running" || j.canceled {
		return false
	}
	if !j.lastResumeAt.IsZero() {
		j.activeMs += float64(time.Since(j.lastResumeAt).Milliseconds())
		j.lastResumeAt = time.Time{}
	}
	j.paused = true
	j.Status = "paused"
	j.CurrentBps = 0
	for _, f := range j.Files {
		if f != nil && f.Status == "running" {
			f.Status = "paused"
		}
	}
	return true
}

func (j *driveTransferJob) resume() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Status != "paused" || j.canceled {
		return false
	}
	now := time.Now()
	j.paused = false
	j.Status = "running"
	j.lastResumeAt = now
	j.lastSpeedT = now
	j.lastSpeedBytes = j.BytesDone
	for _, f := range j.Files {
		if f != nil && f.Status == "paused" {
			f.Status = "running"
		}
	}
	j.pauseCond.Broadcast()
	return true
}

func (j *driveTransferJob) cancel() bool {
	j.mu.Lock()
	if j.Status != "running" && j.Status != "paused" {
		j.mu.Unlock()
		return false
	}
	if !j.lastResumeAt.IsZero() {
		j.activeMs += float64(time.Since(j.lastResumeAt).Milliseconds())
		j.lastResumeAt = time.Time{}
	}
	j.canceled = true
	j.paused = false
	j.Status = "canceled"
	j.CurrentBps = 0
	j.CurrentItem = ""
	j.FinishedAt = time.Now()
	for _, f := range j.Files {
		if f != nil && (f.Status == "queued" || f.Status == "running" || f.Status == "paused") {
			f.Status = "canceled"
		}
	}
	cancelFn := j.cancelFn
	j.pauseCond.Broadcast()
	j.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return true
}

func (j *driveTransferJob) waitIfPaused(ctx context.Context) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	for j.paused && !j.canceled && ctx.Err() == nil {
		j.pauseCond.Wait()
	}
	if j.canceled || ctx.Err() != nil {
		return context.Canceled
	}
	return nil
}

func (j *driveTransferJob) recordBytes(fi *driveTransferFileItem, delta int64, forceSample bool) {
	if delta <= 0 && !forceSample {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if delta > 0 {
		j.BytesDone += delta
		if fi != nil {
			fi.Done += delta
			if fi.Size < fi.Done {
				diff := fi.Done - fi.Size
				fi.Size = fi.Done
				j.BytesTotal += diff
			}
			j.CurrentFileDone = fi.Done
			j.CurrentFileSize = fi.Size
		}
		if j.BytesTotal < j.BytesDone {
			j.BytesTotal = j.BytesDone
		}
	}
	now := time.Now()
	if j.lastSpeedT.IsZero() {
		j.lastSpeedT = now
		j.lastSpeedBytes = j.BytesDone
		return
	}
	dt := now.Sub(j.lastSpeedT).Seconds()
	if dt >= 0.30 || (forceSample && dt >= 0.05) {
		bps := float64(j.BytesDone-j.lastSpeedBytes) / dt
		if bps < 0 {
			bps = 0
		}
		j.CurrentBps = bps
		if bps > j.MaxBps {
			j.MaxBps = bps
		}
		elapsed := j.activeElapsedSecLocked()
		j.Samples = append(j.Samples, driveTransferSpeedSample{T: elapsed, Bps: bps})
		if len(j.Samples) > 60 {
			j.Samples = j.Samples[len(j.Samples)-60:]
		}
		j.lastSpeedT = now
		j.lastSpeedBytes = j.BytesDone
	}
}

type transferProgressReader struct {
	ctx context.Context
	job *driveTransferJob
	fi  *driveTransferFileItem
	r   io.Reader
}

func (pr *transferProgressReader) Read(p []byte) (int, error) {
	if err := pr.job.waitIfPaused(pr.ctx); err != nil {
		return 0, err
	}
	const maxStep = 64 * 1024
	buf := p
	if len(buf) > maxStep {
		buf = p[:maxStep]
	}
	n, err := pr.r.Read(buf)
	if n > 0 {
		pr.job.recordBytes(pr.fi, int64(n), false)
	}
	if err == io.EOF {
		pr.job.recordBytes(pr.fi, 0, true)
	}
	return n, err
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

type plannedTransferUnit struct {
	srcMount   *storage.DriveMountRecord
	srcFS      crossDriveFS
	srcRel     string
	dstRel     string
	isDir      bool
	sameNode   bool
	rootDelete bool // delete this top-level source after successful move
	fileItem   *driveTransferFileItem
}

func (s *Server) expandTransferPlan(
	ctx context.Context,
	srcMount *storage.DriveMountRecord,
	srcFS crossDriveFS,
	dstMount *storage.DriveMountRecord,
	srcRel, dstRel, displayName string,
	isDir bool,
	knownSize int64,
	depth int,
	units *[]plannedTransferUnit,
	fileCount *int,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > crossDriveMaxDepth {
		return fmt.Errorf("目录层级超过上限 (%d)", crossDriveMaxDepth)
	}
	if *fileCount >= crossDriveMaxItems {
		return fmt.Errorf("单次跨盘传输文件数超过上限 (%d)", crossDriveMaxItems)
	}
	sameNode := srcMount.Kind == "node" && dstMount.Kind == "node" && srcMount.NodeID == dstMount.NodeID
	if !isDir || sameNode {
		sz := knownSize
		if sz < 0 {
			sz = 0
		}
		fi := &driveTransferFileItem{
			ID:           fmt.Sprintf("f_%d", len(*units)+1),
			SrcMountID:   srcMount.ID,
			SrcMountName: srcMount.MountName,
			SrcPath:      "/" + srcRel,
			DstPath:      "/" + dstRel,
			Name:         displayName,
			IsDir:        isDir,
			Size:         sz,
			Status:       "queued",
		}
		*units = append(*units, plannedTransferUnit{
			srcMount: srcMount,
			srcFS:    srcFS,
			srcRel:   srcRel,
			dstRel:   dstRel,
			isDir:    isDir,
			sameNode: sameNode,
			fileItem: fi,
		})
		*fileCount++
		return nil
	}

	// Directory across different drives: expand children first; only emit an explicit
	// Mkdir unit for empty folders so non-empty folders are never left behind empty
	// if a transfer is paused or canceled before any child finishes.
	children, err := srcFS.List(ctx, srcRel)
	if err != nil {
		return err
	}
	if len(children) == 0 {
		dirItem := &driveTransferFileItem{
			ID:           fmt.Sprintf("d_%d", len(*units)+1),
			SrcMountID:   srcMount.ID,
			SrcMountName: srcMount.MountName,
			SrcPath:      "/" + srcRel,
			DstPath:      "/" + dstRel,
			Name:         displayName + "/",
			IsDir:        true,
			Status:       "queued",
		}
		*units = append(*units, plannedTransferUnit{
			srcMount: srcMount,
			srcFS:    srcFS,
			srcRel:   srcRel,
			dstRel:   dstRel,
			isDir:    true,
			fileItem: dirItem,
		})
		return nil
	}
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
		if err := s.expandTransferPlan(ctx, srcMount, srcFS, dstMount, childSrc, childDst, ch.Name, ch.IsDir, ch.Size, depth+1, units, fileCount); err != nil {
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

func (s *Server) launchCrossDriveJob(dstMount *storage.DriveMountRecord, dstFS crossDriveFS, dstRelDir, mode string, items []driveTransferItemReq) *driveTransferJob {
	jobID := "xfr_" + randomCloudTaskID()[4:]
	destDirDisplay := "/" + dstRelDir
	if dstRelDir == "" {
		destDirDisplay = "/"
	}
	job := newDriveTransferJob(jobID, mode, dstMount.ID, dstMount.MountName, destDirDisplay, items)

	// Build readable source summary
	srcNames := make([]string, 0, 2)
	srcSeen := make(map[string]bool)
	for _, it := range items {
		m := s.resolveDriveMountAny(it.MountID)
		name := it.MountID
		if m != nil {
			name = m.MountName
		}
		if name != "" && !srcSeen[name] {
			srcSeen[name] = true
			srcNames = append(srcNames, name)
		}
	}
	if len(srcNames) == 1 {
		job.SourceSummary = srcNames[0]
	} else if len(srcNames) > 1 {
		job.SourceSummary = fmt.Sprintf("%s 等 %d 个盘", srcNames[0], len(srcNames))
	}

	now := time.Now()
	s.transferMu.Lock()
	if s.transferJobs == nil {
		s.transferJobs = make(map[string]*driveTransferJob)
	}
	// Prune old finished jobs (> 6h, keeping at least last 30 recent jobs)
	if len(s.transferJobs) > 30 {
		for k, j := range s.transferJobs {
			j.mu.Lock()
			stale := (j.Status != "running" && j.Status != "paused") && !j.FinishedAt.IsZero() && now.Sub(j.FinishedAt) > 6*time.Hour
			j.mu.Unlock()
			if stale {
				delete(s.transferJobs, k)
			}
		}
	}
	s.transferJobs[jobID] = job
	s.transferMu.Unlock()

	itemsCopy := append([]driveTransferItemReq(nil), items...)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	job.mu.Lock()
	job.cancelFn = cancel
	job.mu.Unlock()

	// Wake up any paused waiter immediately if context is canceled or times out.
	go func() {
		<-ctx.Done()
		job.mu.Lock()
		job.pauseCond.Broadcast()
		job.mu.Unlock()
	}()

	go func() {
		defer cancel()

		// 1. Pre-check destination names to avoid clobbering existing files/folders
		existingNames := make(map[string]bool)
		if entries, lErr := dstFS.List(ctx, dstRelDir); lErr == nil {
			for _, e := range entries {
				existingNames[e.Name] = true
			}
		}

		// 2. Plan & pre-scan every item so UI gets immediate file list + total bytes!
		srcFSMap := make(map[string]crossDriveFS)
		var units []plannedTransferUnit
		var errs []string
		fileCount := 0
		type moveRootCleanup struct {
			fs     crossDriveFS
			srcRel string
			label  string
			units  []*driveTransferFileItem
		}
		var moveCleanups []moveRootCleanup

		for _, it := range itemsCopy {
			if err := job.waitIfPaused(ctx); err != nil {
				break
			}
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
			if srcMount.ID == dstMount.ID && it.IsDir {
				if dstRelDir == srcRel || strings.HasPrefix(dstRelDir, srcRel+"/") {
					errs = append(errs, fmt.Sprintf("%s: 不能复制到自身或子目录中", baseName))
					continue
				}
			}

			// Lookup accurate file size when not supplied
			knownSize := it.Size
			if !it.IsDir && knownSize <= 0 {
				parentDir := path.Dir(srcRel)
				if parentDir == "." || parentDir == "/" {
					parentDir = ""
				}
				if entries, lErr := srcFS.List(ctx, parentDir); lErr == nil {
					leaf := path.Base(srcRel)
					for _, e := range entries {
						if e.Name == leaf {
							knownSize = e.Size
							break
						}
					}
				}
			}

			targetName := pickUniqueTransferName(baseName, existingNames)
			dstRel := targetName
			if dstRelDir != "" {
				dstRel = dstRelDir + "/" + targetName
			}

			startIdx := len(units)
			if err := s.expandTransferPlan(ctx, srcMount, srcFS, dstMount, srcRel, dstRel, targetName, it.IsDir, knownSize, 0, &units, &fileCount); err != nil {
				if errors.Is(err, context.Canceled) {
					break
				}
				errs = append(errs, fmt.Sprintf("%s: %s", baseName, err.Error()))
				continue
			}
			if job.Mode == "move" && len(units) > startIdx {
				sub := make([]*driveTransferFileItem, 0, len(units)-startIdx)
				for _, u := range units[startIdx:] {
					sub = append(sub, u.fileItem)
				}
				moveCleanups = append(moveCleanups, moveRootCleanup{
					fs:     srcFS,
					srcRel: srcRel,
					label:  baseName,
					units:  sub,
				})
			}
		}

		// Register planned manifest into job
		var totalBytes int64
		totalWorkFiles := 0
		manifest := make([]*driveTransferFileItem, 0, len(units))
		for _, u := range units {
			manifest = append(manifest, u.fileItem)
			if !u.isDir || u.sameNode {
				totalWorkFiles++
				totalBytes += u.fileItem.Size
			}
		}
		if totalWorkFiles == 0 && len(units) > 0 {
			totalWorkFiles = len(units)
		}
		job.mu.Lock()
		job.Files = manifest
		job.TotalFiles = totalWorkFiles
		job.BytesTotal = totalBytes
		job.mu.Unlock()

		// 3. Execute units with real-time progress, pause/resume & cancellation
		for _, u := range units {
			if err := job.waitIfPaused(ctx); err != nil {
				break
			}
			fi := u.fileItem
			job.mu.Lock()
			fi.Status = "running"
			job.CurrentItem = fi.Name
			job.CurrentFileSize = fi.Size
			job.CurrentFileDone = 0
			job.mu.Unlock()

			var uErr error
			if u.sameNode {
				if dstRelDir != "" {
					_ = dstFS.Mkdir(ctx, dstRelDir)
				}
				rpcMethod := "copy"
				if job.Mode == "move" {
					rpcMethod = "move"
				}
				cResp, cErr := s.hub.SendRPC(ctx, dstMount.NodeID, protocol.RPCRequestPayload{
					Service: "drive",
					Method:  rpcMethod,
					Params:  map[string]string{"src": u.srcRel, "dst": u.dstRel},
				})
				if cErr != nil {
					uErr = cErr
				} else if !cResp.OK {
					uErr = fmt.Errorf("%s", cResp.Error)
				} else {
					if fi.Size > 0 {
						job.recordBytes(fi, fi.Size, true)
					}
				}
			} else if u.isDir {
				uErr = dstFS.Mkdir(ctx, u.dstRel)
			} else {
				rc, sz, oErr := u.srcFS.OpenRead(ctx, u.srcRel)
				if oErr != nil {
					uErr = oErr
				} else {
					if sz > 0 && fi.Size != sz {
						job.mu.Lock()
						job.BytesTotal += (sz - fi.Size)
						fi.Size = sz
						job.CurrentFileSize = sz
						job.mu.Unlock()
					}
					if sz > crossDriveMaxFileBytes {
						_ = rc.Close()
						uErr = fmt.Errorf("单文件超过跨盘传输上限 (%s)", formatCloudSize(crossDriveMaxFileBytes))
					} else {
						if _, isNodeDst := dstFS.(*nodeCrossDriveFS); !isNodeDst {
							ensureCrossParentDirs(ctx, dstFS, u.dstRel)
						}
						pr := &transferProgressReader{
							ctx: ctx,
							job: job,
							fi:  fi,
							r:   io.LimitReader(rc, crossDriveMaxFileBytes),
						}
						wErr := dstFS.WriteFile(ctx, u.dstRel, pr, sz)
						_ = rc.Close()
						uErr = wErr
					}
				}
			}

			if uErr != nil {
				if errors.Is(uErr, context.Canceled) || ctx.Err() != nil {
					job.mu.Lock()
					if fi.Status != "done" {
						fi.Status = "canceled"
					}
					job.mu.Unlock()
					break
				}
				errs = append(errs, fmt.Sprintf("%s: %s", fi.Name, uErr.Error()))
				job.mu.Lock()
				fi.Status = "error"
				fi.Error = uErr.Error()
				job.FailedFiles++
				job.mu.Unlock()
				continue
			}

			job.mu.Lock()
			fi.Status = "done"
			if fi.Size > 0 && fi.Done < fi.Size {
				diff := fi.Size - fi.Done
				fi.Done = fi.Size
				job.BytesDone += diff
			}
			if !u.isDir || u.sameNode {
				job.DoneFiles++
			}
			job.mu.Unlock()
		}

		// 4. For cross-drive move mode (non-same-node), delete sources ONLY when every unit succeeded
		if job.Mode == "move" && ctx.Err() == nil {
			for _, mc := range moveCleanups {
				allOK := true
				sameNodeAlreadyMoved := false
				for _, fi := range mc.units {
					if fi.Status != "done" {
						allOK = false
						break
					}
				}
				// Check if it was handled by same-node native move RPC
				if len(mc.units) == 1 && mc.units[0].SrcMountID == dstMount.ID && dstMount.Kind == "node" {
					sameNodeAlreadyMoved = true
				}
				if allOK && !sameNodeAlreadyMoved {
					if dErr := mc.fs.Delete(ctx, mc.srcRel); dErr != nil {
						errs = append(errs, fmt.Sprintf("删除源文件 %s 失败: %s", mc.label, dErr.Error()))
					}
				}
			}
		}

		if dstMount.Kind != "node" {
			s.invalidateCloudMountQuota(dstMount.ID)
		}

		job.mu.Lock()
		if !job.lastResumeAt.IsZero() {
			job.activeMs += float64(time.Since(job.lastResumeAt).Milliseconds())
			job.lastResumeAt = time.Time{}
		}
		job.Errors = errs
		job.CurrentItem = ""
		job.CurrentBps = 0
		if job.FinishedAt.IsZero() {
			job.FinishedAt = time.Now()
		}
		if job.canceled {
			job.Status = "canceled"
		} else if len(errs) > 0 && job.DoneFiles == 0 {
			job.Status = "error"
		} else {
			job.Status = "done"
		}
		job.mu.Unlock()
	}()

	return job
}

func (s *Server) listAllTransferJobs() []map[string]any {
	s.transferMu.Lock()
	jobs := make([]*driveTransferJob, 0, len(s.transferJobs))
	for _, j := range s.transferJobs {
		if j != nil {
			jobs = append(jobs, j)
		}
	}
	s.transferMu.Unlock()

	sort.Slice(jobs, func(i, j int) bool {
		return jobs[i].CreatedAt.After(jobs[j].CreatedAt)
	})
	out := make([]map[string]any, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, j.snapshot())
	}
	return out
}

func (s *Server) handleDriveTransfer(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": s.listAllTransferJobs()})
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
			Mode        string                 `json:"mode"` // copy (default) | move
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

		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if mode != "move" {
			mode = "copy"
		}
		job := s.launchCrossDriveJob(dstMount, dstFS, dstRelDir, mode, req.Items)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job_id": job.ID, "job": job.snapshot()})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDriveTransferAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"` // pause | resume | cancel | delete | retry | clear_finished | pause_all | resume_all
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	act := strings.ToLower(strings.TrimSpace(req.Action))
	id := strings.TrimSpace(req.ID)

	switch act {
	case "clear_finished":
		s.transferMu.Lock()
		for k, j := range s.transferJobs {
			j.mu.Lock()
			removable := j.Status == "done" || j.Status == "canceled" || j.Status == "error"
			j.mu.Unlock()
			if removable {
				delete(s.transferJobs, k)
			}
		}
		s.transferMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": s.listAllTransferJobs()})
		return

	case "pause_all":
		s.transferMu.Lock()
		for _, j := range s.transferJobs {
			j.pause()
		}
		s.transferMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": s.listAllTransferJobs()})
		return

	case "resume_all":
		s.transferMu.Lock()
		for _, j := range s.transferJobs {
			j.resume()
		}
		s.transferMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": s.listAllTransferJobs()})
		return
	}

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

	switch act {
	case "pause":
		job.pause()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": job.snapshot()})
	case "resume":
		job.resume()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": job.snapshot()})
	case "cancel":
		job.cancel()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": job.snapshot()})
	case "delete":
		job.cancel()
		s.transferMu.Lock()
		delete(s.transferJobs, id)
		s.transferMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "jobs": s.listAllTransferJobs()})
	case "retry":
		job.mu.Lock()
		destMountID := job.DestMountID
		destDir := job.DestDir
		mode := job.Mode
		orig := append([]driveTransferItemReq(nil), job.origItems...)
		job.mu.Unlock()
		dstMount := s.resolveDriveMountAny(destMountID)
		if dstMount == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "目标驱动器不存在"})
			return
		}
		dstRelDir, ok := cleanCloudFMPath(destDir)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "目标目录路径非法"})
			return
		}
		dstFS, err := s.openCrossDriveFS(dstMount)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		newJob := s.launchCrossDriveJob(dstMount, dstFS, dstRelDir, mode, orig)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job_id": newJob.ID, "job": newJob.snapshot()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported action"})
	}
}
