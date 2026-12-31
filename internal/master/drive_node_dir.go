package master

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// nodeDirCloudProvider bridges an additional local disk/directory on any Agent node
// (kind = "node_dir") into OmniPulse's unified CloudProvider interface so it seamlessly
// supports the embedded file manager, HTTP Range streaming, per-drive WebDAV,
// server-side native copy/move, quota display, and cross-drive transfers.
type nodeDirCloudProvider struct {
	srv     *Server
	nodeID  string
	rootDir string
}

var (
	_ drive.CloudProvider           = (*nodeDirCloudProvider)(nil)
	_ drive.RangeCloudProvider      = (*nodeDirCloudProvider)(nil)
	_ drive.NativeCopyCloudProvider = (*nodeDirCloudProvider)(nil)
)

func (p *nodeDirCloudProvider) sendDriveRPC(ctx context.Context, method string, params map[string]string, body []byte) (protocol.RPCResponsePayload, error) {
	if p.srv == nil || p.srv.hub == nil {
		return protocol.RPCResponsePayload{}, fmt.Errorf("中枢 RPC 通道未就绪")
	}
	merged := make(map[string]string, len(params)+1)
	for k, v := range params {
		merged[k] = v
	}
	merged["root_dir"] = p.rootDir

	req := protocol.RPCRequestPayload{
		Service: "drive",
		Method:  method,
		Params:  merged,
	}
	if len(body) > 0 {
		req.BodyBase64 = base64.StdEncoding.EncodeToString(body)
	}
	resp, err := p.srv.hub.SendRPC(ctx, p.nodeID, req)
	if err != nil {
		return resp, fmt.Errorf("目标节点离线或隧道超时: %w", err)
	}
	if !resp.OK {
		msg := strings.TrimSpace(resp.Error)
		if strings.Contains(msg, "unknown drive rpc method: stats") {
			return resp, fmt.Errorf("目标节点 Agent 版本较旧，请先在「节点与探针」升级该节点后再挂载附加硬盘")
		}
		if msg == "" {
			msg = "节点目录操作失败"
		}
		return resp, fmt.Errorf("%s", msg)
	}
	return resp, nil
}

func (p *nodeDirCloudProvider) cleanRel(rel string) (string, error) {
	clean, ok := cleanCloudFMPath(rel)
	if !ok {
		return "", fmt.Errorf("无效的路径")
	}
	return clean, nil
}

func (p *nodeDirCloudProvider) List(ctx context.Context, relPath string) ([]drive.CloudEntry, error) {
	rel, err := p.cleanRel(relPath)
	if err != nil {
		return nil, err
	}
	resp, err := p.sendDriveRPC(ctx, "list", map[string]string{"path": rel}, nil)
	if err != nil {
		return nil, err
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
		out = append(out, drive.CloudEntry{
			Name:    e.Name,
			Path:    strings.TrimPrefix(strings.ReplaceAll(e.RelPath, "\\", "/"), "/"),
			IsDir:   e.IsDir,
			Size:    e.Size,
			ModTime: e.ModTime,
		})
	}
	return out, nil
}

func (p *nodeDirCloudProvider) Download(ctx context.Context, relPath string) (io.ReadCloser, string, int64, error) {
	res, err := p.DownloadRange(ctx, relPath, "")
	if err != nil {
		return nil, "", -1, err
	}
	return res.Body, res.ContentType, res.Size, nil
}

func (p *nodeDirCloudProvider) DownloadRange(ctx context.Context, relPath string, rangeHeader string) (*drive.CloudDownloadResult, error) {
	rel, err := p.cleanRel(relPath)
	if err != nil || rel == "" {
		return nil, fmt.Errorf("无效的文件路径")
	}
	const chunkSize int64 = 1 << 20
	rangeHdr := strings.TrimSpace(rangeHeader)

	var probeOff int64 = 0
	var probeLen int64 = chunkSize
	if strings.HasPrefix(rangeHdr, "bytes=") {
		spec := strings.TrimSpace(strings.SplitN(strings.TrimPrefix(rangeHdr, "bytes="), ",", 2)[0])
		if dash := strings.IndexByte(spec, '-'); dash >= 0 {
			left := strings.TrimSpace(spec[:dash])
			right := strings.TrimSpace(spec[dash+1:])
			if left == "" {
				probeOff = 0
				probeLen = 1
			} else if sOff, err := strconv.ParseInt(left, 10, 64); err == nil && sOff >= 0 {
				probeOff = sOff
				if right != "" {
					if eOff, eErr := strconv.ParseInt(right, 10, 64); eErr == nil && eOff >= sOff {
						if want := eOff - sOff + 1; want < probeLen {
							probeLen = want
						}
					}
				}
			}
		}
	}

	fetchChunk := func(off, length int64) ([]byte, int64, error) {
		resp, err := p.sendDriveRPC(ctx, "download_chunk", map[string]string{
			"path":   rel,
			"offset": strconv.FormatInt(off, 10),
			"length": strconv.FormatInt(length, 10),
		}, nil)
		if err != nil {
			return nil, 0, err
		}
		data, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			return nil, 0, err
		}
		totalSize, _ := strconv.ParseInt(resp.Meta["total_size"], 10, 64)
		return data, totalSize, nil
	}

	firstData, totalSize, err := fetchChunk(probeOff, probeLen)
	if err != nil {
		return nil, err
	}

	start, end, isPartial, valid := parseSingleByteRange(rangeHdr, totalSize)
	if !valid {
		return &drive.CloudDownloadResult{
			Body:         io.NopCloser(bytes.NewReader(nil)),
			StatusCode:   http.StatusRequestedRangeNotSatisfiable,
			ContentRange: fmt.Sprintf("bytes */%d", totalSize),
			AcceptRanges: "bytes",
		}, nil
	}

	ct := guessDriveMediaMIME(rel, firstData)
	if totalSize == 0 {
		return &drive.CloudDownloadResult{
			Body:         io.NopCloser(bytes.NewReader(nil)),
			ContentType:  ct,
			Size:         0,
			StatusCode:   http.StatusOK,
			AcceptRanges: "bytes",
		}, nil
	}

	respLen := end - start + 1
	statusCode := http.StatusOK
	contentRange := ""
	if isPartial {
		statusCode = http.StatusPartialContent
		contentRange = fmt.Sprintf("bytes %d-%d/%d", start, end, totalSize)
	}

	// Fast path: entire requested range already fits in the first probe chunk
	if start == probeOff && int64(len(firstData)) >= respLen {
		return &drive.CloudDownloadResult{
			Body:         io.NopCloser(bytes.NewReader(firstData[:respLen])),
			ContentType:  ct,
			Size:         respLen,
			StatusCode:   statusCode,
			ContentRange: contentRange,
			AcceptRanges: "bytes",
		}, nil
	}

	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		offset := start
		if start == probeOff && len(firstData) > 0 {
			toWrite := int64(len(firstData))
			if toWrite > respLen {
				toWrite = respLen
			}
			if _, wErr := pw.Write(firstData[:toWrite]); wErr != nil {
				return
			}
			offset += toWrite
		}
		for offset <= end {
			if ctx.Err() != nil {
				_ = pw.CloseWithError(ctx.Err())
				return
			}
			want := end - offset + 1
			if want > chunkSize {
				want = chunkSize
			}
			chunk, _, cErr := fetchChunk(offset, want)
			if cErr != nil {
				_ = pw.CloseWithError(cErr)
				return
			}
			if len(chunk) == 0 {
				break
			}
			if int64(len(chunk)) > want {
				chunk = chunk[:want]
			}
			if _, wErr := pw.Write(chunk); wErr != nil {
				return
			}
			offset += int64(len(chunk))
		}
	}()

	return &drive.CloudDownloadResult{
		Body:         pr,
		ContentType:  ct,
		Size:         respLen,
		StatusCode:   statusCode,
		ContentRange: contentRange,
		AcceptRanges: "bytes",
	}, nil
}

func (p *nodeDirCloudProvider) hardDeleteStage(stageRel string) {
	if stageRel == "" {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, _ = p.sendDriveRPC(cleanCtx, "delete", map[string]string{"path": stageRel, "hard": "1"}, nil)
}

func (p *nodeDirCloudProvider) Upload(ctx context.Context, relPath string, body io.Reader, size int64) error {
	rel, err := p.cleanRel(relPath)
	if err != nil || rel == "" {
		return fmt.Errorf("无效的目标文件路径")
	}
	const chunkSize = 512 * 1024
	buf := make([]byte, chunkSize)
	var offset int64
	stageRel := ".op-xfr-" + randomCloudTaskID()[4:] + ".part"
	wroteAny := false
	committed := false
	defer func() {
		if wroteAny && !committed {
			p.hardDeleteStage(stageRel)
		}
	}()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		nr, rErr := io.ReadFull(body, buf)
		if nr > 0 {
			wroteAny = true
			if _, err := p.sendDriveRPC(ctx, "upload_chunk", map[string]string{
				"path":      stageRel,
				"offset":    strconv.FormatInt(offset, 10),
				"overwrite": "1",
			}, buf[:nr]); err != nil {
				return err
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
		if _, err := p.sendDriveRPC(ctx, "upload_chunk", map[string]string{
			"path":      stageRel,
			"offset":    "0",
			"overwrite": "1",
		}, nil); err != nil {
			return err
		}
	}
	if _, err := p.sendDriveRPC(ctx, "rename", map[string]string{
		"src": stageRel,
		"dst": rel,
	}, nil); err != nil {
		return err
	}
	committed = true
	return nil
}

func (p *nodeDirCloudProvider) Mkdir(ctx context.Context, relPath string) error {
	rel, err := p.cleanRel(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return nil
	}
	_, err = p.sendDriveRPC(ctx, "mkdir", map[string]string{"path": rel}, nil)
	return err
}

func (p *nodeDirCloudProvider) Delete(ctx context.Context, relPath string) error {
	rel, err := p.cleanRel(relPath)
	if err != nil || rel == "" {
		return fmt.Errorf("不能删除根目录")
	}
	_, err = p.sendDriveRPC(ctx, "delete", map[string]string{"path": rel, "hard": "1"}, nil)
	return err
}

func (p *nodeDirCloudProvider) Rename(ctx context.Context, oldRel, newRel string) error {
	src, err1 := p.cleanRel(oldRel)
	dst, err2 := p.cleanRel(newRel)
	if err1 != nil || err2 != nil || src == "" || dst == "" {
		return fmt.Errorf("源路径或目标路径无效")
	}
	_, err := p.sendDriveRPC(ctx, "rename", map[string]string{"src": src, "dst": dst}, nil)
	return err
}

func (p *nodeDirCloudProvider) CopyFile(ctx context.Context, srcRel, dstRel string) error {
	src, err1 := p.cleanRel(srcRel)
	dst, err2 := p.cleanRel(dstRel)
	if err1 != nil || err2 != nil || src == "" || dst == "" {
		return fmt.Errorf("源路径或目标路径无效")
	}
	_, err := p.sendDriveRPC(ctx, "copy", map[string]string{"src": src, "dst": dst}, nil)
	return err
}

func (p *nodeDirCloudProvider) quotaWithRefresh(ctx context.Context, refresh bool) (drive.CloudQuota, error) {
	var params map[string]string
	if refresh {
		params = map[string]string{"refresh": "1"}
	}
	resp, err := p.sendDriveRPC(ctx, "stats", params, nil)
	if err != nil {
		return drive.CloudQuota{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return drive.CloudQuota{}, err
	}
	var payload struct {
		Stats drive.DiskStats `json:"stats"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return drive.CloudQuota{}, err
	}
	return drive.CloudQuota{
		Used:         payload.Stats.DiskUsed,
		Total:        payload.Stats.DiskTotal,
		DriveUsed:    payload.Stats.RootSize,
		HasDriveUsed: payload.Stats.HasRootSize,
	}, nil
}

func (p *nodeDirCloudProvider) Quota(ctx context.Context) (drive.CloudQuota, error) {
	return p.quotaWithRefresh(ctx, false)
}

func (p *nodeDirCloudProvider) QuotaFresh(ctx context.Context) (drive.CloudQuota, error) {
	return p.quotaWithRefresh(ctx, true)
}

// validateDriveMountConfig validates and normalizes config for any non-primary drive mount
// (including "node_dir" and external cloud providers), returning a display origin endpoint.
func (s *Server) validateDriveMountConfig(kind string, cfg *drive.CloudMountConfig) (string, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "node_dir" {
		nodeID := strings.TrimSpace(cfg.NodeID)
		if nodeID == "" {
			return "", fmt.Errorf("请选择要挂载硬盘的服务器节点")
		}
		cleanDir, err := drive.ValidateNodeDirPath(cfg.RootPath)
		if err != nil {
			return "", err
		}
		nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
		if err != nil {
			return "", err
		}
		var target *storageNodeRef
		for _, n := range nodes {
			if n.ID == nodeID {
				if n.NodeType == "proxy" {
					return "", fmt.Errorf("代理节点不支持挂载本地硬盘目录")
				}
				alias := strings.TrimSpace(n.Alias)
				if alias == "" {
					alias = n.ID
				}
				target = &storageNodeRef{id: n.ID, alias: alias}
				break
			}
		}
		if target == nil {
			return "", fmt.Errorf("目标服务器节点 %q 不存在", nodeID)
		}
		cfg.NodeID = nodeID
		cfg.RootPath = cleanDir
		return fmt.Sprintf("%s:%s", target.alias, cleanDir), nil
	}

	if _, err := drive.NewCloudProvider(k, *cfg); err != nil {
		return "", err
	}
	ep := cfg.URL
	if ep == "" {
		ep = cfg.Endpoint
	}
	if ep == "" && cfg.Bucket != "" {
		ep = cfg.Bucket
	}
	if ep == "" {
		ep = cfg.ClientID
	}
	return ep, nil
}

type storageNodeRef struct {
	id    string
	alias string
}
