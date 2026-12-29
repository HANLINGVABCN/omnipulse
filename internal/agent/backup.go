package agent

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	maxBackupRawBytes   = 512 * 1024 * 1024 // 512 MB uncompressed safety cap per node archive
	maxBackupChunkBytes = 1024 * 1024       // 1 MB per RPC read chunk
)

type agentBackupArchive struct {
	ID        string
	Path      string
	Size      int64
	FileCount int
	CreatedAt time.Time
}

var (
	agentBackupMu       sync.Mutex
	agentBackupArchives = make(map[string]*agentBackupArchive)
)

func (a *Agent) handleBackupRPC(req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	okJSON := func(v any) protocol.RPCResponsePayload {
		raw, _ := json.Marshal(v)
		resp.OK = true
		resp.BodyBase64 = base64.StdEncoding.EncodeToString(raw)
		return resp
	}

	pruneStaleBackupArchives()

	switch req.Method {
	case "create_archive":
		var paths []string
		if err := json.Unmarshal([]byte(req.Params["paths_json"]), &paths); err != nil || len(paths) == 0 {
			resp.Error = "请提供至少一个有效的绝对备份路径"
			return resp
		}
		arch, err := createPathsTarGz(paths)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		agentBackupMu.Lock()
		agentBackupArchives[arch.ID] = arch
		agentBackupMu.Unlock()
		return okJSON(map[string]any{
			"archive_id": arch.ID,
			"size_bytes": arch.Size,
			"file_count": arch.FileCount,
		})

	case "read_chunk":
		id := strings.TrimSpace(req.Params["archive_id"])
		offset, _ := strconv.ParseInt(req.Params["offset"], 10, 64)
		length, _ := strconv.Atoi(req.Params["length"])
		if length <= 0 || length > maxBackupChunkBytes {
			length = 512 * 1024
		}
		if offset < 0 {
			offset = 0
		}
		agentBackupMu.Lock()
		arch := agentBackupArchives[id]
		agentBackupMu.Unlock()
		if arch == nil {
			resp.Error = "备份临时包不存在或已过期"
			return resp
		}
		f, err := os.Open(arch.Path)
		if err != nil {
			resp.Error = "读取备份临时包失败: " + err.Error()
			return resp
		}
		defer func() { _ = f.Close() }()
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			resp.Error = "定位偏移失败: " + err.Error()
			return resp
		}
		buf := make([]byte, length)
		n, rErr := io.ReadFull(f, buf)
		if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
			resp.Error = "读取分片失败: " + rErr.Error()
			return resp
		}
		eof := offset+int64(n) >= arch.Size || rErr == io.EOF || rErr == io.ErrUnexpectedEOF
		return okJSON(map[string]any{
			"data_base64": base64.StdEncoding.EncodeToString(buf[:n]),
			"read_bytes":  n,
			"size_bytes":  arch.Size,
			"eof":         eof,
		})

	case "cleanup_archive":
		id := strings.TrimSpace(req.Params["archive_id"])
		agentBackupMu.Lock()
		arch := agentBackupArchives[id]
		delete(agentBackupArchives, id)
		agentBackupMu.Unlock()
		if arch != nil {
			_ = os.Remove(arch.Path)
		}
		return okJSON(map[string]any{"ok": true})

	default:
		resp.Error = "unknown backup rpc method: " + req.Method
		return resp
	}
}

func pruneStaleBackupArchives() {
	cutoff := time.Now().Add(-30 * time.Minute)
	agentBackupMu.Lock()
	defer agentBackupMu.Unlock()
	for id, arch := range agentBackupArchives {
		if arch.CreatedAt.Before(cutoff) {
			_ = os.Remove(arch.Path)
			delete(agentBackupArchives, id)
		}
	}
}

func createPathsTarGz(rawPaths []string) (*agentBackupArchive, error) {
	cleaned := make([]string, 0, len(rawPaths))
	for _, p := range rawPaths {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || !filepath.IsAbs(p) {
			return nil, fmt.Errorf("备份路径必须为绝对路径: %q", p)
		}
		if p == "/" || p == "/proc" || p == "/sys" || p == "/dev" {
			return nil, fmt.Errorf("禁止直接打包系统根/虚拟目录: %s", p)
		}
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("备份路径不存在或不可读 (%s): %v", p, err)
		}
		cleaned = append(cleaned, p)
	}

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	id := hex.EncodeToString(idBytes[:])
	tmpPath := filepath.Join(os.TempDir(), "omnipulse-backup-"+id+".tar.gz")

	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("创建临时归档失败: %v", err)
	}
	gz := gzip.NewWriter(outFile)
	tw := tar.NewWriter(gz)

	var totalRaw int64
	fileCount := 0
	fail := func(e error) (*agentBackupArchive, error) {
		_ = tw.Close()
		_ = gz.Close()
		_ = outFile.Close()
		_ = os.Remove(tmpPath)
		return nil, e
	}

	for _, root := range cleaned {
		walkErr := filepath.Walk(root, func(curr string, info os.FileInfo, wErr error) error {
			if wErr != nil {
				return nil // skip unreadable transient entries
			}
			if info.Mode()&(os.ModeSocket|os.ModeNamedPipe|os.ModeDevice) != 0 {
				return nil
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel := strings.TrimPrefix(filepath.ToSlash(curr), "/")
			if rel == "" {
				return nil
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return nil
			}
			hdr.Name = rel
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			totalRaw += info.Size()
			if totalRaw > maxBackupRawBytes {
				return fmt.Errorf("备份总大小超过单次 512MB 安全限制，请拆分目录后备份")
			}
			f, err := os.Open(curr)
			if err != nil {
				return nil
			}
			_, copyErr := io.CopyN(tw, f, info.Size())
			_ = f.Close()
			if copyErr != nil && copyErr != io.EOF {
				return copyErr
			}
			fileCount++
			return nil
		})
		if walkErr != nil {
			return fail(walkErr)
		}
	}

	if err := tw.Close(); err != nil {
		return fail(err)
	}
	if err := gz.Close(); err != nil {
		return fail(err)
	}
	if err := outFile.Close(); err != nil {
		return fail(err)
	}
	st, err := os.Stat(tmpPath)
	if err != nil {
		return fail(err)
	}
	return &agentBackupArchive{
		ID:        id,
		Path:      tmpPath,
		Size:      st.Size(),
		FileCount: fileCount,
		CreatedAt: time.Now(),
	}, nil
}
