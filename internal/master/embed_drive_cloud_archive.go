package master

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func uploadCloudArchiveEntry(ctx context.Context, prov drive.CloudProvider, fullRel string, src io.Reader, remain int64) (int64, bool, error) {
	if remain <= 0 {
		return 0, true, nil
	}
	// Fast path for small/medium entries (<= 16 MiB): read into memory and upload directly
	inlineLimit := int64(cloudExtractInlineMaxBytes)
	if remain < inlineLimit {
		inlineLimit = remain
	}
	buf, err := io.ReadAll(io.LimitReader(src, inlineLimit+1))
	if err != nil {
		return 0, false, err
	}
	if int64(len(buf)) <= inlineLimit {
		if err := prov.Upload(ctx, fullRel, bytes.NewReader(buf), int64(len(buf))); err != nil {
			return 0, false, err
		}
		return int64(len(buf)), false, nil
	}
	if int64(len(buf)) > remain {
		return 0, true, nil
	}
	// Large entry: spool to temp file so multi-hundred-MB files never exhaust RAM
	etmp, err := os.CreateTemp("", "op-cloud-ext-entry-*")
	if err != nil {
		return 0, false, err
	}
	etmpPath := etmp.Name()
	defer func() {
		_ = etmp.Close()
		_ = os.Remove(etmpPath)
	}()
	if _, err := etmp.Write(buf); err != nil {
		return 0, false, err
	}
	moreRemain := remain - int64(len(buf))
	nMore, err := io.Copy(etmp, io.LimitReader(src, moreRemain+1))
	if err != nil {
		return 0, false, err
	}
	total := int64(len(buf)) + nMore
	if total > remain {
		return 0, true, nil
	}
	if _, err := etmp.Seek(0, io.SeekStart); err != nil {
		return 0, false, err
	}
	if err := prov.Upload(ctx, fullRel, etmp, total); err != nil {
		return 0, false, err
	}
	return total, false, nil
}

func (s *Server) runCloudArchiveExtractJob(
	ctx context.Context,
	jobID string,
	mount *storage.DriveMountRecord,
	prov drive.CloudProvider,
	arcRel, destRel, destPath string,
	isZip, isTarGz bool,
) (int, int, error) {
	fail := func(code int, err error) (int, int, error) {
		now := float64(time.Now().UnixMilli()) / 1000.0
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			if j.Status == "canceled" || ctx.Err() == context.Canceled {
				j.Status = "canceled"
				j.Phase = "canceled"
				j.PhaseText = "已取消"
				j.Error = "任务已取消"
			} else {
				j.Status = "error"
				j.Phase = "error"
				j.PhaseText = "解压失败"
				j.Error = err.Error()
			}
			j.FinishedAt = now
		})
		return 0, code, err
	}

	maxBytes, maxFiles, _, budgetErr := cloudDynamicArchiveBudget(os.TempDir())
	if budgetErr != nil {
		return fail(http.StatusInsufficientStorage, budgetErr)
	}
	// Extraction streams individual entries without keeping all unpacked files on disk simultaneously,
	// so total extracted upload budget can safely exceed the single temp-file budget.
	maxExtractTotal := maxBytes * 2
	if maxExtractTotal < maxBytes {
		maxExtractTotal = maxBytes
	}

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Phase = "downloading"
		j.PhaseText = "正在下载压缩包..."
		j.Percent = 2
	})

	rc, _, sz, err := prov.Download(ctx, arcRel)
	if err != nil {
		return fail(http.StatusBadGateway, fmt.Errorf("读取压缩包失败: %w", err))
	}
	defer func() { _ = rc.Close() }()
	if sz > maxBytes {
		return fail(http.StatusBadRequest, fmt.Errorf("压缩包大小 (%s) 超过中枢临时盘可用额度 (%s)", formatCloudSize(sz), formatCloudSize(maxBytes)))
	}

	tmp, err := os.CreateTemp("", "op-cloud-ext-*")
	if err != nil {
		return fail(http.StatusInternalServerError, err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.ArchiveBytes = sz
	})

	var dlBytes int64
	dlReader := &cloudProgressReader{
		r: io.LimitReader(rc, maxBytes+1),
		onDelta: func(delta int64) {
			dlBytes += delta
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.DoneBytes = dlBytes
				if sz > 0 {
					ratio := float64(dlBytes) / float64(sz)
					if ratio > 1 {
						ratio = 1
					}
					j.Percent = 2 + ratio*33
				}
			})
		},
	}
	n, err := io.Copy(tmp, dlReader)
	if err != nil {
		return fail(http.StatusBadGateway, fmt.Errorf("下载压缩包失败: %w", err))
	}
	if n > maxBytes {
		return fail(http.StatusBadRequest, fmt.Errorf("压缩包大小超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes)))
	}

	count := 0
	var totalBytes int64
	createdDirs := make(map[string]bool)
	ensureDir := func(dir string) error {
		if dir == "" || createdDirs[dir] {
			return nil
		}
		return ensureCloudDirPath(ctx, prov, dir, createdDirs)
	}

	if isZip {
		zr, err := zip.NewReader(tmp, n)
		if err != nil {
			return fail(http.StatusBadRequest, fmt.Errorf("无效的 ZIP 文件: %w", err))
		}
		totalFiles := 0
		for _, f := range zr.File {
			if !f.FileInfo().IsDir() {
				totalFiles++
			}
		}
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			j.Phase = "extracting"
			j.TotalFiles = totalFiles
			j.DoneFiles = 0
			j.DoneBytes = 0
			j.PhaseText = fmt.Sprintf("正在解压 0/%d 个文件", totalFiles)
			j.Percent = 35
		})
		for _, f := range zr.File {
			if ctx.Err() != nil {
				return fail(http.StatusRequestTimeout, ctx.Err())
			}
			if count >= maxFiles {
				return fail(http.StatusBadRequest, fmt.Errorf("解压文件数超过上限 (%d)", maxFiles))
			}
			cleanEntry, valid := cleanCloudFMPath(f.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			fullRel := cleanEntry
			if destRel != "" {
				fullRel = destRel + "/" + cleanEntry
			}
			if f.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if f.FileInfo().IsDir() {
				if err := ensureDir(fullRel); err != nil {
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
				continue
			}
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.CurrentItem = cleanEntry
				j.PhaseText = fmt.Sprintf("正在解压 %d/%d", count+1, totalFiles)
			})
			frc, err := f.Open()
			if err != nil {
				return fail(http.StatusBadRequest, fmt.Errorf("解压条目失败: %w", err))
			}
			if pdir := path.Dir(fullRel); pdir != "." && pdir != "/" && pdir != "" {
				if err := ensureDir(pdir); err != nil {
					_ = frc.Close()
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
			}
			written, exceeded, uErr := uploadCloudArchiveEntry(ctx, prov, fullRel, frc, maxExtractTotal-totalBytes)
			_ = frc.Close()
			if uErr != nil {
				return fail(http.StatusBadGateway, fmt.Errorf("上传解压文件失败: %w", uErr))
			}
			if exceeded {
				return fail(http.StatusBadRequest, fmt.Errorf("解压总大小超过上限 (%s)", formatCloudSize(maxExtractTotal)))
			}
			totalBytes += written
			count++
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.DoneFiles = count
				j.DoneBytes = totalBytes
				if totalFiles > 0 {
					j.Percent = 35 + (float64(count)/float64(totalFiles))*64.5
				}
			})
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return fail(http.StatusInternalServerError, err)
		}
		var trReader io.Reader = tmp
		if isTarGz {
			gzr, err := gzip.NewReader(tmp)
			if err != nil {
				return fail(http.StatusBadRequest, fmt.Errorf("无效的 gzip 压缩包: %w", err))
			}
			defer func() { _ = gzr.Close() }()
			trReader = io.LimitReader(gzr, maxExtractTotal+1)
		}
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			j.Phase = "extracting"
			j.DoneFiles = 0
			j.DoneBytes = 0
			j.PhaseText = "正在解压归档文件..."
			j.Percent = 40
		})
		tr := tar.NewReader(trReader)
		for {
			if ctx.Err() != nil {
				return fail(http.StatusRequestTimeout, ctx.Err())
			}
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fail(http.StatusBadRequest, fmt.Errorf("无效的 TAR 文件: %w", err))
			}
			if count >= maxFiles {
				return fail(http.StatusBadRequest, fmt.Errorf("解压文件数超过上限 (%d)", maxFiles))
			}
			cleanEntry, valid := cleanCloudFMPath(hdr.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			fullRel := cleanEntry
			if destRel != "" {
				fullRel = destRel + "/" + cleanEntry
			}
			if hdr.Typeflag == tar.TypeDir {
				if err := ensureDir(fullRel); err != nil {
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
				continue
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.CurrentItem = cleanEntry
				j.PhaseText = fmt.Sprintf("正在解压第 %d 个文件", count+1)
			})
			if pdir := path.Dir(fullRel); pdir != "." && pdir != "/" && pdir != "" {
				if err := ensureDir(pdir); err != nil {
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
			}
			written, exceeded, uErr := uploadCloudArchiveEntry(ctx, prov, fullRel, tr, maxExtractTotal-totalBytes)
			if uErr != nil {
				return fail(http.StatusBadGateway, fmt.Errorf("上传解压文件失败: %w", uErr))
			}
			if exceeded {
				return fail(http.StatusBadRequest, fmt.Errorf("解压总大小超过上限 (%s)", formatCloudSize(maxExtractTotal)))
			}
			totalBytes += written
			count++
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.DoneFiles = count
				j.DoneBytes = totalBytes
				if j.Percent < 95 {
					j.Percent += 1.5
				}
			})
		}
	}

	s.invalidateCloudMountQuota(mount.ID)
	now := float64(time.Now().UnixMilli()) / 1000.0
	msg := fmt.Sprintf("解压完成，共 %d 个文件", count)
	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Status = "done"
		j.Phase = "done"
		j.PhaseText = "解压完成"
		j.Percent = 100
		j.Message = msg
		j.FinishedAt = now
	})
	return count, http.StatusOK, nil
}

func (s *Server) handleCloudFMExtract(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Path  string `json:"path"`
		Dest  string `json:"dest"`
		Async bool   `json:"async"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求"})
		return
	}
	arcRel, ok := cleanCloudFMPath(req.Path)
	if !ok || arcRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少压缩包路径"})
		return
	}
	destRel, ok := cleanCloudFMPath(req.Dest)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "解压位置非法"})
		return
	}
	low := strings.ToLower(arcRel)
	isZip := strings.HasSuffix(low, ".zip")
	isTar := strings.HasSuffix(low, ".tar")
	isTarGz := strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
	if !isZip && !isTar && !isTarGz {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "云盘在线解压目前支持 zip、tar、tar.gz、tgz"})
		return
	}
	destPath := "/"
	if destRel != "" {
		destPath = "/" + destRel
	}
	arcName := path.Base(arcRel)

	if req.Async {
		bgCtx, cancel := context.WithCancel(context.Background())
		job := s.createCloudArchiveJob("extract", mount.ID, mount.MountName, arcName, destPath, cancel)
		mountCopy := *mount
		go func() {
			defer cancel()
			_, _, _ = s.runCloudArchiveExtractJob(bgCtx, job.ID, &mountCopy, prov, arcRel, destRel, destPath, isZip, isTarGz)
		}()
		snap, _ := s.snapshotCloudArchiveJob(job.ID)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"async":   true,
			"job":     snap,
			"dest":    destPath,
		})
		return
	}

	syncCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	job := s.createCloudArchiveJob("extract", mount.ID, mount.MountName, arcName, destPath, cancel)
	count, statusCode, err := s.runCloudArchiveExtractJob(syncCtx, job.ID, mount, prov, arcRel, destRel, destPath, isZip, isTarGz)
	if err != nil {
		writeJSON(w, statusCode, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": fmt.Sprintf("解压完成，共 %d 个文件", count),
		"dest":    destPath,
		"count":   count,
	})
}

func (s *Server) downloadCloudArchiveTemp(ctx context.Context, prov drive.CloudProvider, arcRel string) (*os.File, int64, error) {
	maxBytes, _, _, budgetErr := cloudDynamicArchiveBudget(os.TempDir())
	if budgetErr != nil {
		return nil, 0, budgetErr
	}
	rc, _, sz, err := prov.Download(ctx, arcRel)
	if err != nil {
		return nil, 0, fmt.Errorf("读取压缩包失败: %w", err)
	}
	defer func() { _ = rc.Close() }()
	if sz > maxBytes {
		return nil, 0, fmt.Errorf("压缩包超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes))
	}
	tmp, err := os.CreateTemp("", "op-cloud-arc-*")
	if err != nil {
		return nil, 0, err
	}
	n, err := io.Copy(tmp, io.LimitReader(rc, maxBytes+1))
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, 0, fmt.Errorf("下载压缩包失败: %w", err)
	}
	if n > maxBytes {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, 0, fmt.Errorf("压缩包超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes))
	}
	return tmp, n, nil
}

func (s *Server) handleCloudFMArchiveList(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	arcRel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	if !ok || arcRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少压缩包路径"})
		return
	}
	low := strings.ToLower(arcRel)
	isZip := strings.HasSuffix(low, ".zip")
	isTar := strings.HasSuffix(low, ".tar")
	isTarGz := strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
	if !isZip && !isTar && !isTarGz {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "云盘在线查看压缩包支持 zip、tar、tar.gz、tgz"})
		return
	}
	tmp, n, err := s.downloadCloudArchiveTemp(r.Context(), prov, arcRel)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	const maxListEntries = 2000
	type arcItem struct {
		Name           string  `json:"name"`
		Path           string  `json:"path"`
		IsDir          bool    `json:"isDir"`
		Size           int64   `json:"size"`
		CompressedSize int64   `json:"compressedSize"`
		Modified       float64 `json:"modified"`
		ModifiedStr    string  `json:"modifiedStr"`
	}
	items := make([]arcItem, 0)
	var totalFiles int
	var totalSize int64
	truncated := false

	if isZip {
		zr, err := zip.NewReader(tmp, n)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 ZIP 文件: " + err.Error()})
			return
		}
		for _, f := range zr.File {
			cleanEntry, valid := cleanCloudFMPath(f.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
			if !isDir {
				totalFiles++
				totalSize += int64(f.UncompressedSize64)
			}
			if len(items) >= maxListEntries {
				truncated = true
				continue
			}
			mt := f.Modified
			modStr := ""
			var modTs float64
			if !mt.IsZero() {
				modTs = float64(mt.Unix())
				modStr = mt.Local().Format("2006-01-02 15:04:05")
			}
			items = append(items, arcItem{
				Name:           path.Base(cleanEntry),
				Path:           cleanEntry,
				IsDir:          isDir,
				Size:           int64(f.UncompressedSize64),
				CompressedSize: int64(f.CompressedSize64),
				Modified:       modTs,
				ModifiedStr:    modStr,
			})
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		var trReader io.Reader = tmp
		if isTarGz {
			gzr, err := gzip.NewReader(tmp)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 gzip 压缩包: " + err.Error()})
				return
			}
			defer func() { _ = gzr.Close() }()
			trReader = io.LimitReader(gzr, 512<<20)
		}
		tr := tar.NewReader(trReader)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 TAR 文件: " + err.Error()})
				return
			}
			cleanEntry, valid := cleanCloudFMPath(hdr.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			isDir := hdr.Typeflag == tar.TypeDir
			if !isDir && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			if !isDir {
				totalFiles++
				totalSize += hdr.Size
			}
			if len(items) >= maxListEntries {
				truncated = true
				continue
			}
			modStr := ""
			var modTs float64
			if !hdr.ModTime.IsZero() {
				modTs = float64(hdr.ModTime.Unix())
				modStr = hdr.ModTime.Local().Format("2006-01-02 15:04:05")
			}
			items = append(items, arcItem{
				Name:           path.Base(cleanEntry),
				Path:           cleanEntry,
				IsDir:          isDir,
				Size:           hdr.Size,
				CompressedSize: hdr.Size,
				Modified:       modTs,
				ModifiedStr:    modStr,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success":    true,
		"archive":    "/" + arcRel,
		"name":       path.Base(arcRel),
		"totalFiles": totalFiles,
		"totalSize":  totalSize,
		"truncated":  truncated,
		"items":      items,
	})
}

func (s *Server) handleCloudFMArchiveEntry(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	arcRel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	entryRel, eOK := cleanCloudFMPath(r.URL.Query().Get("entry"))
	if !ok || arcRel == "" || !eOK || entryRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数无效"})
		return
	}
	low := strings.ToLower(arcRel)
	isZip := strings.HasSuffix(low, ".zip")
	isTar := strings.HasSuffix(low, ".tar")
	isTarGz := strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
	if !isZip && !isTar && !isTarGz {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不支持的压缩格式"})
		return
	}
	tmp, n, err := s.downloadCloudArchiveTemp(r.Context(), prov, arcRel)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	const maxEntryPreviewBytes = 32 << 20
	var data []byte
	found := false

	if isZip {
		zr, err := zip.NewReader(tmp, n)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 ZIP 文件"})
			return
		}
		for _, f := range zr.File {
			cleanEntry, valid := cleanCloudFMPath(f.Name)
			if !valid || cleanEntry != entryRel || f.FileInfo().IsDir() {
				continue
			}
			frc, oErr := f.Open()
			if oErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取条目失败: " + oErr.Error()})
				return
			}
			raw, rErr := io.ReadAll(io.LimitReader(frc, maxEntryPreviewBytes+1))
			_ = frc.Close()
			if rErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取条目失败: " + rErr.Error()})
				return
			}
			if len(raw) > maxEntryPreviewBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "压缩包内单文件超过 32MB 在线预览限制，请先解压后再查看"})
				return
			}
			data = raw
			found = true
			break
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		var trReader io.Reader = tmp
		if isTarGz {
			gzr, err := gzip.NewReader(tmp)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 gzip 压缩包"})
				return
			}
			defer func() { _ = gzr.Close() }()
			trReader = io.LimitReader(gzr, 512<<20)
		}
		tr := tar.NewReader(trReader)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 TAR 文件"})
				return
			}
			cleanEntry, valid := cleanCloudFMPath(hdr.Name)
			if !valid || cleanEntry != entryRel || hdr.Typeflag == tar.TypeDir {
				continue
			}
			raw, rErr := io.ReadAll(io.LimitReader(tr, maxEntryPreviewBytes+1))
			if rErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取条目失败: " + rErr.Error()})
				return
			}
			if len(raw) > maxEntryPreviewBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "压缩包内单文件超过 32MB 在线预览限制，请先解压后再查看"})
				return
			}
			data = raw
			found = true
			break
		}
	}

	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "压缩包内未找到该文件"})
		return
	}
	base := path.Base(entryRel)
	ct := guessDriveMediaMIME(base, data)
	disp := "attachment"
	if r.URL.Query().Get("preview") == "1" || r.URL.Query().Get("inline") == "1" {
		disp = "inline"
	}
	safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(base)
	if safeFN == "" {
		safeFN = "file.bin"
	}
	w.Header().Set("Content-Type", ct)
	applySafeDriveDownloadCSP(w, ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, disp, safeFN, url.PathEscape(safeFN)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
