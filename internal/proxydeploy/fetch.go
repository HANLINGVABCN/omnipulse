package proxydeploy

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
)

const (
	singboxFallbackVersion = "1.14.9"
	singboxMaxBinaryBytes  = 160 << 20
	singboxMaxArchiveBytes = 150 << 20
)

// singboxReleaseBaseURL can be overridden in unit tests to point at an httptest server.
var singboxReleaseBaseURL = "https://github.com/SagerNet/sing-box/releases/download"

var singboxDownloadMu sync.Mutex

// ensureSingBoxBinary resolves sing-box by preferring Master /dl/ (with SHA256 pinning)
// and automatically falling back to official SagerNet/sing-box GitHub Releases on Linux amd64/arm64
// when Master does not bundle sing-box yet (matching EasyTier and Caddy resilience).
func (m *Manager) ensureSingBoxBinary(ctx context.Context) (binfetch.Result, error) {
	m.mu.Lock()
	baseURL := m.masterBaseURL
	certPin := m.certSHA256
	insecure := m.insecureTLS
	dataDir := m.dataDir
	m.mu.Unlock()

	binDir := filepath.Join(dataDir, "bin")
	res, err := binfetch.EnsureBinary(ctx, binfetch.Options{
		MasterBaseURL:      baseURL,
		CertSHA256:         certPin,
		InsecureSkipVerify: insecure,
		BinDir:             binDir,
		RemoteName:         binfetch.PlatformRemoteName("sing-box"),
		LocalName:          "sing-box",
		MaxSizeBytes:       singboxMaxBinaryBytes,
	})
	if err == nil && res.Path != "" {
		return res, nil
	}

	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		singboxDownloadMu.Lock()
		defer singboxDownloadMu.Unlock()

		dst := filepath.Join(binDir, "sing-box")
		if st, sErr := os.Stat(dst); sErr == nil && !st.IsDir() && st.Size() > 0 {
			sha, _ := fileSHA256Hex(dst)
			return binfetch.Result{Path: dst, Updated: false, SHA256: sha}, nil
		}

		if dlErr := downloadOfficialSingBox(ctx, dst, runtime.GOARCH); dlErr == nil {
			sha, _ := fileSHA256Hex(dst)
			if m.logger != nil {
				m.logger.Info("downloaded official sing-box fallback from GitHub",
					"version", singboxFallbackVersion,
					"arch", runtime.GOARCH,
					"path", dst,
				)
			}
			return binfetch.Result{Path: dst, Updated: true, SHA256: sha}, nil
		} else {
			return binfetch.Result{}, fmt.Errorf("未找到 sing-box 且从 GitHub 官方自动下载失败: %w（中枢原因: %v）", dlErr, err)
		}
	}

	return binfetch.Result{}, err
}

func downloadOfficialSingBox(ctx context.Context, dstPath, arch string) error {
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported arch for official sing-box download: %s", arch)
	}
	urlStr := fmt.Sprintf("%s/v%s/sing-box-%s-linux-%s.tar.gz",
		singboxReleaseBaseURL, singboxFallbackVersion, singboxFallbackVersion, arch)

	client := &http.Client{Timeout: 180 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*2) * time.Second):
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 180*time.Second)
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("User-Agent", "OmniPulse-Agent/1.0")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cancel()
			lastErr = fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
			if resp.StatusCode == http.StatusNotFound {
				return lastErr
			}
			continue
		}
		extErr := extractSingBoxTarGz(io.LimitReader(resp.Body, singboxMaxArchiveBytes+1), dstPath)
		_ = resp.Body.Close()
		cancel()
		if extErr == nil {
			return nil
		}
		lastErr = extErr
	}
	return lastErr
}

func extractSingBoxTarGz(r io.Reader, dstPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open sing-box gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read sing-box tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != "sing-box" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
			return err
		}
		tmp := dstPath + ".dl.tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(f, io.LimitReader(tr, singboxMaxBinaryBytes+1))
		closeErr := f.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmp)
			return closeErr
		}
		if n <= 0 {
			_ = os.Remove(tmp)
			return errors.New("extracted sing-box binary is empty")
		}
		if n > singboxMaxBinaryBytes {
			_ = os.Remove(tmp)
			return errors.New("sing-box binary exceeds max allowed size")
		}
		_ = os.Chmod(tmp, 0755)
		if err := os.Rename(tmp, dstPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	return errors.New("tarball missing sing-box binary")
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
