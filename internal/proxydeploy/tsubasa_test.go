package proxydeploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/procadopt"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestParseTsubasaVersion(t *testing.T) {
	info := ParseTsubasaVersion("tsubasa-tun 312.25 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)\n")
	if info.Version != "312.25" {
		t.Fatalf("version=%q, want 312.25", info.Version)
	}
	if info.WireProto != 2 {
		t.Fatalf("wire=%d, want 2", info.WireProto)
	}
	if info.FEC != "avx2" {
		t.Fatalf("fec=%q, want avx2", info.FEC)
	}

	infoARM := ParseTsubasaVersion("tsubasa-tun v313.0 (wire protocol 3; go1.27.5 linux/arm64; fec neon-eor3)")
	if infoARM.Version != "313.0" || infoARM.WireProto != 3 || infoARM.FEC != "neon-eor3" {
		t.Fatalf("unexpected arm parse: %+v", infoARM)
	}
}

func TestTsubasaInboundLifecycleAndSubscriptionIsolation(t *testing.T) {
	spec, uri, err := GenerateInboundWithOptions("lax-1", "牛马云LAX", "192.255.178.90", "tsubasa", InboundOptions{
		Port: 45300,
	})
	if err != nil {
		t.Fatalf("GenerateInboundWithOptions: %v", err)
	}
	if spec.ListenPort != 45300 || spec.PortEnd != 45307 {
		t.Fatalf("expected default 8-port range 45300-45307, got %d-%d", spec.ListenPort, spec.PortEnd)
	}
	if spec.Transport != "udp" {
		t.Fatalf("transport=%q, want udp", spec.Transport)
	}
	if !strings.HasPrefix(uri, "tsubasa://") || !strings.Contains(uri, "obfs=tls") || !strings.Contains(uri, "@192.255.178.90:45300") {
		t.Fatalf("unexpected share URI: %s", uri)
	}

	// Build server CLI args: password MUST NOT appear in argv (passed via TSUBASA_PASSWORD env)
	args, err := BuildTsubasaServerArgs(spec)
	if err != nil {
		t.Fatalf("BuildTsubasaServerArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, spec.Password) {
		t.Fatalf("password leaked into CLI args: %s", joined)
	}
	for _, want := range []string{"-mode server", "-listen :45300-45307", "-tun tsub0", "-tun-addr 10.99.0.1/24", "-gateway", "-fec", "-streams", "-multi", "-conn-window 64M", "-firewall=false", "-obfs", "-obfs-prefix tls"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args missing %q: %s", want, joined)
		}
	}

	// Legacy v312.25 binary must NOT receive v313.05+ `-firewall` flag
	args312, err := BuildTsubasaServerArgsForVersion(spec, "312.25")
	if err != nil {
		t.Fatalf("BuildTsubasaServerArgsForVersion(312.25): %v", err)
	}
	if strings.Contains(strings.Join(args312, " "), "-firewall") {
		t.Fatalf("v312.25 args must not include -firewall: %v", args312)
	}

	// ApplyInboundOptions preserves password, shifts port span, and validates v314 options & extra_args
	extra := "-mtu 1380 -fec-min 1"
	obfsQuic := "quic"
	lookSite := "www.bing.com:443"
	manageFW := true
	spec2, uri2, err := ApplyInboundOptions(spec, "牛马云LAX", "192.255.178.90", InboundOptions{
		Port:             46000,
		ObfsPrefix:       &obfsQuic,
		TsubasaTransport: "auto",
		LookSite:         &lookSite,
		ManageFirewall:   &manageFW,
		SNI:              "www.bing.com",
		ExtraArgs:        &extra,
	})
	if err != nil {
		t.Fatalf("ApplyInboundOptions: %v", err)
	}
	if spec2.Password != spec.Password {
		t.Fatalf("expected password preserved")
	}
	if spec2.ListenPort != 46000 || spec2.PortEnd != 46007 {
		t.Fatalf("expected shifted 8-port range 46000-46007, got %d-%d", spec2.ListenPort, spec2.PortEnd)
	}
	if spec2.EffectiveTransport() != "both" {
		t.Fatalf("expected EffectiveTransport()=both for auto, got %q", spec2.EffectiveTransport())
	}
	if !strings.Contains(uri2, "look=quic") || !strings.Contains(uri2, "sni=www.bing.com") || !strings.Contains(uri2, "transport=faketcp-auto") {
		t.Fatalf("expected quic look + faketcp-auto URI, got %s", uri2)
	}
	args2, err := BuildTsubasaServerArgs(spec2)
	if err != nil {
		t.Fatalf("BuildTsubasaServerArgs(spec2): %v", err)
	}
	joined2 := strings.Join(args2, " ")
	for _, want := range []string{"-firewall=true", "-transport auto", "-look-site www.bing.com:443"} {
		if !strings.Contains(joined2, want) {
			t.Fatalf("spec2 args missing %q: %s", want, joined2)
		}
	}

	// Reject shell injection in extra_args
	badExtra := "-mtu 1380; rm -rf /"
	if _, _, err := ApplyInboundOptions(spec, "n", "1.2.3.4", InboundOptions{ExtraArgs: &badExtra}); err == nil {
		t.Fatalf("expected shell metacharacters in extra_args to be rejected")
	}

	// Subscription isolation: clash/base64/raw MUST NOT include tsubasa; ?format=tsubasa MUST include ONLY tsubasa
	vlessSpec, vlessURI, err := GenerateInboundWithOptions("lax-1", "牛马云LAX", "192.255.178.90", "vless_reality", InboundOptions{Port: 20944})
	if err != nil {
		t.Fatalf("Generate vless: %v", err)
	}
	items := []SubItem{
		{NodeAlias: "牛马云LAX", ServerHost: "192.255.178.90", ServerPort: 20944, Spec: vlessSpec, ShareURI: vlessURI},
		{NodeAlias: "牛马云LAX", ServerHost: "192.255.178.90", ServerPort: 45300, Spec: spec, ShareURI: uri},
	}

	tsubSub := RenderSubscription(items, "tsubasa")
	if !strings.Contains(tsubSub, "tsubasa://") || strings.Contains(tsubSub, "vless://") {
		t.Fatalf("tsubasa subscription polluted: %s", tsubSub)
	}
	clashSub := RenderSubscription(items, "clash")
	if strings.Contains(clashSub, "tsubasa") {
		t.Fatalf("clash subscription must exclude tsubasa: %s", clashSub)
	}
	rawSub := RenderSubscription(items, "raw")
	if strings.Contains(rawSub, "tsubasa://") || !strings.Contains(rawSub, "vless://") {
		t.Fatalf("raw subscription should exclude tsubasa and keep vless: %s", rawSub)
	}
	b64Dec, _ := base64.StdEncoding.DecodeString(RenderSubscription(items, "base64"))
	if strings.Contains(string(b64Dec), "tsubasa://") || !strings.Contains(string(b64Dec), "vless://") {
		t.Fatalf("base64 subscription should exclude tsubasa and keep vless: %s", string(b64Dec))
	}
}

func makeFakeTsubasaTarGz(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: "tsubasa-312.25-linux-amd64/tsubasa-tun",
		Mode: 0755,
		Size: int64(len(payload)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestDownloadOfficialTsubasaSHA256Verification(t *testing.T) {
	goodBin := []byte("#!/bin/sh\necho 'tsubasa-tun 312.25 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)'\n")
	tarBytes := makeFakeTsubasaTarGz(t, goodBin)
	sum := sha256.Sum256(tarBytes)
	goodHex := hex.EncodeToString(sum[:])

	tamper := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v312.25/SHA256SUMS-312.25":
			if tamper {
				_, _ = fmt.Fprintf(w, "%s  tsubasa-312.25-linux-amd64.tar.gz\n", strings.Repeat("0", 64))
			} else {
				_, _ = fmt.Fprintf(w, "%s  tsubasa-312.25-linux-amd64.tar.gz\n", goodHex)
			}
		case "/v312.25/tsubasa-312.25-linux-amd64.tar.gz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origBase := tsubasaReleaseBase
	tsubasaReleaseBase = srv.URL
	defer func() { tsubasaReleaseBase = origBase }()

	dst := filepath.Join(t.TempDir(), "tsubasa-tun")
	if _, err := DownloadOfficialTsubasa(context.Background(), "312.25", "amd64", dst); err != nil {
		t.Fatalf("valid download failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, goodBin) {
		t.Fatalf("extracted binary mismatch")
	}

	// Tampered SHA256 MUST fail
	tamper = true
	dstBad := filepath.Join(t.TempDir(), "tsubasa-bad")
	if _, err := DownloadOfficialTsubasa(context.Background(), "312.25", "amd64", dstBad); err == nil {
		t.Fatalf("expected SHA256 mismatch error")
	}
	if _, err := os.Stat(dstBad); err == nil {
		t.Fatalf("tampered binary should not be installed")
	}
}

func TestTsubasaSidecarUpgradeAutoRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only sidecar rollback test")
	}
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	dst := filepath.Join(binDir, "tsubasa-tun")

	// Install working v312.25 mock binary (stays alive when run as server)
	oldScript := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  echo 'tsubasa-tun 312.25 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)'\n  exit 0\nfi\nsleep 30\n"
	if err := os.WriteFile(dst, []byte(oldScript), 0755); err != nil {
		t.Fatalf("write old mock: %v", err)
	}

	// Serve a broken v314.67 binary that prints -version OK but fails -check / crashes on start
	badScript := []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  echo 'tsubasa-tun 314.67 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)'\n  exit 0\nfi\necho 'flag provided but not defined: -obfs-prefix' >&2\nexit 2\n")
	badSum := sha256.Sum256(badScript)
	badHex := hex.EncodeToString(badSum[:])
	remoteName := fmt.Sprintf("tsubasa-tun-linux-%s", runtime.GOARCH)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			_, _ = fmt.Fprintf(w, "%s  %s\n", badHex, remoteName)
		case "/dl/" + remoteName:
			_, _ = w.Write(badScript)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sc := NewTsubasaSidecar(dataDir, nil)
	sc.preflightDelay = 400 * time.Millisecond
	sc.SetMasterFetch(srv.URL, "", true)
	defer sc.Stop()

	spec := InboundSpec{
		Protocol:   "tsubasa",
		ListenPort: 45300,
		PortEnd:    45307,
		Password:   "testpass",
		TunAddr:    "10.99.0.1/24",
		ConnWindow: "64M",
		ObfsPrefix: "tls",
	}
	sc.mu.Lock()
	sc.lastSpec = &spec
	sc.running = true
	sc.mu.Unlock()

	info, err := sc.UpgradeAndVerify(context.Background())
	if err == nil {
		t.Fatalf("expected UpgradeAndVerify to fail & trigger auto-rollback, got ok info=%+v", info)
	}
	if !strings.Contains(err.Error(), "自动回滚") {
		t.Fatalf("expected rollback message in error, got %q", err.Error())
	}
	if info.Version != "312.25" {
		t.Fatalf("expected rolled-back binary version 312.25, got %q", info.Version)
	}
	// Verify disk binary was actually restored to oldScript
	restored, _ := os.ReadFile(dst)
	if !strings.Contains(string(restored), "312.25") {
		t.Fatalf("expected disk binary restored to 312.25")
	}
	// Verify sidecar is running again with rolled-back binary (when rolled back from -check before stop, old running flag stays intact)!
	if snap := sc.Snapshot(); !snap.Running {
		t.Fatalf("expected sidecar running after rollback, got %+v", snap)
	}
}

func TestTsubasaSidecarSIGHUPZeroDowntimeUpgrade(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only SIGHUP upgrade test")
	}
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	dst := filepath.Join(binDir, "tsubasa-tun")
	hupMarker := filepath.Join(dataDir, "got_sighup")

	// Mock v314.03 binary that traps SIGHUP (simulating anew zero-downtime handoff without exiting)
	// Use `sleep 1 & wait` so POSIX /bin/sh (dash) interrupts wait and executes the HUP trap immediately.
	oldScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  echo 'tsubasa-tun 314.03 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)'\n  exit 0\nfi\nif [ \"$1\" = \"-check\" ]; then\n  exit 0\nfi\ntrap 'touch %s' HUP\nwhile true; do sleep 1 & wait; done\n", hupMarker)
	if err := os.WriteFile(dst, []byte(oldScript), 0755); err != nil {
		t.Fatalf("write old mock: %v", err)
	}

	newScript := []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  echo 'tsubasa-tun 314.67 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)'\n  exit 0\nfi\nif [ \"$1\" = \"-check\" ]; then\n  exit 0\nfi\nsleep 30\n")
	newSum := sha256.Sum256(newScript)
	newHex := hex.EncodeToString(newSum[:])
	remoteName := fmt.Sprintf("tsubasa-tun-linux-%s", runtime.GOARCH)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			_, _ = fmt.Fprintf(w, "%s  %s\n", newHex, remoteName)
		case "/dl/" + remoteName:
			_, _ = w.Write(newScript)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sc := NewTsubasaSidecar(dataDir, nil)
	sc.preflightDelay = 300 * time.Millisecond
	sc.SetMasterFetch(srv.URL, "", true)
	defer sc.Stop()

	spec := InboundSpec{
		Protocol:   "tsubasa",
		ListenPort: 45300,
		PortEnd:    45307,
		Password:   "testpass",
		TunAddr:    "10.99.0.1/24",
		ConnWindow: "64M",
		ObfsPrefix: "tls",
	}
	args, _ := BuildTsubasaServerArgsForVersion(spec, "314.03")
	cfgHash := procadopt.HashStrings(append([]string{spec.Password}, args...)...)
	sc.mu.Lock()
	sc.lastSpec = &spec
	if err := sc.startLocked(dst, args, spec.Password, cfgHash, "st"); err != nil {
		sc.mu.Unlock()
		t.Fatalf("start old mock: %v", err)
	}
	origPID := sc.cmd.Process.Pid
	sc.mu.Unlock()

	time.Sleep(150 * time.Millisecond)
	info, err := sc.UpgradeAndVerify(context.Background())
	if err != nil {
		t.Fatalf("SIGHUP upgrade failed: %v", err)
	}
	if info.Version != "314.67" {
		t.Fatalf("expected upgraded version 314.67, got %q", info.Version)
	}
	if _, err := os.Stat(hupMarker); err != nil {
		t.Fatalf("expected SIGHUP delivered to running PID %d: %v", origPID, err)
	}
	sc.mu.Lock()
	samePID := sc.cmd != nil && sc.cmd.Process != nil && sc.cmd.Process.Pid == origPID
	sc.mu.Unlock()
	if !samePID {
		t.Fatalf("expected PID %d preserved across zero-downtime SIGHUP upgrade", origPID)
	}
}

func TestTsubasaApplyRaceCloseWhileDownloading(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("linux root-only test (requires /dev/net/tun + root guard in TsubasaSidecar.Apply)")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("/dev/net/tun unavailable")
	}
	dataDir := t.TempDir()
	binScript := []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  echo 'tsubasa-tun 314.67 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)'\n  exit 0\nfi\nsleep 30\n")
	binSum := sha256.Sum256(binScript)
	binHex := hex.EncodeToString(binSum[:])
	remoteName := fmt.Sprintf("tsubasa-tun-linux-%s", runtime.GOARCH)

	dlStarted := make(chan struct{})
	releaseDL := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			_, _ = fmt.Fprintf(w, "%s  %s\n", binHex, remoteName)
		case "/dl/" + remoteName:
			select {
			case <-dlStarted:
			default:
				close(dlStarted)
			}
			<-releaseDL
			_, _ = w.Write(binScript)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sc := NewTsubasaSidecar(dataDir, nil)
	sc.SetMasterFetch(srv.URL, "", true)
	defer sc.Stop()

	spec := InboundSpec{
		Protocol:   "tsubasa",
		ListenPort: 45400,
		PortEnd:    45407,
		Password:   "testpass",
		TunAddr:    "10.99.9.1/24",
		ConnWindow: "64M",
		ObfsPrefix: "tls",
	}

	applyDone := make(chan error, 1)
	go func() {
		applyDone <- sc.Apply(context.Background(), &spec)
	}()

	// Wait until Goroutine #1 is actively blocked downloading the binary
	<-dlStarted
	// Now user clicks OFF while download is in progress
	if err := sc.Apply(context.Background(), nil); err != nil {
		t.Fatalf("close Apply(nil) failed: %v", err)
	}
	// Release the slow download and wait for Goroutine #1 to finish
	close(releaseDL)
	if err := <-applyDone; err != nil {
		t.Fatalf("superseded Apply returned error: %v", err)
	}
	if snap := sc.Snapshot(); snap.Running {
		t.Fatalf("expected tsubasa NOT to start after superseded by Apply(nil), got snap=%+v", snap)
	}
}

func TestSingBoxApplyRaceCloseWhileDownloading(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only mock process test")
	}
	dataDir := t.TempDir()
	binScript := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo 'sing-box version 1.14.13'\n  exit 0\nfi\nsleep 30\n")
	binSum := sha256.Sum256(binScript)
	binHex := hex.EncodeToString(binSum[:])
	remoteName := fmt.Sprintf("sing-box-linux-%s", runtime.GOARCH)

	dlStarted := make(chan struct{})
	releaseDL := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			_, _ = fmt.Fprintf(w, "%s  %s\n", binHex, remoteName)
		case "/dl/" + remoteName:
			select {
			case <-dlStarted:
			default:
				close(dlStarted)
			}
			<-releaseDL
			_, _ = w.Write(binScript)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mgr := NewManager(dataDir, nil)
	mgr.SetMasterFetch(srv.URL, "", true)
	defer mgr.Stop()

	sp, _, err := GenerateInbound("n1", "Race", "198.51.100.2", "ss2022", 45500, "")
	if err != nil {
		t.Fatalf("GenerateInbound: %v", err)
	}
	cfgOn := &protocol.ProxyAgentConfig{
		Inbounds: []protocol.ProxyAgentInbound{{
			ID:         "n1:ss2022",
			Protocol:   "ss2022",
			Tag:        "n1-ss2022",
			ListenPort: 45500,
			Enabled:    true,
			ConfigJSON: MarshalSpecJSON(sp),
		}},
	}
	cfgOff := &protocol.ProxyAgentConfig{}

	applyDone := make(chan error, 1)
	go func() {
		applyDone <- mgr.Apply(context.Background(), cfgOn)
	}()

	<-dlStarted
	if err := mgr.Apply(context.Background(), cfgOff); err != nil {
		t.Fatalf("close Apply(cfgOff) failed: %v", err)
	}
	close(releaseDL)
	if err := <-applyDone; err != nil {
		t.Fatalf("superseded sing-box Apply returned error: %v", err)
	}
	if st := mgr.Status(); st.Running {
		t.Fatalf("expected sing-box NOT to start after superseded by close Apply, got st=%+v", st)
	}
}
