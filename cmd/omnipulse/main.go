package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/agent"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/master"
	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

var (
	Version   = "1.0.0"
	Commit    = "dev"
	BuildTime = "unknown"
)

func buildVersionString() string {
	if Commit != "" && Commit != "dev" {
		return Version + "-" + Commit
	}
	return Version
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	logger := slog.New(security.NewRedactingHandler(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	sub := os.Args[1]
	switch sub {
	case "setup":
		runSetup(os.Args[2:])
	case "master":
		runMaster(os.Args[2:], logger)
	case "agent":
		runAgent(os.Args[2:], logger)
	case "init":
		runInit(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "nodes":
		runNodesCLI(os.Args[2:])
	case "fw", "firewall":
		runFirewallCLI(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("omnipulse %s (commit=%s, built=%s)\n", Version, Commit, BuildTime)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	printUsageTo(os.Stdout)
}

func printUsageTo(w io.Writer) {
	_, _ = fmt.Fprintln(w, `OmniPulse — Multi-Host Infrastructure, Security & Unified Control Plane

Usage:
  omnipulse setup  [--config ./configs/master.yaml] 交互式向导 (配置/随时修改 Web 账号密码与 Telegram Bot 开关)
  omnipulse master --config master.yaml             启动中枢控制面 (WSS + 一键签发 + Web UI + TG Bot + /metrics)
  omnipulse agent  --config agent.yaml              启动边缘子机 (免 root 或托管模式, 零入站端口, 全配置由中枢热下发)
  omnipulse agent  --master wss://... --node-id ID --secret HEX
                                                   零配置文件直连模式 (支持 OMNIPULSE_MASTER/NODE_ID/SECRET 环境变量)
  omnipulse init   [--dir ./configs]                非交互生成默认 master.yaml
  omnipulse check  [--bind-ip IP] [--proxy URL]     单次 CLI 快速体检当前/指定出口 IP 质量与解锁
  omnipulse nodes  list [--json]                    通过本地管理 socket 列出托管节点
  omnipulse fw     list|set-ports|del-port|commit   通过本地管理 socket 管理节点防火墙规则
  omnipulse version                                 输出版本信息`)
}

func runMaster(args []string, logger *slog.Logger) {
	fs := flag.NewFlagSet("master", flag.ExitOnError)
	cfgPath := fs.String("config", "master.yaml", "path to master YAML config")
	_ = fs.Parse(args)

	cfg, err := config.LoadMasterConfig(*cfgPath)
	if err != nil {
		logger.Error("load master config failed", "error", err)
		os.Exit(1)
	}

	store, err := storage.Open(cfg.DatabasePath)
	if err != nil {
		logger.Error("open sqlite failed", "error", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	srv := master.NewServer(cfg, store, logger)
	srv.SetBuildVersion(buildVersionString())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.ListenAndServe(ctx); err != nil {
		logger.Error("master exited with error", "error", err)
		os.Exit(1)
	}
	logger.Info("master shutdown gracefully")
}

func parseAgentConfigFromArgs(args []string, getenv func(string) string) (*config.AgentConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "optional bootstrap YAML config")
	masterURL := fs.String("master", getenv("OMNIPULSE_MASTER"), "master WSS URL (e.g. wss://host:8443/ws/agent)")
	nodeID := fs.String("node-id", getenv("OMNIPULSE_NODE_ID"), "unique node ID")
	secret := fs.String("secret", getenv("OMNIPULSE_SECRET"), "per-node 256-bit secret")
	certPin := fs.String("cert-sha256", getenv("OMNIPULSE_CERT_SHA256"), "optional pinned master TLS cert SHA256")
	dataDir := fs.String("data-dir", getenv("OMNIPULSE_DATA_DIR"), "user-writable local cache/cookie dir")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	if strings.TrimSpace(*cfgPath) != "" {
		cfg, err := config.LoadAgentConfig(*cfgPath)
		if err != nil {
			return nil, fmt.Errorf("load agent config failed: %w", err)
		}
		return cfg, nil
	}
	cfg := &config.AgentConfig{
		NodeID: *nodeID,
		Master: config.AgentMasterConfig{
			URL:        *masterURL,
			Secret:     *secret,
			CertSHA256: *certPin,
		},
		Storage: config.AgentStorageConfig{DataDir: *dataDir},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid agent bootstrap flags: %w", err)
	}
	return cfg, nil
}

func runAgent(args []string, logger *slog.Logger) {
	cfg, err := parseAgentConfigFromArgs(args, os.Getenv)
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}

	ag, err := agent.New(cfg, agent.Options{
		Version: buildVersionString(),
		Logger:  logger,
	})
	if err != nil {
		logger.Error("init agent failed", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := ag.Run(ctx); err != nil {
		logger.Error("agent exited with error", "error", err)
		os.Exit(1)
	}
	logger.Info("agent shutdown gracefully")
}

func runInit(args []string) {
	if err := runInitTo(args, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func runInitTo(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outDir := fs.String("dir", "./configs", "output directory for generated master config")
	publicURL := fs.String("public-url", "", "optional external Master URL for one-click install scripts (e.g. https://pulse.example.com)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	agentSecret, err := security.GenerateSecretHex(32)
	if err != nil {
		return fmt.Errorf("secret generation failed: %w", err)
	}
	webToken, err := security.GenerateSecretHex(24)
	if err != nil {
		return fmt.Errorf("web token generation failed: %w", err)
	}

	mCfg := config.MasterConfig{
		Listen:       "0.0.0.0:8443",
		PublicURL:    *publicURL,
		ReleasesDir:  "./dist",
		TenantID:     "default",
		DatabasePath: "./data/master.db",
		Auth: config.MasterAuthConfig{
			AgentSecret:     agentSecret,
			WebToken:        webToken,
			MaxClockSkewSec: 60,
		},
	}
	mCfg.ApplyDefaults()

	mPath := filepath.Join(*outDir, "master.yaml")
	if err := config.SaveYAMLAtomic(mPath, mCfg); err != nil {
		return fmt.Errorf("write master.yaml failed: %w", err)
	}
	_, _ = fmt.Fprintf(out, "✅ 已安全生成中枢配置 (权限 0600):\n  - %s\n🔑 Web Dashboard Token: %s\n💡 启动中枢后直接在 Web 面板点【+ 新增机器】复制一键安装命令即可部署所有子节点！\n", mPath, webToken)
	return nil
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	bindIP := fs.String("bind-ip", "", "optional local IP to bind strictly")
	proxyURL := fs.String("proxy", "", "optional socks5:// or http:// proxy egress URL")
	ipVer := fs.Int("ip-ver", 4, "IP version (4 or 6)")
	region := fs.String("region", "US", "target region code (e.g. US, JP, TW)")
	asJSON := fs.Bool("json", false, "output raw JSON")
	_ = fs.Parse(args)

	mode := "direct"
	if *proxyURL != "" {
		mode = "proxy"
	}
	prof := config.ProfileConfig{
		ID: "cli-check",
		Egress: config.EgressConfig{
			Mode:       mode,
			BindIP:     *bindIP,
			IPVersion:  *ipVer,
			StrictBind: *bindIP != "",
			ProxyURL:   *proxyURL,
		},
		Region: config.RegionConfig{
			Code:           *region,
			AcceptLanguage: config.DefaultAcceptLanguage(*region),
		},
		Probe: config.ProbeConfig{
			Enabled:            true,
			EnableDNSCheck:     true,
			EnableAICheck:      true,
			EnableMediaCheck:   true,
			EnableCaptchaCheck: true,
		},
	}

	d := egress.NewDialer(prof.Egress, 12*time.Second)
	s := probe.NewSuite("cli", prof, d)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	res := s.Run(ctx, "cli")
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}

	fmt.Printf("🎯 OmniPulse 快速体检报告 (%dms)\n", res.DurationMs)
	fmt.Printf("  公网 IP:      %s (%s | %s | %s)\n", res.PublicIP, res.ASN, res.Org, res.IPType)
	fmt.Printf("  位置:         %s - %s\n", res.Country, res.City)
	fmt.Printf("  综合风险分:   %d/100\n", res.RiskScore)
	fmt.Printf("  Google 归属:  %s (YT Prem: %s | YT Music: %s | Captcha: %v)\n", res.GoogleRegion, res.YTPremium, res.YTMusic, res.GoogleCaptcha)
	fmt.Printf("  DNS 对齐:     %v (%s)\n", res.DNSAligned, res.DNSExitInfo)
	fmt.Printf("  AI 服务:      %v\n", res.AIServices)
	fmt.Printf("  流媒体/CF:    %v\n", res.MediaServices)
	fmt.Printf("  DNSBL 命中:   %v\n", res.DNSBLHits)
}
