package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

// runSetup provides a unified interactive wizard for both initial Master deployment
// and subsequent reconfiguration (preserving existing database, secrets, and untouched settings).
func runSetup(args []string) {
	if err := runSetupIO(args, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "❌ %v\n", err)
		os.Exit(1)
	}
}

func runSetupIO(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "./configs/master.yaml", "path to master.yaml to create or update")
	if err := fs.Parse(args); err != nil {
		return err
	}

	reader := bufio.NewReader(in)
	ask := func(prompt, def string) (string, error) {
		if def != "" {
			_, _ = fmt.Fprintf(out, "%s [%s]: ", prompt, def)
		} else {
			_, _ = fmt.Fprintf(out, "%s: ", prompt)
		}
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			if errors.Is(err, io.EOF) {
				return def, io.EOF
			}
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return def, nil
		}
		return line, nil
	}
	askYesNo := func(prompt string, defYes bool) (bool, error) {
		hint := "Y/n"
		if !defYes {
			hint = "y/N"
		}
		ans, err := ask(prompt+" ("+hint+")", "")
		if err != nil {
			return defYes, err
		}
		ans = strings.ToLower(ans)
		if ans == "" {
			return defYes, nil
		}
		return ans == "y" || ans == "yes" || ans == "1", nil
	}

	var cfg config.MasterConfig
	if existing, err := config.LoadMasterConfig(*cfgPath); err == nil {
		cfg = *existing
		_, _ = fmt.Fprintf(out, "🔄 检测到已有配置 %s，进入增量修改模式（直接回车保留原值，所有子机档案与密钥不受影响）\n\n", *cfgPath)
	} else {
		cfg = config.MasterConfig{
			Listen:       "127.0.0.1:8443",
			ReleasesDir:  "./dist",
			TenantID:     "default",
			DatabasePath: "./data/master.db",
			Web:          config.WebConfig{Enabled: true, Username: "admin"},
		}
		cfg.ApplyDefaults()
		cfg.Auth.AgentSecret, _ = security.GenerateSecretHex(32)
		cfg.Auth.WebToken, _ = security.GenerateSecretHex(24)
		_, _ = fmt.Fprintln(out, "🛡️  OmniPulse 中枢交互式配置向导（随时可重跑切换 Web/Bot，无需重装子机）")
		_, _ = fmt.Fprintln(out)
	}

	curHost, curPort, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		curHost, curPort = "127.0.0.1", "8443"
	}

	for {
		// Step 1: Web 端配置
		webOn, err := askYesNo("1) 是否开启 Web 网页控制台?", cfg.Web.Enabled)
		if err != nil {
			return fmt.Errorf("读取输入中止: %w", err)
		}
		cfg.Web.Enabled = webOn

		if webOn {
			port, err := ask("   Web 与子机共用监听端口", curPort)
			if err != nil {
				return fmt.Errorf("读取输入中止: %w", err)
			}
			behindProxy, err := askYesNo("   是否通过现有 443 反代访问（选 Y 仅监听 127.0.0.1，不额外开公网端口；选 N 直连 0.0.0.0 并自动启用自签名 TLS）?", curHost == "127.0.0.1")
			if err != nil {
				return fmt.Errorf("读取输入中止: %w", err)
			}
			if behindProxy {
				cfg.Listen = net.JoinHostPort("127.0.0.1", port)
				cfg.TLS.Enabled = false
				cfg.TLS.AutoSelfSigned = false
			} else {
				cfg.Listen = net.JoinHostPort("0.0.0.0", port)
				cfg.TLS.Enabled = true
				cfg.TLS.AutoSelfSigned = true
			}
			cfg.Web.Username, err = ask("   Web 管理员账号", cfg.Web.Username)
			if err != nil {
				return fmt.Errorf("读取输入中止: %w", err)
			}
			passHint := ""
			if cfg.Web.PasswordHash != "" {
				passHint = "留空保持原密码"
			}
			for {
				pw, err := ask("   Web 管理员密码", passHint)
				if err != nil {
					return fmt.Errorf("读取输入中止: %w", err)
				}
				if pw == passHint && cfg.Web.PasswordHash != "" {
					break
				}
				h, hErr := security.HashPassword(pw)
				if hErr != nil {
					_, _ = fmt.Fprintf(out, "   ⚠️  %v，请重新输入\n", hErr)
					continue
				}
				cfg.Web.PasswordHash = h
				break
			}
		} else {
			port, err := ask("   子机 WSS 通讯监听端口", curPort)
			if err != nil {
				return fmt.Errorf("读取输入中止: %w", err)
			}
			behindProxy, err := askYesNo("   是否通过现有 443 反代转发子机 WSS（选 Y 监听 127.0.0.1，不额外开端口；选 N 直连 0.0.0.0 并自动自签名 TLS）?", curHost == "127.0.0.1")
			if err != nil {
				return fmt.Errorf("读取输入中止: %w", err)
			}
			if behindProxy {
				cfg.Listen = net.JoinHostPort("127.0.0.1", port)
				cfg.TLS.Enabled = false
				cfg.TLS.AutoSelfSigned = false
			} else {
				cfg.Listen = net.JoinHostPort("0.0.0.0", port)
				cfg.TLS.Enabled = true
				cfg.TLS.AutoSelfSigned = true
			}
		}

		// Step 2: Telegram Bot 端配置
		_, _ = fmt.Fprintln(out)
		botOn, err := askYesNo("2) 是否开启 Telegram Bot 控制端?（不开 Web 也可独立完成全部操控）", cfg.Telegram.Enabled)
		if err != nil {
			return fmt.Errorf("读取输入中止: %w", err)
		}
		cfg.Telegram.Enabled = botOn

		if botOn {
			tokHint := ""
			if cfg.Telegram.BotToken != "" {
				tokHint = "留空保持原 Token"
			}
			for {
				tok, err := ask("   Telegram Bot Token", tokHint)
				if err != nil {
					return fmt.Errorf("读取输入中止: %w", err)
				}
				if tok == tokHint && cfg.Telegram.BotToken != "" {
					break
				}
				if tok == "" {
					_, _ = fmt.Fprintln(out, "   ⚠️  Bot Token 不能为空")
					continue
				}
				cfg.Telegram.BotToken = tok
				break
			}

			var defIDs []string
			for _, id := range cfg.Telegram.AdminChatIDs {
				defIDs = append(defIDs, strconv.FormatInt(id, 10))
			}
			for {
				rawIDs, err := ask("   Admin Chat ID（多个用逗号分隔，严格白名单）", strings.Join(defIDs, ","))
				if err != nil {
					return fmt.Errorf("读取输入中止: %w", err)
				}
				var parsed []int64
				for _, p := range strings.Split(rawIDs, ",") {
					p = strings.TrimSpace(p)
					if p == "" {
						continue
					}
					if n, pErr := strconv.ParseInt(p, 10, 64); pErr == nil {
						parsed = append(parsed, n)
					}
				}
				if len(parsed) == 0 {
					_, _ = fmt.Fprintln(out, "   ⚠️  至少输入一个有效的数字 Chat ID")
					continue
				}
				cfg.Telegram.AdminChatIDs = parsed
				break
			}
		}

		if !cfg.Web.Enabled && !cfg.Telegram.Enabled {
			_, _ = fmt.Fprint(out, "\n⛔ Web 面板与 Telegram Bot 不能同时关闭，请至少开启一个控制入口！\n\n")
			continue
		}
		break
	}

	if cfg.Auth.WebToken == "" {
		cfg.Auth.WebToken, _ = security.GenerateSecretHex(24)
	}
	cfg.ApplyDefaults()

	if err := config.SaveYAMLAtomic(*cfgPath, cfg); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}

	_, _ = fmt.Fprintf(out, "\n✅ 配置已安全保存至 %s (权限 0600)\n", *cfgPath)
	_, _ = fmt.Fprintf(out, "   • 监听地址: %s (自签名 TLS: %v)\n", cfg.Listen, cfg.TLS.AutoSelfSigned)
	_, _ = fmt.Fprintf(out, "   • Web 面板: %v (账号: %s)\n", cfg.Web.Enabled, cfg.Web.Username)
	_, _ = fmt.Fprintf(out, "   • TG Bot 端: %v\n", cfg.Telegram.Enabled)
	_, _ = fmt.Fprintf(out, "\n🚀 启动中枢命令:\n   omnipulse master --config %s\n", *cfgPath)
	_, _ = fmt.Fprintln(out, "💡 以后随时想开关 Web/Bot 或改密码，只需再跑一次 `omnipulse setup` 或直接在 Web 设置 / Bot `/web on|off` 热切换！")
	return nil
}
