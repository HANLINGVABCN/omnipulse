package main

import (
	"bufio"
	"flag"
	"fmt"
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
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	cfgPath := fs.String("config", "./configs/master.yaml", "path to master.yaml to create or update")
	_ = fs.Parse(args)

	reader := bufio.NewReader(os.Stdin)
	ask := func(prompt, def string) string {
		if def != "" {
			fmt.Printf("%s [%s]: ", prompt, def)
		} else {
			fmt.Printf("%s: ", prompt)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}
	askYesNo := func(prompt string, defYes bool) bool {
		hint := "Y/n"
		if !defYes {
			hint = "y/N"
		}
		ans := strings.ToLower(ask(prompt+" ("+hint+")", ""))
		if ans == "" {
			return defYes
		}
		return ans == "y" || ans == "yes" || ans == "1"
	}

	var cfg config.MasterConfig
	if existing, err := config.LoadMasterConfig(*cfgPath); err == nil {
		cfg = *existing
		fmt.Printf("🔄 检测到已有配置 %s，进入增量修改模式（直接回车保留原值，所有子机档案与密钥不受影响）\n\n", *cfgPath)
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
		fmt.Println("🛡️  OmniPulse 中枢交互式配置向导（随时可重跑切换 Web/Bot，无需重装子机）")
		fmt.Println()
	}

	curHost, curPort, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		curHost, curPort = "127.0.0.1", "8443"
	}

	for {
		// Step 1: Web 端配置
		webOn := askYesNo("1) 是否开启 Web 网页控制台?", cfg.Web.Enabled)
		cfg.Web.Enabled = webOn

		if webOn {
			port := ask("   Web 与子机共用监听端口", curPort)
			behindProxy := askYesNo("   是否通过现有 443 反代访问（选 Y 仅监听 127.0.0.1，不额外开公网端口；选 N 直连 0.0.0.0 并自动启用自签名 TLS）?", curHost == "127.0.0.1")
			if behindProxy {
				cfg.Listen = net.JoinHostPort("127.0.0.1", port)
				cfg.TLS.Enabled = false
				cfg.TLS.AutoSelfSigned = false
			} else {
				cfg.Listen = net.JoinHostPort("0.0.0.0", port)
				cfg.TLS.Enabled = true
				cfg.TLS.AutoSelfSigned = true
			}
			cfg.Web.Username = ask("   Web 管理员账号", cfg.Web.Username)
			passHint := ""
			if cfg.Web.PasswordHash != "" {
				passHint = "留空保持原密码"
			}
			for {
				pw := ask("   Web 管理员密码", passHint)
				if pw == passHint && cfg.Web.PasswordHash != "" {
					break
				}
				h, hErr := security.HashPassword(pw)
				if hErr != nil {
					fmt.Printf("   ⚠️  %v，请重新输入\n", hErr)
					continue
				}
				cfg.Web.PasswordHash = h
				break
			}
		} else {
			port := ask("   子机 WSS 通讯监听端口", curPort)
			behindProxy := askYesNo("   是否通过现有 443 反代转发子机 WSS（选 Y 监听 127.0.0.1，不额外开端口；选 N 直连 0.0.0.0 并自动自签名 TLS）?", curHost == "127.0.0.1")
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
		fmt.Println()
		botOn := askYesNo("2) 是否开启 Telegram Bot 控制端?（不开 Web 也可独立完成全部操控）", cfg.Telegram.Enabled)
		cfg.Telegram.Enabled = botOn

		if botOn {
			tokHint := ""
			if cfg.Telegram.BotToken != "" {
				tokHint = "留空保持原 Token"
			}
			for {
				tok := ask("   Telegram Bot Token", tokHint)
				if tok == tokHint && cfg.Telegram.BotToken != "" {
					break
				}
				if tok == "" {
					fmt.Println("   ⚠️  Bot Token 不能为空")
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
				rawIDs := ask("   Admin Chat ID（多个用逗号分隔，严格白名单）", strings.Join(defIDs, ","))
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
					fmt.Println("   ⚠️  至少输入一个有效的数字 Chat ID")
					continue
				}
				cfg.Telegram.AdminChatIDs = parsed
				break
			}
		}

		if !cfg.Web.Enabled && !cfg.Telegram.Enabled {
			fmt.Print("\n⛔ Web 面板与 Telegram Bot 不能同时关闭，请至少开启一个控制入口！\n\n")
			continue
		}
		break
	}

	if cfg.Auth.WebToken == "" {
		cfg.Auth.WebToken, _ = security.GenerateSecretHex(24)
	}
	cfg.ApplyDefaults()

	if err := config.SaveYAMLAtomic(*cfgPath, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "❌ 保存配置失败: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\n✅ 配置已安全保存至 %s (权限 0600)\n", *cfgPath)
	fmt.Printf("   • 监听地址: %s (自签名 TLS: %v)\n", cfg.Listen, cfg.TLS.AutoSelfSigned)
	fmt.Printf("   • Web 面板: %v (账号: %s)\n", cfg.Web.Enabled, cfg.Web.Username)
	fmt.Printf("   • TG Bot 端: %v\n", cfg.Telegram.Enabled)
	fmt.Printf("\n🚀 启动中枢命令:\n   omnipulse master --config %s\n", *cfgPath)
	fmt.Println("💡 以后随时想开关 Web/Bot 或改密码，只需再跑一次 `omnipulse setup` 或直接在 Web 设置 / Bot `/web on|off` 热切换！")
}
