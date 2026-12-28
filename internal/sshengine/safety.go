package sshengine

import (
	"path"
	"regexp"
	"strings"
)

// SafetyCheckResult classifies a shell command as "block", "auto" (safe read-only), or "ask" (needs approval).
type SafetyCheckResult struct {
	Mode   string `json:"mode"` // "block" | "auto" | "ask"
	Reason string `json:"reason"`
}

type blacklistRule struct {
	re     *regexp.Regexp
	reason string
}

var commandBlacklist = []blacklistRule{
	{regexp.MustCompile(`(?:^|[^0-9A-Za-z_])rm\s+(?:-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+/(?:\s|$)`), "递归强删根目录"},
	{regexp.MustCompile(`mkfs(?:\.[0-9A-Za-z_]+)?(?:$|[^0-9A-Za-z_])`), "格式化文件系统"},
	{regexp.MustCompile(`(?:^|[^0-9A-Za-z_])dd(?:$|[^0-9A-Za-z_])[^|;&]*(?:^|[^0-9A-Za-z_])of=\s*/dev/(?:sd|vd|nvme|hd|mmcblk)`), "直接写入块设备"},
	{regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`), "fork 炸弹"},
	{regexp.MustCompile(`(?:^|[^0-9A-Za-z_])chmod\s+-R\s+777\s+/(?:\s|$)`), "全盘 777 权限"},
	{regexp.MustCompile(`>\s*/dev/(?:sd|vd|nvme|hd|mmcblk)`), "覆写块设备"},
}

var shellMetaRe = regexp.MustCompile("[|;&`$><(){}\\r\\n\\x00]")

var readOnlyQueryPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^hostname(?:\s+(?:-[adfisAIy]+|--(?:alias|domain|fqdn|long|ip-address|all-ip-addresses|all-fqdns|short|nis|yp)))*$`),
	regexp.MustCompile(`^date(?:\s+(?:-u|-R|--utc|--universal|--rfc-email))*(?:\s+\+\S*)?$`),
	regexp.MustCompile(`^sysctl(?:\s+(?:-[aAbneNq]+|--(?:all|binary|names|values|ignore|quiet)|[A-Za-z0-9_][A-Za-z0-9_./-]*))*$`),
	regexp.MustCompile(`^ip\s+(?:a|addr|address|r|route)(?:\s+(?:show|list)(?:\s+.*)?)?$`),
	regexp.MustCompile(`^ss(?:\s+(?:-[046aefhilnoprtuxz]+|--(?:tcp|udp|unix|all|listening|numeric|processes|extended|summary|ipv4|ipv6)))*$`),
	regexp.MustCompile(`^rpm\s+-qa$`),
	regexp.MustCompile(`^dpkg\s+-l(?:\s+[^-\s]\S*)*$`),
}

var (
	journalctlShortRe = regexp.MustCompile(`^-[abcefgklmnoqrtuxDFINOSUT]+$`)
	journalctlLongRe  = regexp.MustCompile(`^--(?:all|boot|cursor|directory|pager-end|follow|field|grep|dmesg|full|merge|lines|output|quiet|reverse|unit|user-unit|since|until|priority|identifier|no-pager|no-hostname|utc|system|user|disk-usage|list-boots|show-cursor|file)(?:=.*)?$`)
)

var readOnlyWhitelist = []string{
	"ls", "pwd", "whoami", "id", "uname", "uptime", "df", "free",
	"cat", "head", "tail", "ps", "lsblk", "vmstat", "iostat", "stat", "wc", "du",
	"nproc", "lscpu", "grep", "netstat", "systemctl status",
	"top -bn1", "cat /proc",
}

func isReadOnlyQuery(cmd string) bool {
	if strings.ContainsAny(cmd, `'"\`) {
		return false
	}
	for _, p := range readOnlyQueryPatterns {
		if p.MatchString(cmd) {
			return true
		}
	}
	words := strings.Fields(cmd)
	if len(words) == 0 || words[0] != "journalctl" {
		return false
	}
	for _, w := range words[1:] {
		if strings.HasPrefix(w, "-") && !journalctlShortRe.MatchString(w) && !journalctlLongRe.MatchString(w) {
			return false
		}
	}
	return true
}

// CheckCommandSafety enforces the three-tier command policy: blacklist -> block, pure read-only -> auto, else -> ask.
func CheckCommandSafety(cmd string) SafetyCheckResult {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return SafetyCheckResult{Mode: "block", Reason: "空命令"}
	}
	for _, rule := range commandBlacklist {
		if rule.re.MatchString(c) {
			return SafetyCheckResult{Mode: "block", Reason: rule.reason}
		}
	}
	whitelisted := false
	for _, w := range readOnlyWhitelist {
		if c == w || strings.HasPrefix(c, w+" ") {
			whitelisted = true
			break
		}
	}
	if !shellMetaRe.MatchString(c) && (isReadOnlyQuery(c) || whitelisted) {
		return SafetyCheckResult{Mode: "auto"}
	}
	return SafetyCheckResult{Mode: "ask"}
}

var (
	pemPrivateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	authHeaderRe    = regexp.MustCompile(`(?i)(\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)([^\s"'\r\n]{6,})`)
	kvSecretRe      = regexp.MustCompile(`(?im)(^|[\s,{])(["']?(?:secret|session_secret|master_secret|agent_secret|client_secret|webhook_secret|jwt_secret|signing_secret|api_?key|access_?token|refresh_?token|auth_?token|bot_?token|bearer_?token|token|private_?key|signing_?key|encryption_?key|password|passwd|passphrase)["']?\s*[:=]\s*)(["']?)([^\s,"'}\]\r\n]{4,})(["']?)`)
	cliSecretFlagRe = regexp.MustCompile(`(?i)((?:^|\s)--(?:secret|token|password|passwd|passphrase|api-key|apikey|auth-token|access-token)(?:=|\s+))(["']?)([^\s"'\r\n]{4,})(["']?)`)
)

// IsBlockedSecretFilePath reports whether a remote path points directly to a pure credential/private-key file
// that the built-in AI should never read via vps_read_file.
func IsBlockedSecretFilePath(raw string) bool {
	p := path.Clean("/" + strings.TrimSpace(raw))
	low := strings.ToLower(p)
	base := path.Base(low)

	switch low {
	case "/etc/shadow", "/etc/gshadow", "/etc/master.passwd":
		return true
	}
	if base == ".secret.key" || strings.HasSuffix(base, ".secret.key") || base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" {
		return true
	}
	if strings.Contains(low, "/.ssh/") {
		if strings.HasSuffix(base, ".pub") || base == "config" || base == "known_hosts" || base == "authorized_keys" {
			return false
		}
		if strings.HasPrefix(base, "id_") || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.Contains(base, "private") {
			return true
		}
	}
	if strings.HasSuffix(base, ".key") && (strings.Contains(low, "/omnipulse") || strings.Contains(low, "/.omnipulse") || strings.Contains(low, "/private/")) {
		return true
	}
	return false
}

func isBenignSecretPlaceholder(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	switch lv {
	case "", "true", "false", "null", "nil", "none", "yes", "no", "on", "off", "0", "1",
		"[redacted]", "redacted", "<redacted>", "***", "...", "changeme", "example":
		return true
	}
	if strings.HasPrefix(lv, "$") || strings.HasPrefix(lv, "{{") || strings.HasPrefix(lv, "<") && strings.HasSuffix(lv, ">") {
		return true
	}
	return false
}

// RedactSecretsForAI scrubs private keys, bearer tokens, and secret key-value fields before tool outputs
// are persisted into chat history or sent to third-party LLM APIs.
func RedactSecretsForAI(text string) string {
	if text == "" {
		return text
	}
	out := pemPrivateKeyRe.ReplaceAllString(text, "[REDACTED PRIVATE KEY]")
	out = authHeaderRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = kvSecretRe.ReplaceAllStringFunc(out, func(match string) string {
		sub := kvSecretRe.FindStringSubmatch(match)
		if len(sub) < 6 {
			return match
		}
		val := sub[4]
		if isBenignSecretPlaceholder(val) {
			return match
		}
		return sub[1] + sub[2] + sub[3] + "[REDACTED]" + sub[5]
	})
	out = cliSecretFlagRe.ReplaceAllStringFunc(out, func(match string) string {
		sub := cliSecretFlagRe.FindStringSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		val := sub[3]
		if isBenignSecretPlaceholder(val) {
			return match
		}
		return sub[1] + sub[2] + "[REDACTED]" + sub[4]
	})
	return out
}

// RedactPayloadForAI clones and redacts text-bearing fields in structured tool output payloads
// prior to JSON serialization for the AI conversation loop.
func RedactPayloadForAI(v any) any {
	switch x := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			switch k {
			case "stdout", "stderr", "content", "before", "after", "output", "error", "message":
				if s, ok := val.(string); ok {
					cp[k] = RedactSecretsForAI(s)
				} else {
					cp[k] = val
				}
			case "results":
				cp[k] = RedactPayloadForAI(val)
			default:
				cp[k] = val
			}
		}
		return cp
	case []map[string]any:
		cp := make([]map[string]any, len(x))
		for i, item := range x {
			if m, ok := RedactPayloadForAI(item).(map[string]any); ok {
				cp[i] = m
			} else {
				cp[i] = item
			}
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = RedactPayloadForAI(item)
		}
		return cp
	default:
		return v
	}
}
