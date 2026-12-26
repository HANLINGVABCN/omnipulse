package agent

import (
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestDetectPlatformEnvFrom(t *testing.T) {
	cases := []struct {
		name       string
		goos       string
		termuxVer  string
		prefix     string
		wslDistro  string
		wslInterop string
		hasInterop bool
		procVer    string
		want       string
	}{
		{"linux_vps", "linux", "", "/usr", "", "", false, "Linux version 6.8.0-generic", "linux"},
		{"termux_env", "linux", "0.118.1", "/data/data/com.termux/files/usr", "", "", false, "Linux version 6.1-android", "termux"},
		{"android_goos", "android", "", "", "", "", false, "", "termux"},
		{"wsl_distro", "linux", "", "", "Ubuntu", "", false, "Linux version 5.15", "wsl"},
		{"wsl_proc_version", "linux", "", "", "", "", false, "Linux version 5.15.153.1-microsoft-standard-WSL2", "wsl"},
		{"darwin", "darwin", "", "", "", "", false, "", "darwin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detectPlatformEnvFrom(tc.goos, tc.termuxVer, tc.prefix, tc.wslDistro, tc.wslInterop, tc.hasInterop, tc.procVer)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEvaluateNodeModulesMatrix(t *testing.T) {
	// 1. Standard Linux VPS root + TUN
	vps := protocol.EvaluateNodeModules(protocol.NodeRoleServer, &protocol.SysMetrics{
		PlatformEnv: "linux", Arch: "amd64", IsRoot: true, HasTun: true, HasNft: true,
	})
	for _, mod := range []string{"mesh", "firewall", "proxy_deploy", "tsubasa", "sites", "docker", "drive", "shellpilot", "ip_care"} {
		if !vps[mod].Supported {
			t.Fatalf("expected linux root VPS to support %s, got unsupported: %s", mod, vps[mod].Reason)
		}
	}

	// 2. Linux non-root without TUN
	nonroot := protocol.EvaluateNodeModules(protocol.NodeRoleServer, &protocol.SysMetrics{
		PlatformEnv: "linux", Arch: "amd64", IsRoot: false, HasTun: false,
	})
	for _, mod := range []string{"mesh", "firewall", "tsubasa"} {
		if nonroot[mod].Supported || nonroot[mod].Reason == "" {
			t.Fatalf("expected non-root linux without TUN to mark %s unsupported with reason, got %+v", mod, nonroot[mod])
		}
	}
	if !nonroot["proxy_deploy"].Supported || !nonroot["drive"].Supported {
		t.Fatalf("expected non-root linux to still support proxy_deploy (sing-box >1024) and drive")
	}

	// 3. WSL2 with root + Docker Desktop, role=device
	wsl := protocol.EvaluateNodeModules(protocol.NodeRoleDevice, &protocol.SysMetrics{
		PlatformEnv: "wsl", Arch: "amd64", IsRoot: true, HasTun: true, HasDocker: true,
	})
	if wsl["firewall"].Supported {
		t.Fatalf("WSL2 must never mark firewall supported")
	}
	if wsl["proxy_deploy"].Supported || wsl["tsubasa"].Supported || wsl["sites"].Supported {
		t.Fatalf("WSL2 device should hide proxy_deploy/tsubasa/sites")
	}
	if !wsl["mesh"].Supported || !wsl["docker"].Supported || !wsl["shellpilot"].Supported || !wsl["drive"].Supported {
		t.Fatalf("WSL2 with root+tun+docker should support mesh/docker/shellpilot/drive, got %+v", wsl)
	}

	// 4. macOS non-root without Docker
	mac := protocol.EvaluateNodeModules(protocol.NodeRoleDevice, &protocol.SysMetrics{
		PlatformEnv: "darwin", Arch: "arm64", IsRoot: false, HasTun: false, HasDocker: false,
	})
	for _, mod := range []string{"mesh", "firewall", "proxy_deploy", "tsubasa", "sites", "docker"} {
		if mac[mod].Supported {
			t.Fatalf("macOS non-root without docker should hide %s", mod)
		}
	}
	if !mac["shellpilot"].Supported || !mac["drive"].Supported {
		t.Fatalf("macOS should support shellpilot & drive")
	}

	// 5. Android Termux
	tmx := protocol.EvaluateNodeModules(protocol.NodeRoleDevice, &protocol.SysMetrics{
		PlatformEnv: "termux", Arch: "arm64", IsRoot: false, HasTun: false,
	})
	for _, mod := range []string{"mesh", "firewall", "proxy_deploy", "tsubasa", "sites", "docker"} {
		if tmx[mod].Supported || tmx[mod].Reason == "" {
			t.Fatalf("Termux must mark %s unsupported with reason, got %+v", mod, tmx[mod])
		}
	}
	if !tmx["shellpilot"].Supported || !tmx["drive"].Supported || !tmx["ip_care"].Supported {
		t.Fatalf("Termux should support shellpilot, drive, and ip_care")
	}
}

func TestIsAndroidSystemLinker(t *testing.T) {
	for _, p := range []string{
		"/apex/com.android.runtime/bin/linker64",
		"/system/bin/linker64",
		"/system/bin/linker",
	} {
		if !isAndroidSystemLinker(p) {
			t.Fatalf("expected %q to be detected as Android system linker", p)
		}
	}
	for _, p := range []string{
		"/data/data/com.termux/files/home/.omnipulse/omnipulse",
		"/var/lib/omnipulse/omnipulse",
		"/usr/local/bin/omnipulse",
	} {
		if isAndroidSystemLinker(p) {
			t.Fatalf("did not expect %q to be detected as Android system linker", p)
		}
	}
}
