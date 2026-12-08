package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// cachedHubConfig persists the latest successfully applied hub subsystem configs on disk
// so the Agent can cold-start critical data-plane services (EasyTier mesh + port forwards,
// Caddy reverse proxy, sing-box, WebDAV drive) on reboot BEFORE Master connectivity is
// established — preventing bootstrap deadlocks when the Agent connects to Master via a
// domain served by its own Caddy/EasyTier gateway.
type cachedHubConfig struct {
	ProtectedLock bool                       `json:"protected_lock"`
	MeshConfig    *protocol.MeshAgentConfig  `json:"mesh_config,omitempty"`
	SiteConfig    *protocol.SiteAgentConfig  `json:"site_config,omitempty"`
	ProxyConfig   *protocol.ProxyAgentConfig `json:"proxy_config,omitempty"`
	DriveConfig   *protocol.DriveAgentConfig `json:"drive_config,omitempty"`
	UpdatedAt     time.Time                  `json:"updated_at"`
}

func (a *Agent) hubCachePath() string {
	if a.cfg.Storage.DataDir == "" {
		return ""
	}
	return filepath.Join(a.cfg.Storage.DataDir, "cached_hub_config.json")
}

func (a *Agent) loadCachedHubConfig() *cachedHubConfig {
	p := a.hubCachePath()
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var c cachedHubConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil
	}
	return &c
}

func (a *Agent) updateCachedHubConfig(mutate func(*cachedHubConfig)) {
	p := a.hubCachePath()
	if p == "" || mutate == nil {
		return
	}
	a.hubCacheMu.Lock()
	defer a.hubCacheMu.Unlock()
	if a.hubCacheClosed {
		return
	}
	if a.runCtx != nil && a.runCtx.Err() != nil {
		return
	}

	var cur cachedHubConfig
	if raw, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(raw, &cur)
	}
	mutate(&cur)
	cur.UpdatedAt = time.Now().UTC()

	_ = os.MkdirAll(a.cfg.Storage.DataDir, 0700)
	if raw, err := json.Marshal(&cur); err == nil {
		tmp := p + ".tmp"
		if os.WriteFile(tmp, raw, 0600) == nil {
			_ = os.Rename(tmp, p)
		}
	}
}

// restoreCachedHubSubsystems cold-starts cached data-plane subsystems from disk before
// the Master WebSocket loop begins dialing. All subsystem Apply methods are idempotent,
// so subsequent Master config_sync pushes become fast no-ops when configs match.
func (a *Agent) restoreCachedHubSubsystems(ctx context.Context) {
	a.hubCacheMu.Lock()
	cached := a.loadCachedHubConfig()
	a.hubCacheMu.Unlock()
	if cached == nil {
		return
	}

	a.hubSyncMu.Lock()
	defer a.hubSyncMu.Unlock()

	a.profMu.Lock()
	a.protectedLock = cached.ProtectedLock
	a.profMu.Unlock()

	restored := make([]string, 0, 4)

	if cached.DriveConfig != nil && a.driveSvc != nil {
		if err := a.driveSvc.Apply(ctx, cached.DriveConfig); err != nil {
			a.logger.Warn("cold-start drive from cache failed", "error", err)
		} else {
			restored = append(restored, "drive")
		}
	}

	if !cached.ProtectedLock {
		if cached.MeshConfig != nil && cached.MeshConfig.Enabled && a.meshMgr != nil {
			// Pass empty masterBaseURL during cold-start so binfetch uses the local binary
			// immediately without hanging on an unreachable Master.
			if err := a.meshMgr.Apply(ctx, cached.MeshConfig, ""); err != nil {
				a.logger.Warn("cold-start mesh from cache failed", "error", err)
			} else {
				restored = append(restored, "mesh")
			}
		}
		if cached.SiteConfig != nil && cached.SiteConfig.Enabled && a.sitesMgr != nil {
			if err := a.sitesMgr.Apply(ctx, cached.SiteConfig); err != nil {
				a.logger.Warn("cold-start sites from cache failed", "error", err)
			} else {
				restored = append(restored, "sites")
			}
		}
		if cached.ProxyConfig != nil && len(cached.ProxyConfig.Inbounds) > 0 && a.proxyMgr != nil {
			a.proxyMgr.SetMasterFetch("", a.cfg.Master.CertSHA256, a.insecureSkipVerify)
			err := a.proxyMgr.Apply(ctx, cached.ProxyConfig)
			a.proxyMgr.SetMasterFetch(a.masterHTTPBase(), a.cfg.Master.CertSHA256, a.insecureSkipVerify)
			if err != nil {
				a.logger.Warn("cold-start proxy from cache failed", "error", err)
			} else {
				restored = append(restored, "proxy")
			}
		}
	}

	if len(restored) > 0 {
		a.logger.Info("cold-started hub subsystems from local cache", "subsystems", restored)
	}
}
