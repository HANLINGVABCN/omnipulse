package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/docker"
	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/mesh"
	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/sites"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
)

func (a *Agent) initHubSubsystems(opts Options) {
	if a.sysMetrics == nil {
		a.sysMetrics = NewMetricsCollector()
	}
	if a.procCollector == nil {
		a.procCollector = NewProcessCollector()
	}
	a.sysMetrics.SetBinDir(filepath.Join(a.cfg.Storage.DataDir, "bin"))
	if a.meshMgr == nil {
		a.meshMgr = mesh.NewManager(a.cfg.NodeID, a.cfg.Storage.DataDir, a.logger)
	}
	a.meshMgr.SetFetchTLS(a.cfg.Master.CertSHA256, a.insecureSkipVerify)
	if a.fwCtrl == nil {
		a.fwCtrl = firewall.NewAgentController(opts.FirewallDriver, a.logger)
	}
	if a.cfg.Storage.DataDir != "" {
		a.fwCtrl.SetStateFile(filepath.Join(a.cfg.Storage.DataDir, "fw_applied_state.json"))
	}
	a.fwCtrl.SetOnRollback(func() {
		_ = a.sendHeartbeat()
	})
	if a.fwSensor == nil {
		a.fwSensor = firewall.NewSensorAnalyzer(a.cfg.NodeID)
	}
	if a.driveSvc == nil {
		a.driveSvc = drive.NewService(a.cfg.Storage.DataDir, a.logger)
	}
	a.driveSvc.SetMeshRPCSecret(a.cfg.Master.Secret)
	a.meshMgr.SetOnStateChange(func(running bool, meshIP string) {
		a.driveSvc.ReconcileWebDAV(running, meshIP)
		_ = a.sendHeartbeat()
	})
	if a.proxyMgr == nil {
		a.proxyMgr = proxydeploy.NewManager(a.cfg.Storage.DataDir, a.logger)
	}
	a.proxyMgr.SetMasterFetch(a.masterHTTPBase(), a.cfg.Master.CertSHA256, a.insecureSkipVerify)
	if a.dockerMgr == nil {
		a.dockerMgr = docker.NewManager(a.cfg.Storage.DataDir, a.logger)
	}
	if a.sitesMgr == nil {
		a.sitesMgr = sites.NewManager(a.cfg.Storage.DataDir, a.logger)
	}
	a.sitesMgr.SetMasterFetch(a.masterHTTPBase(), a.cfg.Master.CertSHA256, a.insecureSkipVerify)
	a.sitesMgr.SetOnHealthUpdated(func() {
		go func() { _ = a.sendHeartbeat() }()
	})
}

func (a *Agent) isProtectedLocked() bool {
	a.profMu.RLock()
	defer a.profMu.RUnlock()
	return a.protectedLock
}

func (a *Agent) applyHubConfigSync(ctx context.Context, p protocol.ConfigSyncPayload) {
	a.hubSyncMu.Lock()
	defer a.hubSyncMu.Unlock()

	a.profMu.Lock()
	a.protectedLock = p.ProtectedLock
	a.capabilities = p.Capabilities
	a.profMu.Unlock()

	if len(p.SSHPublicKeys) > 0 {
		user := strings.TrimSpace(p.SSHUser)
		if user == "" || user == "auto" {
			user = "current"
		}
		if err := sshmgmt.InjectAuthorizedKey(user, p.SSHPublicKeys); err != nil {
			if user != "current" {
				if err2 := sshmgmt.InjectAuthorizedKey("current", p.SSHPublicKeys); err2 != nil {
					a.logger.Warn("inject ssh key failed", "user", user, "error", err, "fallback_error", err2)
				}
			} else {
				a.logger.Warn("inject ssh key failed", "error", err)
			}
		}
	}

	// Only pause briefly to smooth CPU/Swap spikes when the preceding subsystem actually did heavy work (>150ms),
	// keeping fast no-op/cached syncs instantaneous.
	breatheIfHeavy := func(started time.Time) {
		if time.Since(started) < 150*time.Millisecond {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(600 * time.Millisecond):
		}
	}

	var (
		cacheDrive *protocol.DriveAgentConfig
		cacheMesh  *protocol.MeshAgentConfig
		cacheProxy *protocol.ProxyAgentConfig
		cacheSite  *protocol.SiteAgentConfig
	)

	if p.DriveConfig != nil {
		t0 := time.Now()
		if err := a.driveSvc.Apply(ctx, p.DriveConfig); err != nil {
			a.logger.Warn("drive apply error", "error", err)
		} else {
			cp := *p.DriveConfig
			cacheDrive = &cp
		}
		breatheIfHeavy(t0)
	}

	if !p.ProtectedLock {
		if p.FirewallConfig != nil {
			t0 := time.Now()
			if p.FirewallConfig.BanPolicy != nil && a.fwSensor != nil {
				a.fwSensor.SetPolicy(*p.FirewallConfig.BanPolicy)
				a.reconcileCustomJails(p.FirewallConfig.BanPolicy.CustomJails)
			}
			if err := a.fwCtrl.Apply(ctx, *p.FirewallConfig); err != nil {
				a.logger.Warn("firewall apply error", "error", err)
			}
			breatheIfHeavy(t0)
		}
		if p.MeshConfig != nil {
			t0 := time.Now()
			if err := a.meshMgr.Apply(ctx, p.MeshConfig, a.masterHTTPBase()); err != nil {
				a.logger.Warn("mesh apply error", "error", err)
			} else {
				cp := *p.MeshConfig
				cacheMesh = &cp
			}
			breatheIfHeavy(t0)
		}
		if p.ProxyConfig != nil {
			t0 := time.Now()
			if err := a.proxyMgr.Apply(ctx, p.ProxyConfig); err != nil {
				a.logger.Warn("proxy apply error", "error", err)
			} else {
				cp := *p.ProxyConfig
				cacheProxy = &cp
			}
			breatheIfHeavy(t0)
		}
		if p.SiteConfig != nil && a.sitesMgr != nil {
			t0 := time.Now()
			if err := a.sitesMgr.Apply(ctx, p.SiteConfig); err != nil {
				a.logger.Warn("sites apply error", "error", err)
			} else {
				cp := *p.SiteConfig
				cacheSite = &cp
			}
			breatheIfHeavy(t0)
		}
	}
	if ctx.Err() == nil && (p.ProtectedLock || cacheDrive != nil || cacheMesh != nil || cacheProxy != nil || cacheSite != nil) {
		a.updateCachedHubConfig(func(c *cachedHubConfig) {
			c.ProtectedLock = p.ProtectedLock
			if cacheDrive != nil {
				c.DriveConfig = cacheDrive
			}
			if cacheMesh != nil {
				c.MeshConfig = cacheMesh
			}
			if cacheProxy != nil {
				c.ProxyConfig = cacheProxy
			}
			if cacheSite != nil {
				c.SiteConfig = cacheSite
			}
		})
	}
	if p.ProtectedLock && p.FirewallConfig != nil && p.FirewallConfig.BanPolicy != nil && a.fwSensor != nil {
		a.fwSensor.SetPolicy(*p.FirewallConfig.BanPolicy)
		a.reconcileCustomJails(p.FirewallConfig.BanPolicy.CustomJails)
	}
}

func (a *Agent) handleHubMessage(ctx context.Context, env protocol.Envelope) bool {
	switch env.Type {
	case protocol.MsgBlacklistDiff:
		var diff protocol.BlacklistDiffPayload
		if err := json.Unmarshal(env.Payload, &diff); err == nil {
			if !a.isProtectedLocked() {
				_ = a.fwCtrl.ApplyBlacklistDiff(ctx, diff)
			}
		}
		return true

	case protocol.MsgRPCRequest:
		var req protocol.RPCRequestPayload
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			return true
		}
		go func() {
			var resp protocol.RPCResponsePayload
			switch req.Service {
			case "drive":
				resp = a.driveSvc.HandleRPC(req)
			case "sys":
				resp = a.handleSysRPC(req)
			case "firewall":
				resp = a.handleFirewallRPC(ctx, req)
			case "docker":
				if a.dockerMgr != nil {
					resp = a.dockerMgr.HandleRPC(ctx, req)
				} else {
					resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "docker manager unavailable"}
				}
			case "sites":
				if a.sitesMgr != nil {
					resp = a.sitesMgr.HandleRPC(ctx, req)
					if resp.OK && req.Method == "uninstall_caddy" {
						a.updateCachedHubConfig(func(c *cachedHubConfig) { c.SiteConfig = nil })
					}
					if resp.OK && (req.Method == "install_caddy" || req.Method == "uninstall_caddy" || req.Method == "upgrade_caddy" || req.Method == "rollback_caddy") {
						go func() { _ = a.sendHeartbeat() }()
					}
				} else {
					resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "sites manager unavailable"}
				}
			case "proxy":
				if req.Method == "uninstall" && a.proxyMgr != nil {
					if err := a.proxyMgr.Uninstall(); err != nil {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: err.Error()}
					} else {
						a.updateCachedHubConfig(func(c *cachedHubConfig) {
							if c.ProxyConfig == nil {
								return
							}
							var kept []protocol.ProxyAgentInbound
							for _, inb := range c.ProxyConfig.Inbounds {
								if inb.Protocol == "tsubasa" {
									kept = append(kept, inb)
								}
							}
							c.ProxyConfig.Inbounds = kept
							if len(kept) == 0 {
								c.ProxyConfig = nil
							}
						})
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, OK: true, BodyBase64: base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`))}
						go func() { _ = a.sendHeartbeat() }()
					}
				} else if req.Method == "tsubasa_uninstall" && a.proxyMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝卸载 Tsubasa"}
					} else if err := a.proxyMgr.UninstallTsubasa(); err != nil {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: err.Error()}
					} else {
						a.updateCachedHubConfig(func(c *cachedHubConfig) {
							if c.ProxyConfig == nil {
								return
							}
							var kept []protocol.ProxyAgentInbound
							for _, inb := range c.ProxyConfig.Inbounds {
								if inb.Protocol == "tsubasa" {
									continue
								}
								kept = append(kept, inb)
							}
							c.ProxyConfig.Inbounds = kept
							if len(kept) == 0 {
								c.ProxyConfig = nil
							}
						})
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, OK: true, BodyBase64: base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`))}
						go func() { _ = a.sendHeartbeat() }()
					}
				} else if req.Method == "test_node" && a.proxyMgr != nil {
					var tReq struct {
						Hops []proxydeploy.CustomHop `json:"hops"`
					}
					rawBody, dErr := base64.StdEncoding.DecodeString(req.BodyBase64)
					if dErr != nil || json.Unmarshal(rawBody, &tReq) != nil || len(tReq.Hops) == 0 {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "invalid test_node payload"}
					} else {
						tCtx, tCancel := context.WithTimeout(ctx, 13*time.Second)
						tRes := a.proxyMgr.TestProxyHops(tCtx, tReq.Hops)
						tCancel()
						outBytes, _ := json.Marshal(tRes)
						resp = protocol.RPCResponsePayload{
							RequestID:  req.RequestID,
							OK:         true,
							BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
						}
					}
				} else if req.Method == "tsubasa_upgrade" && a.proxyMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝热更 Tsubasa 内核"}
					} else {
						uCtx, uCancel := context.WithTimeout(ctx, 180*time.Second)
						info, uErr := a.proxyMgr.UpgradeTsubasa(uCtx)
						uCancel()
						go func() { _ = a.sendHeartbeat() }()
						if uErr != nil {
							resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: uErr.Error()}
						} else {
							outBytes, _ := json.Marshal(map[string]any{"ok": true, "info": info})
							resp = protocol.RPCResponsePayload{
								RequestID:  req.RequestID,
								OK:         true,
								BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
							}
						}
					}
				} else if req.Method == "tsubasa_rollback" && a.proxyMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝回滚 Tsubasa 内核"}
					} else {
						rCtx, rCancel := context.WithTimeout(ctx, 30*time.Second)
						info, rErr := a.proxyMgr.RollbackTsubasa(rCtx)
						rCancel()
						go func() { _ = a.sendHeartbeat() }()
						if rErr != nil {
							resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: rErr.Error()}
						} else {
							outBytes, _ := json.Marshal(map[string]any{"ok": true, "info": info})
							resp = protocol.RPCResponsePayload{
								RequestID:  req.RequestID,
								OK:         true,
								BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
							}
						}
					}
				} else if req.Method == "singbox_upgrade" && a.proxyMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝热更 sing-box 内核"}
					} else {
						uCtx, uCancel := context.WithTimeout(ctx, 180*time.Second)
						info, uErr := a.proxyMgr.UpgradeSingBox(uCtx)
						uCancel()
						go func() { _ = a.sendHeartbeat() }()
						if uErr != nil {
							resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: uErr.Error()}
						} else {
							outBytes, _ := json.Marshal(map[string]any{"ok": true, "info": info})
							resp = protocol.RPCResponsePayload{
								RequestID:  req.RequestID,
								OK:         true,
								BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
							}
						}
					}
				} else if req.Method == "singbox_rollback" && a.proxyMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝回滚 sing-box 内核"}
					} else {
						rCtx, rCancel := context.WithTimeout(ctx, 30*time.Second)
						info, rErr := a.proxyMgr.RollbackSingBox(rCtx)
						rCancel()
						go func() { _ = a.sendHeartbeat() }()
						if rErr != nil {
							resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: rErr.Error()}
						} else {
							outBytes, _ := json.Marshal(map[string]any{"ok": true, "info": info})
							resp = protocol.RPCResponsePayload{
								RequestID:  req.RequestID,
								OK:         true,
								BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
							}
						}
					}
				} else {
					resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "unknown proxy rpc method"}
				}
			case "mesh":
				if req.Method == "uninstall" && a.meshMgr != nil {
					if err := a.meshMgr.Uninstall(); err != nil {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: err.Error()}
					} else {
						a.updateCachedHubConfig(func(c *cachedHubConfig) { c.MeshConfig = nil })
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, OK: true, BodyBase64: base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`))}
						go func() { _ = a.sendHeartbeat() }()
					}
				} else if req.Method == "upgrade" && a.meshMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝热更 EasyTier 内核"}
					} else {
						uCtx, uCancel := context.WithTimeout(ctx, 180*time.Second)
						info, uErr := a.meshMgr.UpgradeAndVerify(uCtx)
						uCancel()
						go func() { _ = a.sendHeartbeat() }()
						if uErr != nil {
							resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: uErr.Error()}
						} else {
							outBytes, _ := json.Marshal(map[string]any{"ok": true, "info": info})
							resp = protocol.RPCResponsePayload{
								RequestID:  req.RequestID,
								OK:         true,
								BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
							}
						}
					}
				} else if req.Method == "rollback" && a.meshMgr != nil {
					if a.isProtectedLocked() {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "节点已开启高敏保护锁，拒绝回滚 EasyTier 内核"}
					} else {
						rCtx, rCancel := context.WithTimeout(ctx, 30*time.Second)
						info, rErr := a.meshMgr.Rollback(rCtx)
						rCancel()
						go func() { _ = a.sendHeartbeat() }()
						if rErr != nil {
							resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: rErr.Error()}
						} else {
							outBytes, _ := json.Marshal(map[string]any{"ok": true, "info": info})
							resp = protocol.RPCResponsePayload{
								RequestID:  req.RequestID,
								OK:         true,
								BodyBase64: base64.StdEncoding.EncodeToString(outBytes),
							}
						}
					}
				} else {
					resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "unknown mesh rpc method"}
				}
			case "uptime":
				if req.Method == "check" {
					var uReq probe.UptimeCheckRequest
					if err := json.Unmarshal([]byte(req.Params["req_json"]), &uReq); err != nil {
						resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "invalid uptime check payload"}
					} else {
						uRes := probe.RunUptimeCheck(ctx, uReq)
						rawOut, _ := json.Marshal(uRes)
						resp = protocol.RPCResponsePayload{
							RequestID:  req.RequestID,
							OK:         true,
							BodyBase64: base64.StdEncoding.EncodeToString(rawOut),
						}
					}
				} else {
					resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "unknown uptime rpc method"}
				}
			case "backup":
				resp = a.handleBackupRPC(req)
			default:
				resp = protocol.RPCResponsePayload{RequestID: req.RequestID, Error: "unknown rpc service"}
			}
			_ = a.sendMessage(protocol.MsgRPCResponse, req.RequestID, resp)
		}()
		return true

	case protocol.MsgTunnelFrame:
		var frame protocol.TunnelFramePayload
		if err := json.Unmarshal(env.Payload, &frame); err == nil && a.tunnels != nil {
			a.tunnels.HandleFrame(ctx, frame)
		}
		return true
	}
	return false
}

func (a *Agent) handleHubCommand(ctx context.Context, cmdID string, cmd protocol.CommandPayload) bool {
	ack := func(ok bool, msg string) {
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: ok, Message: msg,
		})
	}
	guardProtected := func() bool {
		if a.isProtectedLocked() {
			ack(false, "node has protected_lock enabled: network/firewall/proxy mutations refused")
			return true
		}
		return false
	}

	switch cmd.Action {
	case protocol.CmdMeshApply:
		if guardProtected() {
			return true
		}
		var cfg protocol.MeshAgentConfig
		if err := json.Unmarshal([]byte(cmd.Params["config_json"]), &cfg); err != nil {
			ack(false, "invalid mesh config: "+err.Error())
			return true
		}
		if err := a.meshMgr.Apply(ctx, &cfg, a.masterHTTPBase()); err != nil {
			ack(false, err.Error())
			return true
		}
		cfgCopy := cfg
		a.updateCachedHubConfig(func(c *cachedHubConfig) { c.MeshConfig = &cfgCopy })
		_ = a.sendHeartbeat()
		ack(true, "mesh applied")
		return true

	case protocol.CmdFirewallApply:
		if guardProtected() {
			return true
		}
		var spec protocol.FirewallAgentConfig
		if err := json.Unmarshal([]byte(cmd.Params["config_json"]), &spec); err != nil {
			ack(false, "invalid firewall spec: "+err.Error())
			return true
		}
		if spec.BanPolicy != nil && a.fwSensor != nil {
			a.fwSensor.SetPolicy(*spec.BanPolicy)
			a.reconcileCustomJails(spec.BanPolicy.CustomJails)
		}
		if err := a.fwCtrl.Apply(ctx, spec); err != nil {
			ack(false, err.Error())
			return true
		}
		_ = a.sendHeartbeat()
		ack(true, "firewall applied")
		return true

	case protocol.CmdFirewallCommit:
		var rev int64
		if raw := cmd.Params["revision"]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &rev)
		}
		ok := a.fwCtrl.Commit(rev)
		_ = a.sendHeartbeat()
		ack(ok, "firewall commit processed")
		return true

	case protocol.CmdFirewallRollback:
		if guardProtected() {
			return true
		}
		if err := a.fwCtrl.Rollback(ctx); err != nil {
			ack(false, err.Error())
			return true
		}
		_ = a.sendHeartbeat()
		ack(true, "firewall rolled back")
		return true

	case protocol.CmdFirewallDisable:
		if guardProtected() {
			return true
		}
		if err := a.fwCtrl.Disable(ctx); err != nil {
			ack(false, err.Error())
			return true
		}
		_ = a.sendHeartbeat()
		ack(true, "firewall disabled")
		return true

	case protocol.CmdDriveApply:
		var cfg protocol.DriveAgentConfig
		if err := json.Unmarshal([]byte(cmd.Params["config_json"]), &cfg); err != nil {
			ack(false, "invalid drive config: "+err.Error())
			return true
		}
		if err := a.driveSvc.Apply(ctx, &cfg); err != nil {
			ack(false, err.Error())
			return true
		}
		cfgCopy := cfg
		a.updateCachedHubConfig(func(c *cachedHubConfig) { c.DriveConfig = &cfgCopy })
		_ = a.sendHeartbeat()
		ack(true, "drive applied")
		return true

	case protocol.CmdProxyApply:
		if guardProtected() {
			return true
		}
		var cfg protocol.ProxyAgentConfig
		if err := json.Unmarshal([]byte(cmd.Params["config_json"]), &cfg); err != nil {
			ack(false, "invalid proxy config: "+err.Error())
			return true
		}
		seq := a.proxyApplySeq.Add(1)
		if err := a.proxyMgr.Apply(ctx, &cfg); err != nil {
			ack(false, err.Error())
			return true
		}
		if a.proxyApplySeq.Load() == seq {
			cfgCopy := cfg
			a.updateCachedHubConfig(func(c *cachedHubConfig) { c.ProxyConfig = &cfgCopy })
		}
		_ = a.sendHeartbeat()
		ack(true, "proxy applied")
		return true

	case protocol.CmdSitesApply:
		if guardProtected() {
			return true
		}
		var cfg protocol.SiteAgentConfig
		if err := json.Unmarshal([]byte(cmd.Params["config_json"]), &cfg); err != nil {
			ack(false, "invalid site config: "+err.Error())
			return true
		}
		if a.sitesMgr == nil {
			ack(false, "sites manager unavailable")
			return true
		}
		if err := a.sitesMgr.Apply(ctx, &cfg); err != nil {
			_ = a.sendHeartbeat()
			ack(false, err.Error())
			return true
		}
		cfgCopy := cfg
		a.updateCachedHubConfig(func(c *cachedHubConfig) { c.SiteConfig = &cfgCopy })
		_ = a.sendHeartbeat()
		ack(true, "sites applied")
		return true

	case protocol.CmdSSHInjectKey:
		var keys []string
		_ = json.Unmarshal([]byte(cmd.Params["keys_json"]), &keys)
		user := cmd.Params["ssh_user"]
		if user == "" {
			user = "current"
		}
		if err := sshmgmt.InjectAuthorizedKey(user, keys); err != nil {
			ack(false, err.Error())
			return true
		}
		ack(true, "ssh key injected")
		return true

	case protocol.CmdSyncBlacklist:
		if guardProtected() {
			return true
		}
		var diff protocol.BlacklistDiffPayload
		if err := json.Unmarshal([]byte(cmd.Params["diff_json"]), &diff); err != nil {
			ack(false, err.Error())
			return true
		}
		if err := a.fwCtrl.ApplyBlacklistDiff(ctx, diff); err != nil {
			ack(false, err.Error())
			return true
		}
		_ = a.sendHeartbeat()
		ack(true, "blacklist synced")
		return true
	}
	return false
}

func (a *Agent) handleSysRPC(req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	okJSON := func(v any) protocol.RPCResponsePayload {
		raw, _ := json.Marshal(v)
		resp.OK = true
		resp.BodyBase64 = base64.StdEncoding.EncodeToString(raw)
		return resp
	}
	switch req.Method {
	case "check_port":
		port, _ := strconv.Atoi(req.Params["port"])
		proto := req.Params["proto"]
		if proto == "" {
			proto = "tcp"
		}
		inUse, detail := checkPortInUse(proto, port)
		return okJSON(map[string]any{
			"proto":  proto,
			"port":   port,
			"in_use": inUse,
			"detail": detail,
		})
	case "listening_ports":
		meshIP := ""
		if a.meshMgr != nil {
			if st := a.meshMgr.Status(); st != nil {
				meshIP = st.MeshIP
			}
		}
		return okJSON(map[string]any{
			"ports": readListeningPorts(meshIP),
		})
	case "security_baseline":
		return okJSON(collectSecurityBaseline(context.Background()))
	case "status_detail":
		if a.sysMetrics == nil {
			a.sysMetrics = NewMetricsCollector()
		}
		if a.procCollector == nil {
			a.procCollector = NewProcessCollector()
		}
		pubV4, pubV6 := "", ""
		a.detectedMu.Lock()
		for _, ipStr := range a.detectedIPs {
			if strings.Contains(ipStr, ":") {
				if pubV6 == "" {
					pubV6 = ipStr
				}
			} else if ipStr != "" {
				if pubV4 == "" {
					pubV4 = ipStr
				}
			}
		}
		a.detectedMu.Unlock()
		sysM := a.sysMetrics.CollectWithPublic(pubV4, pubV6)
		procList := a.procCollector.ListProcesses()
		topCPU, topMem := TopProcesses(procList.Items, 8)
		payload := protocol.NodeStatusDetailPayload{
			CollectedAt: time.Now().UTC(),
			Metrics:     sysM,
			Disks:       a.sysMetrics.CollectDiskPartitions(),
			Interfaces:  a.sysMetrics.CollectNetInterfaces(),
			TCPStates:   CollectTCPStates(),
			TopCPU:      topCPU,
			TopMem:      topMem,
			ProcSummary: procList.Summary,
		}
		return okJSON(payload)
	case "list_processes":
		if a.procCollector == nil {
			a.procCollector = NewProcessCollector()
		}
		return okJSON(a.procCollector.ListProcesses())
	case "process_detail":
		if a.procCollector == nil {
			a.procCollector = NewProcessCollector()
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(req.Params["pid"]))
		detail, err := a.procCollector.GetProcessDetail(pid)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		return okJSON(detail)
	case "process_signal":
		if a.isProtectedLocked() {
			resp.Error = "节点已开启高敏保护锁，拒绝远程终止或操作进程"
			return resp
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(req.Params["pid"]))
		sig := strings.TrimSpace(req.Params["signal"])
		if err := SendProcessSignal(pid, sig); err != nil {
			resp.Error = err.Error()
			return resp
		}
		return okJSON(map[string]any{"ok": true, "pid": pid, "signal": strings.ToUpper(sig)})
	case "systemd_list":
		items, err := ListSystemdServices(context.Background())
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		return okJSON(map[string]any{"items": items})
	case "systemd_action":
		if a.isProtectedLocked() {
			resp.Error = "节点已开启高敏保护锁，拒绝远程控制 Systemd 服务"
			return resp
		}
		msg, err := ControlSystemdService(context.Background(), req.Params["unit"], req.Params["action"])
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		return okJSON(map[string]any{"ok": true, "message": msg})
	case "systemd_logs":
		lines, _ := strconv.Atoi(strings.TrimSpace(req.Params["lines"]))
		logs, err := ReadSystemdLogs(context.Background(), req.Params["unit"], lines)
		if err != nil {
			resp.Error = err.Error()
			return resp
		}
		return okJSON(map[string]any{"unit": req.Params["unit"], "logs": logs})
	default:
		resp.Error = "unknown sys rpc method: " + req.Method
		return resp
	}
}

func (a *Agent) handleFirewallRPC(ctx context.Context, req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	okJSON := func(v any) protocol.RPCResponsePayload {
		raw, _ := json.Marshal(v)
		resp.OK = true
		resp.BodyBase64 = base64.StdEncoding.EncodeToString(raw)
		return resp
	}
	switch req.Method {
	case "preflight":
		var spec protocol.FirewallAgentConfig
		if err := json.Unmarshal([]byte(req.Params["config_json"]), &spec); err != nil {
			resp.Error = "invalid firewall spec: " + err.Error()
			return resp
		}
		_, err := a.fwCtrl.Preflight(ctx, spec)
		preview := firewall.RenderNftRulesetPreview(spec)
		if err != nil {
			return okJSON(map[string]any{
				"ok":     false,
				"error":  err.Error(),
				"script": preview,
			})
		}
		return okJSON(map[string]any{
			"ok":     true,
			"script": preview,
		})
	default:
		resp.Error = "unknown firewall rpc method: " + req.Method
		return resp
	}
}

func (a *Agent) masterHTTPBase() string {
	u := strings.TrimSpace(a.cfg.Master.URL)
	u = strings.TrimSuffix(u, "/ws/agent")
	u = strings.Replace(u, "wss://", "https://", 1)
	u = strings.Replace(u, "ws://", "http://", 1)
	return u
}

func (a *Agent) startThreatSensorLoop(ctx context.Context) {
	// Skip Linux-server log/journal threat sensors on Termux, macOS, and WSL2 personal terminals.
	if env := DetectPlatformEnv(); env == "termux" || env == "darwin" || env == "wsl" {
		return
	}
	if a.fwSensor == nil {
		a.fwSensor = firewall.NewSensorAnalyzer(a.cfg.NodeID)
	}
	sCtx, cancel := context.WithCancel(ctx)
	a.jailMu.Lock()
	if a.sensorCancel != nil {
		a.sensorCancel()
	}
	a.sensorCancel = cancel
	a.jailMu.Unlock()

	go a.streamLogSource(
		sCtx,
		[]string{"/var/log/auth.log", "/var/log/secure"},
		[]string{"-f", "-n", "20", "-o", "cat", "-u", "ssh", "-u", "sshd", "-t", "sshd"},
		func(line string) {
			if ev := a.fwSensor.AnalyzeSSHLine(line, time.Now().UTC()); ev != nil {
				_ = a.sendMessage(protocol.MsgThreatEvent, "", ev)
			}
		},
	)
	go a.streamLogSource(
		sCtx,
		[]string{"/var/log/kern.log"},
		[]string{"-k", "-f", "-n", "100", "-o", "cat"},
		func(line string) {
			if ev := a.fwSensor.AnalyzeKernelLogLine(line, time.Now().UTC()); ev != nil {
				_ = a.sendMessage(protocol.MsgThreatEvent, "", ev)
			}
		},
	)
	go a.watchCommonWebLogs(sCtx)
}

var defaultWebAccessLogPaths = []string{
	"/var/log/nginx/access.log",
	"/var/log/openresty/access.log",
	"/var/log/caddy/access.log",
	"/var/log/apache2/access.log",
	"/var/log/httpd/access_log",
}

func (a *Agent) hasCustomJailForSource(path string) bool {
	if a.fwSensor == nil {
		return false
	}
	cleanTarget := filepath.Clean(strings.TrimSpace(path))
	pol := a.fwSensor.Policy()
	for _, j := range pol.CustomJails {
		if j.Enabled && filepath.Clean(strings.TrimSpace(j.Source)) == cleanTarget {
			return true
		}
	}
	return false
}

// watchCommonWebLogs discovers standard Nginx/OpenResty/Caddy/Apache access logs present on the
// host and feeds lines into fwSensor.AnalyzeWebLine so the built-in Web Probe policy works out-of-the-box.
func (a *Agent) watchCommonWebLogs(ctx context.Context) {
	watched := make(map[string]bool)
	scan := func() {
		for _, p := range defaultWebAccessLogPaths {
			if watched[p] {
				continue
			}
			st, err := os.Stat(p)
			if err != nil || st.IsDir() {
				continue
			}
			watched[p] = true
			logPath := p
			go a.tailLogFile(ctx, logPath, func(line string) {
				if a.fwSensor == nil || a.hasCustomJailForSource(logPath) {
					return
				}
				if ev := a.fwSensor.AnalyzeWebLine(line, time.Now().UTC()); ev != nil {
					_ = a.sendMessage(protocol.MsgThreatEvent, "", ev)
				}
			})
		}
	}
	scan()
	tk := time.NewTicker(60 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			scan()
		}
	}
}

func resolveJournalctlBin() string {
	if p, err := exec.LookPath("journalctl"); err == nil {
		return p
	}
	for _, cand := range []string{"/usr/bin/journalctl", "/bin/journalctl"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func (a *Agent) streamLogSource(ctx context.Context, filePaths []string, journalArgs []string, onLine func(string)) {
	for _, p := range filePaths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			a.tailLogFile(ctx, p, onLine)
			return
		}
	}
	if jbin := resolveJournalctlBin(); jbin != "" {
		a.streamJournalctl(ctx, jbin, journalArgs, onLine)
		return
	}
	if len(filePaths) > 0 {
		a.tailLogFile(ctx, filePaths[0], onLine)
	}
}

func (a *Agent) streamJournalctl(ctx context.Context, bin string, args []string, onLine func(string)) {
	for {
		if ctx.Err() != nil {
			return
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		if err := cmd.Start(); err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for sc.Scan() {
			onLine(sc.Text())
		}
		_ = cmd.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (a *Agent) tailLogFile(ctx context.Context, path string, onLine func(string)) {
	var offset int64
	var prevStat os.FileInfo
	if st, err := os.Stat(path); err == nil {
		offset = st.Size()
		prevStat = st
	}
	tk := time.NewTicker(1 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			st, err := os.Stat(path)
			if err != nil {
				continue
			}
			// Detect logrotate both by copytruncate (size < offset) and create/move (inode change).
			if prevStat == nil || !os.SameFile(prevStat, st) || st.Size() < offset {
				offset = 0
				prevStat = st
			}
			if st.Size() == offset {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			if fSt, fErr := f.Stat(); fErr == nil {
				prevStat = fSt
			}
			_, _ = f.Seek(offset, 0)
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
			for sc.Scan() {
				onLine(sc.Text())
			}
			if sc.Err() != nil {
				// Avoid stalling forever on a single malformed >512KB line; jump to EOF.
				offset = st.Size()
			} else if pos, err := f.Seek(0, 1); err == nil {
				offset = pos
			}
			_ = f.Close()
		}
	}
}

// CleanupSubsystems stops managed subprocesses cleanly on shutdown.
func (a *Agent) CleanupSubsystems() {
	a.hubCacheMu.Lock()
	a.hubCacheClosed = true
	a.hubCacheMu.Unlock()
	a.jailMu.Lock()
	if a.jailCancel != nil {
		a.jailCancel()
		a.jailCancel = nil
	}
	a.jailSig = ""
	if a.sensorCancel != nil {
		a.sensorCancel()
		a.sensorCancel = nil
	}
	a.jailMu.Unlock()
	if a.meshMgr != nil {
		a.meshMgr.Stop()
	}
	if a.proxyMgr != nil {
		a.proxyMgr.Stop()
	}
	if a.driveSvc != nil {
		a.driveSvc.Stop()
	}
	if a.sitesMgr != nil {
		a.sitesMgr.Stop()
	}
}

// DetachSubsystemsForOTA stops non-dataplane loops before an in-place OTA syscall.Exec
// while leaving easytier-core (mesh), sing-box (proxy), and caddy (sites) running untouched
// so the newly exec'd Agent adopts them with zero downtime and zero dropped connections.
func (a *Agent) DetachSubsystemsForOTA() {
	a.hubCacheMu.Lock()
	a.hubCacheClosed = true
	a.hubCacheMu.Unlock()
	a.jailMu.Lock()
	if a.jailCancel != nil {
		a.jailCancel()
		a.jailCancel = nil
	}
	a.jailSig = ""
	if a.sensorCancel != nil {
		a.sensorCancel()
		a.sensorCancel = nil
	}
	a.jailMu.Unlock()
	if a.meshMgr != nil {
		a.meshMgr.DetachForOTA()
	}
	if a.proxyMgr != nil {
		a.proxyMgr.DetachForOTA()
	}
	if a.driveSvc != nil {
		a.driveSvc.Stop()
	}
	if a.sitesMgr != nil {
		a.sitesMgr.DetachForOTA()
	}
}

func isHubCommandAction(act protocol.CommandAction) bool {
	switch act {
	case protocol.CmdMeshApply, protocol.CmdFirewallApply, protocol.CmdFirewallCommit,
		protocol.CmdFirewallRollback, protocol.CmdFirewallDisable, protocol.CmdDriveApply, protocol.CmdProxyApply, protocol.CmdSitesApply,
		protocol.CmdSSHInjectKey, protocol.CmdSyncBlacklist:
		return true
	}
	return false
}

var _ = errors.New
var _ = filepath.Join
var _ = exec.Command

func (a *Agent) reconcileCustomJails(jails []protocol.CustomLogJail) {
	a.profMu.RLock()
	alias := a.nodeAlias
	a.profMu.RUnlock()

	active := make([]protocol.CustomLogJail, 0, len(jails))
	for _, j := range jails {
		if j.Enabled && j.MatchesNode(a.cfg.NodeID, alias) && protocol.ValidateCustomJail(j) == nil {
			active = append(active, j)
		}
	}
	sigBytes, _ := json.Marshal(active)
	sig := string(sigBytes)

	a.jailMu.Lock()
	if sig == a.jailSig {
		a.jailMu.Unlock()
		return
	}
	if a.jailCancel != nil {
		a.jailCancel()
		a.jailCancel = nil
	}
	a.jailSig = sig
	if len(active) == 0 || a.runCtx == nil {
		a.jailMu.Unlock()
		return
	}
	jCtx, cancel := context.WithCancel(a.runCtx)
	a.jailCancel = cancel
	a.jailMu.Unlock()

	for _, jail := range active {
		j := jail
		onLine := func(line string) {
			if a.fwSensor == nil {
				return
			}
			if ev := a.fwSensor.AnalyzeCustomJailLine(j.Name, line, time.Now().UTC()); ev != nil {
				_ = a.sendMessage(protocol.MsgThreatEvent, "", ev)
			}
		}
		src := strings.TrimSpace(j.Source)
		switch {
		case strings.HasPrefix(src, "docker:"):
			cname := strings.TrimSpace(strings.TrimPrefix(src, "docker:"))
			go a.streamDockerLogs(jCtx, cname, onLine)
		case strings.HasPrefix(src, "journal:"):
			unit := strings.TrimSpace(strings.TrimPrefix(src, "journal:"))
			if jbin := resolveJournalctlBin(); jbin != "" {
				go a.streamJournalctl(jCtx, jbin, []string{"-f", "-n", "0", "-o", "cat", "-u", unit}, onLine)
			}
		default:
			go a.tailLogFile(jCtx, src, onLine)
		}
	}
}

func (a *Agent) streamDockerLogs(ctx context.Context, container string, onLine func(string)) {
	for {
		if ctx.Err() != nil {
			return
		}
		dbin, err := exec.LookPath("docker")
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
				continue
			}
		}
		// Stream both stdout and stderr (Nginx/Caddy/App containers frequently write access logs to stdout and errors to stderr).
		cmd := exec.CommandContext(ctx, dbin, "logs", "-f", "--tail", "0", container)
		pr, pw, pErr := os.Pipe()
		if pErr != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		cmd.Stdout = pw
		cmd.Stderr = pw
		if err := cmd.Start(); err != nil {
			_ = pr.Close()
			_ = pw.Close()
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}
		_ = pw.Close()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for sc.Scan() {
			onLine(sc.Text())
		}
		_ = pr.Close()
		_ = cmd.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
