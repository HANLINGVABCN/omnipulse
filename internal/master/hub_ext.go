package master

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/sites"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (h *Hub) SetSSHKeyPair(kp *sshmgmt.KeyPair) {
	h.mu.Lock()
	h.sshKeyPair = kp
	h.mu.Unlock()
}

func (h *Hub) SSHKeyPair() *sshmgmt.KeyPair {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.sshKeyPair
}

func (h *Hub) IsNodeOnline(nodeID string) bool {
	h.mu.RLock()
	_, ok := h.conns[nodeID]
	h.mu.RUnlock()
	return ok
}

func (h *Hub) NodeRuntime(nodeID string) nodeRuntimeSnapshot {
	h.mu.RLock()
	snap := h.nodeRuntime[nodeID]
	h.mu.RUnlock()
	if snap == nil {
		return nodeRuntimeSnapshot{}
	}
	return *snap
}

// PatchNodeSiteInstalled immediately updates the cached Sites runtime snapshot after Caddy install/uninstall
// so the UI reflects the new installed state without waiting for the next Agent heartbeat.
func (h *Hub) PatchNodeSiteInstalled(nodeID string, installed bool, version string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	snap := h.nodeRuntime[nodeID]
	if snap == nil {
		snap = &nodeRuntimeSnapshot{}
		h.nodeRuntime[nodeID] = snap
	}
	if snap.Sites == nil {
		snap.Sites = &protocol.SiteRuntimeStatus{}
	}
	snap.Sites.CaddyInstalled = installed
	if installed {
		if version != "" {
			snap.Sites.CaddyVersion = version
		}
		snap.Sites.LastErr = ""
	} else {
		snap.Sites.CaddyVersion = ""
		snap.Sites.Running = false
		snap.Sites.PortConflict = ""
		snap.Sites.LastErr = ""
	}
}

// PatchNodeMeshUninstalled immediately clears EasyTier running/peers state after uninstall.
func (h *Hub) PatchNodeMeshUninstalled(nodeID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	snap := h.nodeRuntime[nodeID]
	if snap == nil {
		return
	}
	if snap.Mesh != nil {
		snap.Mesh.Enabled = false
		snap.Mesh.Running = false
		snap.Mesh.LastErr = ""
		snap.Mesh.Self = nil
		snap.Mesh.Peers = nil
		snap.Mesh.Forwards = nil
	}
}

func (h *Hub) lockShellPilotSync(nodeID string) func() {
	h.spSyncMu.Lock()
	mu, ok := h.spSyncLocks[nodeID]
	if !ok {
		mu = &sync.Mutex{}
		h.spSyncLocks[nodeID] = mu
	}
	h.spSyncMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// SendRPC sends a synchronous RPC request to a connected Edge Agent over WSS and waits for its response.
// For Drive RPC calls:
//   - When TransportPriority == "mesh_first", prefers the node's running EasyTier private mesh listener
//     (with automatic short-circuit backoff and instant seamless fallback to WSS if unreachable).
//   - When TransportPriority == "wss_first" (default), sends over WSS and falls back to EasyTier Mesh
//     if the Agent WSS connection is offline or write fails.
func (h *Hub) SendRPC(ctx context.Context, nodeID string, req protocol.RPCRequestPayload) (protocol.RPCResponsePayload, error) {
	if req.RequestID == "" {
		id, _ := security.GenerateSecretHex(8)
		req.RequestID = id
	}
	h.mu.RLock()
	ac, ok := h.conns[nodeID]
	h.mu.RUnlock()

	// Optional mesh_first / smart fast path for Drive RPC (avoids congesting the single WSS control channel during file transfers).
	if req.Service == "drive" && h.ShouldPreferMeshForDrive(nodeID) && (!ok || !h.isMeshDriveBackedOff(nodeID)) {
		t0 := time.Now()
		resp, attempted, mErr := h.sendDriveRPCViaMeshWithOpts(ctx, nodeID, req, ok)
		if mErr == nil {
			h.clearMeshFailure(nodeID)
			h.recordMeshProbeResult(nodeID, float64(time.Since(t0).Microseconds())/1000.0, -1, "", true)
			h.recordDriveRoute(nodeID, "mesh")
			return resp, nil
		}
		if attempted && ok {
			h.markMeshDriveBackoff(nodeID)
			h.recordMeshDialFailure(nodeID)
			if h.logger != nil {
				h.logger.Debug("mesh drive rpc failed; falling back to wss", "node_id", nodeID, "method", req.Method, "mode", h.TransportPriority(), "error", mErr)
			}
		}
	}

	if !ok {
		if req.Service == "drive" {
			if resp, _, mErr := h.sendDriveRPCViaMeshWithOpts(ctx, nodeID, req, false); mErr == nil {
				h.clearMeshDriveBackoff(nodeID)
				h.recordDriveRoute(nodeID, "mesh")
				return resp, nil
			}
		}
		return protocol.RPCResponsePayload{}, fmt.Errorf("node %s is offline", nodeID)
	}

	ch := make(chan protocol.RPCResponsePayload, 1)
	waitKey := nodeID + ":" + req.RequestID
	h.mu.Lock()
	h.rpcWaiters[waitKey] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.rpcWaiters, waitKey)
		h.mu.Unlock()
	}()

	raw, err := protocol.Wrap(protocol.MsgRPCRequest, req.RequestID, req)
	if err != nil {
		return protocol.RPCResponsePayload{}, err
	}
	if err := ac.writeJSON(raw); err != nil {
		if req.Service == "drive" {
			if resp, _, mErr := h.sendDriveRPCViaMeshWithOpts(ctx, nodeID, req, false); mErr == nil {
				h.clearMeshDriveBackoff(nodeID)
				h.recordDriveRoute(nodeID, "mesh")
				return resp, nil
			}
		}
		return protocol.RPCResponsePayload{}, err
	}

	select {
	case resp := <-ch:
		if req.Service == "drive" {
			h.recordDriveRoute(nodeID, "wss")
		}
		return resp, nil
	case <-ctx.Done():
		return protocol.RPCResponsePayload{}, ctx.Err()
	case <-time.After(60 * time.Second):
		return protocol.RPCResponsePayload{}, errors.New("agent rpc timeout")
	}
}

func (h *Hub) resolveRPCWaiter(nodeID string, resp protocol.RPCResponsePayload) {
	h.mu.RLock()
	ch, ok := h.rpcWaiters[nodeID+":"+resp.RequestID]
	h.mu.RUnlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (h *Hub) ingestHubHeartbeat(prevNode *storage.NodeRecord, hb protocol.HeartbeatPayload) {
	h.mu.Lock()
	prevSnap := h.nodeRuntime[hb.NodeID]
	var prevMeshRunning bool
	var prevMeshIP string
	var prevTunnelSupported bool
	if prevSnap != nil {
		prevTunnelSupported = prevSnap.TunnelSupported
		if prevSnap.Mesh != nil {
			prevMeshRunning = prevSnap.Mesh.Running
			prevMeshIP = prevSnap.Mesh.MeshIP
		}
	}
	nextSnap := &nodeRuntimeSnapshot{}
	if prevSnap != nil {
		*nextSnap = *prevSnap
	}
	if hb.AgentVersion != "" {
		nextSnap.AgentVersion = hb.AgentVersion
	}
	if hb.BinarySHA256 != "" {
		nextSnap.BinarySHA256 = hb.BinarySHA256
	}
	if hb.Arch != "" {
		nextSnap.Arch = hb.Arch
	}
	if hb.SysMetrics != nil && hb.SysMetrics.TunnelSupported {
		nextSnap.TunnelSupported = true
	}
	if hb.Mesh != nil {
		cp := *hb.Mesh
		if hb.Mesh.Self != nil {
			selfCp := *hb.Mesh.Self
			cp.Self = &selfCp
		}
		nextSnap.Mesh = &cp
	}
	if hb.Firewall != nil {
		cp := *hb.Firewall
		nextSnap.Firewall = &cp
	}
	if hb.Drive != nil {
		cp := *hb.Drive
		nextSnap.Drive = &cp
	}
	if hb.Proxy != nil {
		cp := *hb.Proxy
		nextSnap.Proxy = &cp
	}
	if hb.Sites != nil {
		cp := *hb.Sites
		nextSnap.Sites = &cp
	}
	if hb.Docker != nil {
		cp := *hb.Docker
		nextSnap.Docker = &cp
	}
	sshListenersChanged := false
	var cleanedSSHListeners []protocol.SSHListener
	if len(hb.DetectedSSHListeners) > 0 {
		cleaned := sanitizeSSHListeners(hb.DetectedSSHListeners)
		if len(cleaned) > 0 {
			cleanedSSHListeners = cleaned
			if !sshListenersEqual(prevSnap.sshListeners(), cleaned) {
				sshListenersChanged = true
			}
			nextSnap.SSHListeners = cleaned
		}
	}
	if hb.DetectedSSHPort > 0 && hb.DetectedSSHPort <= 65535 {
		nextSnap.DetectedSSHPort = hb.DetectedSSHPort
	}
	if u := strings.TrimSpace(hb.DetectedSSHUser); u != "" {
		nextSnap.DetectedSSHUser = u
	}
	h.nodeRuntime[hb.NodeID] = nextSnap
	h.mu.Unlock()

	meshTransitioned := false
	if hb.Mesh != nil {
		st := "stopped"
		if hb.Mesh.Running {
			st = "running"
		} else if hb.Mesh.Enabled && hb.Mesh.LastErr != "" {
			st = "degraded"
		}
		_ = h.store.UpdateMeshRuntime(hb.NodeID, st, hb.Mesh.Peers, hb.PublicIPv4)
		if prevMeshRunning != hb.Mesh.Running || prevMeshIP != hb.Mesh.MeshIP {
			meshTransitioned = true
		}
	}

	if hb.Firewall != nil {
		if fp, err := h.store.GetFirewallPolicy(hb.NodeID); err == nil {
			changed := fp.State != hb.Firewall.State || fp.AppliedRevision != hb.Firewall.AppliedRevision
			rolledBack := hb.Firewall.State == "rolled_back" && (fp.TakeoverEnabled || fp.StrictWhitelist)
			if rolledBack {
				changed = true
			}
			if changed {
				_ = h.store.UpdateFirewallRuntimeState(hb.NodeID, hb.Firewall.State, hb.Firewall.AppliedRevision, rolledBack)
			}
			if hb.Firewall.State == "pending_confirm" && !hb.Firewall.StrictWhitelist {
				_ = h.SendCommand(hb.NodeID, protocol.CommandPayload{
					Action: protocol.CmdFirewallCommit,
					Params: map[string]string{"revision": strconv.FormatInt(hb.Firewall.AppliedRevision, 10)},
				})
			}
		}
	}

	if hb.Drive != nil {
		if di, err := h.store.GetDriveInstance(hb.NodeID); err == nil {
			di.Status = "stopped"
			if hb.Drive.Enabled {
				di.Status = "running"
			}
			di.DiskUsed = hb.Drive.DiskUsed
			di.DiskTotal = hb.Drive.DiskTotal
			di.FileCount = hb.Drive.FileCount
			_ = h.store.UpsertDriveInstance(*di)
		}
	}

	tunnelSupportedNow := hb.SysMetrics != nil && hb.SysMetrics.TunnelSupported
	meshRunningNow := hb.Mesh != nil && hb.Mesh.Running && strings.TrimSpace(hb.Mesh.MeshIP) != ""
	isNAT := hb.SysMetrics != nil && hb.SysMetrics.IsNAT
	isNonRoot := hb.SysMetrics != nil && !hb.SysMetrics.IsRoot

	effectiveDetectedPort := hb.DetectedSSHPort
	if len(cleanedSSHListeners) > 0 {
		effectiveDetectedPort = sshmgmt.PickPrimarySSHPort(cleanedSSHListeners)
	}
	// Auto-follow SSH port drift when the Agent reports its live sshd listeners and the node's
	// SSH connection path targets local sshd directly (non-NAT, Agent WSS Tunnel, or Mesh).
	// On non-root nodes, avoid drifting back to the default fallback port 22 in case sshd_config is unreadable.
	allowSSHPortDrift := len(cleanedSSHListeners) > 0 &&
		(!isNAT || tunnelSupportedNow || meshRunningNow) &&
		!(isNonRoot && effectiveDetectedPort == 22)

	sshAdopted := false
	if effectiveDetectedPort > 0 || strings.TrimSpace(hb.DetectedSSHUser) != "" || len(cleanedSSHListeners) > 0 {
		if changed, err := h.store.ApplyDetectedSSH(h.cfg.TenantID, hb.NodeID, effectiveDetectedPort, hb.DetectedSSHUser, cleanedSSHListeners, allowSSHPortDrift); err == nil && changed {
			sshAdopted = true
			if updatedNode, nErr := h.store.GetNodeByID(h.cfg.TenantID, hb.NodeID); nErr == nil && updatedNode != nil {
				if updatedNode.SSHPort > 0 {
					h.UpdateSSHTunnelBridgePort(hb.NodeID, updatedNode.SSHPort)
				}
				if h.logger != nil {
					h.logger.Info("adopted detected ssh config", "node_id", hb.NodeID, "ssh_port", updatedNode.SSHPort, "ssh_user", updatedNode.SSHUser)
				}
			}
			h.clearMeshFailure(hb.NodeID)
			go h.PushConfigSync(hb.NodeID)
			go func(id string) {
				if fp, err := h.store.GetFirewallPolicy(id); err == nil && fp.TakeoverEnabled {
					_ = h.PushFirewallNode(id, false)
				}
			}(hb.NodeID)
		}
	}
	if sshListenersChanged && !sshAdopted {
		go func(id string) {
			if fp, err := h.store.GetFirewallPolicy(id); err == nil && fp.TakeoverEnabled {
				_ = h.PushFirewallNode(id, false)
			}
		}(hb.NodeID)
	}

	if meshTransitioned {
		h.clearMeshFailure(hb.NodeID)
		go func(id string) { _ = h.PushDriveNode(id) }(hb.NodeID)
	}
	if hb.Mesh != nil && hb.Mesh.Running && len(hb.Mesh.Peers) > 0 {
		h.syncMeshMetricsFromMasterPeers()
	}

	tunnelTransitioned := !prevTunnelSupported && tunnelSupportedNow
	if !tunnelTransitioned && tunnelSupportedNow {
		spCfg := h.loadShellPilotConfig()
		if strings.EqualFold(strings.TrimSpace(spCfg.Mode), "embedded") && strings.TrimSpace(spCfg.UnixSocket) != "" {
			if b, bErr := h.store.GetExternalBinding(hb.NodeID, "shellpilot"); bErr == nil && b != nil && b.SyncedAddr != "agent-tunnel" {
				tunnelTransitioned = true
			}
		}
	}

	ipChanged := prevNode == nil ||
		(hb.PublicIPv4 != "" && prevNode.PublicIPv4 != hb.PublicIPv4) ||
		(hb.PublicIPv6 != "" && prevNode.PublicIPv6 != hb.PublicIPv6)
	if (ipChanged && (hb.PublicIPv4 != "" || hb.PublicIPv6 != "")) || sshAdopted || meshTransitioned || tunnelTransitioned {
		if ipChanged && (hb.PublicIPv4 != "" || hb.PublicIPv6 != "") {
			go h.BroadcastMeshWhitelist()
			if hb.PublicIPv4 != "" {
				if mn, mErr := h.store.GetMeshNode(hb.NodeID); mErr == nil && mn != nil && mn.Enabled && mn.Role == "relay" {
					go h.PushAllEnabledMeshNodes()
				}
			}
		}
		go h.SyncNodeToShellPilot(hb.NodeID)
	}
}

func (h *Hub) SetOnClusterBanFunc(fn func(entry protocol.BlacklistEntry)) {
	h.mu.Lock()
	h.onClusterBanFn = fn
	h.mu.Unlock()
}

func (h *Hub) SetOnNodesChangedFunc(fn func()) {
	h.mu.Lock()
	h.onNodesChangedFn = fn
	h.mu.Unlock()
}

func (h *Hub) handleThreatEvent(ev protocol.ThreatEventPayload) {
	diff, action := h.correlator.ProcessThreatEvent(ev, h.protectedCIDRs())
	if h.logger != nil {
		h.logger.Info("firewall threat evaluated", "node_id", ev.NodeID, "source_ip", ev.SourceIP, "category", ev.Category, "action", action)
	}
	if diff != nil {
		urgent := ev.Category == "honeypot_hit" ||
			ev.Category == "ssh_brute" ||
			ev.Category == "custom_jail" ||
			ev.Category == "web_probe" ||
			ev.Category == "strict_drop" ||
			strings.Contains(action, "cblock") ||
			strings.Contains(action, "permanent")
		if urgent {
			h.EnqueueUrgentBlacklistDiff(*diff)
		} else {
			h.EnqueueBlacklistDiff(*diff)
		}
		h.mu.RLock(); cb := h.onClusterBanFn; h.mu.RUnlock()
		if cb != nil { for _, e := range diff.Add { cb(e) } }
	}
}

// EnqueueBlacklistDiff coalesces routine incremental blacklist updates (port scans)
// over a 15s window so burstable low-CPU nodes apply one batched nftables update.
func (h *Hub) EnqueueBlacklistDiff(diff protocol.BlacklistDiffPayload) {
	h.enqueueBlacklistDiffWithWindow(diff, false)
}

// EnqueueUrgentBlacklistDiff coalesces high-severity bans (honeypot, SSH brute-force,
// custom log jails, web probes, C-block/IPv6 subnet bans, permanent escalations) over
// a fast <=2s window, shortening any pending 15s batch timer so threats are cut off rapidly.
func (h *Hub) EnqueueUrgentBlacklistDiff(diff protocol.BlacklistDiffPayload) {
	h.enqueueBlacklistDiffWithWindow(diff, true)
}

func (h *Hub) enqueueBlacklistDiffWithWindow(diff protocol.BlacklistDiffPayload, urgent bool) {
	if diff.FullSync {
		h.BroadcastBlacklistDiff(diff)
		return
	}
	if len(diff.Add) == 0 && len(diff.Remove) == 0 {
		return
	}
	const maxCoalescedItems = 200
	var flushNow *protocol.BlacklistDiffPayload

	h.blDiffMu.Lock()
	h.mergePendingBlacklistDiffLocked(diff)
	if len(h.blDiffAdd)+len(h.blDiffRemove) >= maxCoalescedItems {
		flushNow = h.takePendingBlacklistDiffLocked()
	} else {
		win := h.blDiffWindow
		if win <= 0 {
			win = 15 * time.Second
		}
		if urgent {
			uWin := h.blDiffUrgentWindow
			if uWin <= 0 {
				uWin = 2 * time.Second
			}
			if uWin < win {
				win = uWin
			}
		}
		desiredDue := time.Now().Add(win)
		if h.blDiffTimer == nil {
			h.blDiffDue = desiredDue
			h.blDiffTimer = time.AfterFunc(win, h.FlushBlacklistDiff)
		} else if urgent && desiredDue.Before(h.blDiffDue) {
			h.blDiffTimer.Stop()
			h.blDiffDue = desiredDue
			h.blDiffTimer = time.AfterFunc(win, h.FlushBlacklistDiff)
		}
	}
	h.blDiffMu.Unlock()

	if flushNow != nil {
		h.broadcastBlacklistDiffNow(*flushNow)
	}
}

// FlushBlacklistDiff immediately broadcasts any pending coalesced blacklist diff.
func (h *Hub) FlushBlacklistDiff() {
	h.blDiffMu.Lock()
	diff := h.takePendingBlacklistDiffLocked()
	h.blDiffMu.Unlock()
	if diff != nil {
		h.broadcastBlacklistDiffNow(*diff)
	}
}

func (h *Hub) mergePendingBlacklistDiffLocked(diff protocol.BlacklistDiffPayload) {
	if diff.Version > h.blDiffVer {
		h.blDiffVer = diff.Version
	}
	if h.blDiffAdd == nil {
		h.blDiffAdd = make(map[string]protocol.BlacklistEntry)
	}
	if h.blDiffRemove == nil {
		h.blDiffRemove = make(map[string]bool)
	}
	for _, rem := range diff.Remove {
		key := strings.TrimSpace(rem)
		if key == "" {
			continue
		}
		delete(h.blDiffAdd, key)
		h.blDiffRemove[key] = true
	}
	for _, add := range diff.Add {
		key := strings.TrimSpace(add.CIDR)
		if key == "" {
			continue
		}
		delete(h.blDiffRemove, key)
		h.blDiffAdd[key] = add
	}
}

func (h *Hub) takePendingBlacklistDiffLocked() *protocol.BlacklistDiffPayload {
	if h.blDiffTimer != nil {
		h.blDiffTimer.Stop()
		h.blDiffTimer = nil
	}
	h.blDiffDue = time.Time{}
	if len(h.blDiffAdd) == 0 && len(h.blDiffRemove) == 0 {
		return nil
	}
	out := &protocol.BlacklistDiffPayload{
		Version: h.blDiffVer,
	}
	if len(h.blDiffAdd) > 0 {
		keys := make([]string, 0, len(h.blDiffAdd))
		for k := range h.blDiffAdd {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.Add = make([]protocol.BlacklistEntry, 0, len(keys))
		for _, k := range keys {
			out.Add = append(out.Add, h.blDiffAdd[k])
		}
	}
	if len(h.blDiffRemove) > 0 {
		out.Remove = make([]string, 0, len(h.blDiffRemove))
		for k := range h.blDiffRemove {
			out.Remove = append(out.Remove, k)
		}
		sort.Strings(out.Remove)
	}
	h.blDiffAdd = nil
	h.blDiffRemove = nil
	return out
}

func (h *Hub) BroadcastBlacklistDiff(diff protocol.BlacklistDiffPayload) {
	if diff.FullSync {
		// FullSync supersedes any queued incremental diffs.
		h.blDiffMu.Lock()
		if h.blDiffTimer != nil {
			h.blDiffTimer.Stop()
			h.blDiffTimer = nil
		}
		h.blDiffAdd = nil
		h.blDiffRemove = nil
		h.blDiffVer = diff.Version
		h.blDiffMu.Unlock()
		h.broadcastBlacklistDiffNow(diff)
		return
	}
	// Merge with any queued incremental diffs and flush immediately so manual UI actions
	// stay snappy while preserving strict monotonic version ordering.
	h.blDiffMu.Lock()
	h.mergePendingBlacklistDiffLocked(diff)
	merged := h.takePendingBlacklistDiffLocked()
	h.blDiffMu.Unlock()
	if merged != nil {
		h.broadcastBlacklistDiffNow(*merged)
	}
}

func (h *Hub) broadcastBlacklistDiffNow(diff protocol.BlacklistDiffPayload) {
	h.blDiffMu.Lock()
	hook := h.onBlacklistBroadcast
	h.blDiffMu.Unlock()
	if hook != nil {
		hook(diff)
	}
	policies, err := h.store.ListFirewallPolicies()
	if err != nil {
		return
	}
	raw, err := protocol.Wrap(protocol.MsgBlacklistDiff, "", diff)
	if err != nil {
		return
	}
	for _, fp := range policies {
		if !fp.TakeoverEnabled || h.isPendingFirstTakeover(fp.NodeID) {
			continue
		}
		if node, nErr := h.store.GetNodeByID(h.cfg.TenantID, fp.NodeID); nErr == nil {
			if sup, ok := node.ModuleSupport["firewall"]; ok && !sup.Supported {
				continue
			}
		}
		h.mu.RLock()
		ac, ok := h.conns[fp.NodeID]
		h.mu.RUnlock()
		if ok {
			_ = ac.writeJSON(raw)
		}
	}
}

func (h *Hub) BroadcastMeshWhitelist() {
	h.mu.RLock()
	onNodesChanged := h.onNodesChangedFn
	h.mu.RUnlock()
	if onNodesChanged != nil {
		onNodesChanged()
	}
	policies, err := h.store.ListFirewallPolicies()
	if err != nil {
		return
	}
	for _, fp := range policies {
		if !fp.TakeoverEnabled || h.isPendingFirstTakeover(fp.NodeID) {
			continue
		}
		if node, nErr := h.store.GetNodeByID(h.cfg.TenantID, fp.NodeID); nErr == nil {
			if sup, ok := node.ModuleSupport["firewall"]; ok && !sup.Supported {
				continue
			}
		}
		_ = h.PushFirewallNode(fp.NodeID, false)
	}
}

func (h *Hub) enrichConfigSync(nodeID string, p *protocol.ConfigSyncPayload) {
	node, err := h.store.GetNodeByID(h.cfg.TenantID, nodeID)
	fwAllowed := true
	meshAllowed := true
	if err == nil {
		p.NodeRole = protocol.NormalizeNodeRole(node.NodeRole)
		p.ProtectedLock = node.ProtectedLock
		p.Capabilities = node.Capabilities
		p.SSHUser = node.SSHUser
		if sup, ok := node.ModuleSupport["firewall"]; ok && !sup.Supported {
			fwAllowed = false
		}
		if sup, ok := node.ModuleSupport["mesh"]; ok && !sup.Supported {
			meshAllowed = false
		}
	}
	if kp := h.SSHKeyPair(); kp != nil && (node == nil || node.Capabilities.ShellPilot) {
		p.SSHPublicKeys = []string{kp.PublicAuth}
	}
	if meshAllowed {
		if mc := h.buildMeshAgentConfig(nodeID); mc != nil {
			p.MeshConfig = mc
		}
	}
	if fwAllowed && !h.isPendingFirstTakeover(nodeID) {
		if fc := h.buildFirewallAgentConfig(nodeID, false); fc != nil {
			p.FirewallConfig = fc
		}
	}
	if dc := h.buildDriveAgentConfig(nodeID); dc != nil {
		p.DriveConfig = dc
	}
	if pc := h.buildProxyAgentConfig(nodeID); pc != nil {
		p.ProxyConfig = pc
	}
	if sc := h.buildSiteAgentConfig(nodeID); sc != nil {
		p.SiteConfig = sc
	}
}

func (h *Hub) ensureMeshSecret() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if strings.TrimSpace(h.cfg.Mesh.NetworkSecret) != "" {
		return h.cfg.Mesh.NetworkSecret
	}
	if sec, ok, err := h.store.GetKV("mesh_network_secret"); err == nil && ok && sec != "" {
		h.cfg.Mesh.NetworkSecret = sec
		return sec
	}
	sec, _ := security.GenerateSecretHex(16)
	_ = h.store.SetKV("mesh_network_secret", sec)
	h.cfg.Mesh.NetworkSecret = sec
	return sec
}

func (h *Hub) meshConfigSnapshot() (subnet, networkName string) {
	h.mu.RLock()
	subnet = h.cfg.Mesh.Subnet
	networkName = h.cfg.Mesh.NetworkName
	h.mu.RUnlock()
	return subnet, networkName
}

func (h *Hub) updateMeshConfigFields(subnet, networkName, networkSecret string) {
	h.mu.Lock()
	if subnet != "" {
		h.cfg.Mesh.Subnet = subnet
	}
	if networkName != "" {
		h.cfg.Mesh.NetworkName = networkName
	}
	if networkSecret != "" {
		h.cfg.Mesh.NetworkSecret = networkSecret
	}
	h.mu.Unlock()
}

func (h *Hub) buildMeshAgentConfig(nodeID string) *protocol.MeshAgentConfig {
	mn, err := h.store.GetMeshNode(nodeID)
	if err != nil {
		return nil
	}
	subnet, netName := h.meshConfigSnapshot()
	if v, ok, _ := h.store.GetKV("mesh_subnet"); ok && v != "" {
		subnet = v
	}
	mask := 16
	if pref, err := netip.ParsePrefix(subnet); err == nil {
		mask = pref.Bits()
	}
	allMesh, _ := h.store.ListMeshNodes()
	nodes, _ := h.store.ListNodes(h.cfg.TenantID, "")
	nodeByID := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	selfNode := nodeByID[nodeID]
	selfEP := ResolveMeshNodeEndpoint(selfNode, *mn, false)
	var relays []string
	seenRelays := make(map[string]bool)
	for _, peer := range allMesh {
		peerNode, live := nodeByID[peer.NodeID]
		if peer.NodeID == nodeID || !live || !peer.Enabled || peer.Role != "relay" {
			continue
		}
		ep := ResolveMeshNodeEndpoint(peerNode, peer, true)
		if ep.RelayURI == "" || (selfEP.RelayURI != "" && ep.RelayURI == selfEP.RelayURI) {
			continue
		}
		if !seenRelays[ep.RelayURI] {
			seenRelays[ep.RelayURI] = true
			relays = append(relays, ep.RelayURI)
		}
	}
	if v, ok, _ := h.store.GetKV("mesh_network_name"); ok && v != "" {
		netName = v
	}
	ipMode := strings.TrimSpace(mn.IPMode)
	if ipMode == "" {
		if v, ok, _ := h.store.GetKV("mesh_default_ip_mode"); ok && v != "" {
			ipMode = v
		} else {
			ipMode = "ipam"
		}
	}
	return &protocol.MeshAgentConfig{
		Enabled:       mn.Enabled,
		NetworkName:   netName,
		NetworkSecret: h.ensureMeshSecret(),
		IPMode:        ipMode,
		MeshIP:        mn.MeshIP,
		SubnetMask:    mask,
		Role:          mn.Role,
		ListenPort:    mn.ListenPort,
		RelayPeers:    relays,
		PortForwards:  mn.PortForwards,
	}
}

func portRuleCovers(r protocol.FirewallPortRule, proto string, port int) bool {
	if r.Port <= 0 || port <= 0 {
		return false
	}
	end := r.PortEnd
	if end < r.Port {
		end = r.Port
	}
	if port < r.Port || port > end {
		return false
	}
	rp := strings.ToLower(strings.TrimSpace(r.Proto))
	if rp == "" {
		rp = "tcp"
	}
	return rp == "both" || rp == proto
}

func storedCoversProtoPort(stored []protocol.FirewallPortRule, proto string, port int) bool {
	for _, r := range stored {
		if portRuleCovers(r, proto, port) {
			return true
		}
	}
	return false
}

// EffectiveFirewallPorts merges auto-protected system ports (SSH, EasyTier) with stored proxy & manual rules.

func (h *Hub) LoadBanPolicy() protocol.FirewallBanPolicy {
	pol := h.correlator.Policy()
	if raw, ok, err := h.store.GetKV("firewall_ban_policy"); err == nil && ok && strings.TrimSpace(raw) != "" {
		var saved protocol.FirewallBanPolicy
		if json.Unmarshal([]byte(raw), &saved) == nil {
			pol = saved.Normalized()
			h.correlator.SetPolicy(pol)
		}
	}
	return pol
}

func (h *Hub) SaveBanPolicy(pol protocol.FirewallBanPolicy) error {
	pol = pol.Normalized()
	if err := pol.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	if err := h.store.SetKV("firewall_ban_policy", string(raw)); err != nil {
		return err
	}
	h.correlator.SetPolicy(pol)
	// Push updated BanPolicy (including custom log jails) live to all online nodes.
	takeoverSet := make(map[string]bool)
	if policies, err := h.store.ListFirewallPolicies(); err == nil {
		for _, fp := range policies {
			if fp.TakeoverEnabled {
				takeoverSet[fp.NodeID] = true
			}
		}
	}
	h.mu.RLock()
	onlineIDs := make([]string, 0, len(h.conns))
	for id := range h.conns {
		onlineIDs = append(onlineIDs, id)
	}
	h.mu.RUnlock()
	for _, id := range onlineIDs {
		nid := id
		if takeoverSet[nid] {
			go func() { _ = h.PushFirewallNode(nid, false) }()
		} else {
			go func() { _ = h.PushConfigSync(nid) }()
		}
	}
	return nil
}

func (s *nodeRuntimeSnapshot) sshListeners() []protocol.SSHListener {
	if s == nil {
		return nil
	}
	return s.SSHListeners
}

// DetectedSSHForNode returns the latest Agent-detected primary SSH port and user
// from live runtime telemetry (or 0 / "" if the node has not reported yet).
func (h *Hub) DetectedSSHForNode(nodeID string) (int, string) {
	h.mu.RLock()
	snap := h.nodeRuntime[nodeID]
	var listeners []protocol.SSHListener
	var port int
	var user string
	if snap != nil {
		if len(snap.SSHListeners) > 0 {
			listeners = append([]protocol.SSHListener(nil), snap.SSHListeners...)
		}
		port = snap.DetectedSSHPort
		user = snap.DetectedSSHUser
	}
	h.mu.RUnlock()
	if len(listeners) > 0 {
		port = sshmgmt.PickPrimarySSHPort(listeners)
	}
	if port < 0 || port > 65535 {
		port = 0
	}
	return port, strings.TrimSpace(user)
}

func sanitizeSSHListeners(in []protocol.SSHListener) []protocol.SSHListener {
	if len(in) == 0 {
		return nil
	}
	type flags struct {
		v4 bool
		v6 bool
	}
	byPort := make(map[int]*flags, len(in))
	for _, l := range in {
		if l.Port <= 0 || l.Port > 65535 {
			continue
		}
		f, ok := byPort[l.Port]
		if !ok {
			f = &flags{}
			byPort[l.Port] = f
		}
		switch protocol.NormalizeIPFamily(l.IPFamily) {
		case "ipv4":
			f.v4 = true
		case "ipv6":
			f.v6 = true
		default:
			f.v4 = true
			f.v6 = true
		}
	}
	if len(byPort) == 0 {
		return nil
	}
	ports := make([]int, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	out := make([]protocol.SSHListener, 0, len(ports))
	for _, p := range ports {
		f := byPort[p]
		fam := ""
		if f.v4 && !f.v6 {
			fam = "ipv4"
		} else if f.v6 && !f.v4 {
			fam = "ipv6"
		}
		out = append(out, protocol.SSHListener{Port: p, IPFamily: fam})
	}
	return out
}

func sshListenersEqual(a, b []protocol.SSHListener) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Port != b[i].Port || a[i].IPFamily != b[i].IPFamily {
			return false
		}
	}
	return true
}

func formatSystemSSHRemark(ipFamily string) string {
	switch protocol.NormalizeIPFamily(ipFamily) {
	case "ipv4":
		return "SSH 远程管理 (仅 IPv4)"
	case "ipv6":
		return "SSH 远程管理 (仅 IPv6)"
	default:
		return "SSH 远程管理"
	}
}

func (h *Hub) EffectiveFirewallPorts(nodeID string, stored []protocol.FirewallPortRule) []protocol.FirewallPortRule {
	out := make([]protocol.FirewallPortRule, 0, len(stored)+4)
	configuredSSHPort := 0
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, nodeID); err == nil && node != nil && node.SSHPort > 0 {
		configuredSSHPort = node.SSHPort
	}
	h.mu.RLock()
	var sshListeners []protocol.SSHListener
	if snap := h.nodeRuntime[nodeID]; snap != nil && len(snap.SSHListeners) > 0 {
		sshListeners = append([]protocol.SSHListener(nil), snap.SSHListeners...)
	}
	h.mu.RUnlock()

	if len(sshListeners) > 0 {
		coveredSysSSH := make(map[int]bool, len(sshListeners))
		for _, sl := range sshListeners {
			coveredSysSSH[sl.Port] = true
			if !storedCoversProtoPort(stored, "tcp", sl.Port) {
				out = append(out, protocol.FirewallPortRule{
					Proto: "tcp", Port: sl.Port, IPFamily: protocol.NormalizeIPFamily(sl.IPFamily),
					Action: "accept", Source: "system", Remark: formatSystemSSHRemark(sl.IPFamily),
				})
			}
		}
		if configuredSSHPort > 0 && !coveredSysSSH[configuredSSHPort] && !storedCoversProtoPort(stored, "tcp", configuredSSHPort) {
			out = append(out, protocol.FirewallPortRule{
				Proto: "tcp", Port: configuredSSHPort, Action: "accept", Source: "system", Remark: "SSH 远程管理",
			})
		}
	} else {
		sshPort := 22
		if configuredSSHPort > 0 {
			sshPort = configuredSSHPort
		}
		if !storedCoversProtoPort(stored, "tcp", sshPort) {
			out = append(out, protocol.FirewallPortRule{
				Proto: "tcp", Port: sshPort, Action: "accept", Source: "system", Remark: "SSH 远程管理",
			})
		}
	}
	if mn, err := h.store.GetMeshNode(nodeID); err == nil && mn != nil && mn.Enabled {
		mp := mn.ListenPort
		if mp <= 0 {
			mp = 11010
		}
		hasTCP := storedCoversProtoPort(stored, "tcp", mp)
		hasUDP := storedCoversProtoPort(stored, "udp", mp)
		if !hasTCP && !hasUDP {
			out = append(out, protocol.FirewallPortRule{
				Proto: "both", Port: mp, Action: "accept", Source: "system", Remark: "EasyTier 私有组网",
			})
		} else if !hasTCP {
			out = append(out, protocol.FirewallPortRule{
				Proto: "tcp", Port: mp, Action: "accept", Source: "system", Remark: "EasyTier 私有组网",
			})
		} else if !hasUDP {
			out = append(out, protocol.FirewallPortRule{
				Proto: "udp", Port: mp, Action: "accept", Source: "system", Remark: "EasyTier 私有组网",
			})
		}
	}
	for _, sr := range h.autoSiteFirewallPorts(nodeID) {
		if !storedCoversProtoPort(stored, sr.Proto, sr.Port) {
			out = append(out, sr)
		}
	}
	for _, r := range stored {
		if r.Port <= 0 || r.Port > 65535 || r.Source == "system" || r.Source == "site" {
			continue
		}
		if strings.TrimSpace(r.Proto) == "" {
			r.Proto = "tcp"
		}
		if strings.TrimSpace(r.Action) == "" {
			r.Action = "accept"
		}
		r.IPFamily = protocol.NormalizeIPFamily(r.IPFamily)
		out = append(out, r)
	}
	return out
}

// EffectiveStrictExemptPorts returns ONLY the user's explicitly manually added exempt ports
// for Strict Whitelist mode. Neither Proxy nor Website hosting ever punches holes through
// Strict Whitelist automatically — the user remains in 100% manual control.
func (h *Hub) EffectiveStrictExemptPorts(nodeID string, stored []protocol.FirewallPortRule) []protocol.FirewallPortRule {
	out := make([]protocol.FirewallPortRule, 0, len(stored))
	for _, r := range stored {
		if r.Port <= 0 || r.Port > 65535 || r.Source == "proxy" || r.Source == "system" || r.Source == "site" {
			continue
		}
		if strings.TrimSpace(r.Proto) == "" {
			r.Proto = "tcp"
		}
		r.IPFamily = protocol.NormalizeIPFamily(r.IPFamily)
		r.Action = "accept"
		r.AllowIPs = ""
		r.Source = "manual"
		out = append(out, r)
	}
	return out
}

func (h *Hub) buildFirewallAgentConfig(nodeID string, requireConfirm bool) *protocol.FirewallAgentConfig {
	fp, err := h.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return nil
	}
	nodes, _ := h.store.ListNodes(h.cfg.TenantID, "")
	var meshIPs []string
	for _, n := range nodes {
		if n.PublicIPv4 != "" {
			meshIPs = append(meshIPs, n.PublicIPv4)
		}
		if n.PublicIPv6 != "" {
			meshIPs = append(meshIPs, n.PublicIPv6)
		}
	}
	wl, _ := h.store.ListFirewallWhitelist(nodeID)
	userWL := storage.ExpandWhitelistCIDRs(wl, time.Now().UTC())
	userWL = append(userWL, h.cfg.Firewall.ProtectedCIDRs...)

	bl, maxVer, _ := h.store.ListFirewallBlacklist(true)
	entries := make([]protocol.BlacklistEntry, 0, len(bl))
	for _, b := range bl {
		var ttl int64
		if b.ExpiresAt != nil {
			ttl = int64(time.Until(*b.ExpiresAt).Seconds())
			if ttl <= 0 {
				continue
			}
		}
		entries = append(entries, protocol.BlacklistEntry{
			CIDR:      b.CIDR,
			TTLSec:    ttl,
			ExpiresAt: b.ExpiresAt,
			Reason:    b.Reason,
		})
	}
	rev := fp.AppliedRevision + 1
	if rev <= 0 {
		rev = 1
	}
	return &protocol.FirewallAgentConfig{
		TakeoverEnabled:   fp.TakeoverEnabled,
		StrictWhitelist:   fp.StrictWhitelist,
		RequireConfirm:    requireConfirm,
		ConfirmTimeoutSec: h.cfg.Firewall.ConfirmTimeoutSec,
		Revision:          rev,
		MeshInterface:     "et0",
		MeshNodeIPs:       meshIPs,
		UserWhitelist:     userWL,
		PublicPorts:       h.EffectiveFirewallPorts(nodeID, fp.PublicPorts),
		StrictExemptPorts: h.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts),
		BlacklistVersion:  maxVer,
		Blacklist:         entries,
		Sensors:           fp.Sensors,
		BanPolicy:         func() *protocol.FirewallBanPolicy { p := h.correlator.Policy(); return &p }(),
	}
}

func (h *Hub) buildDriveAgentConfig(nodeID string) *protocol.DriveAgentConfig {
	di, err := h.store.GetDriveInstance(nodeID)
	if err != nil {
		return nil
	}
	bindIP := ""
	if mn, err := h.store.GetMeshNode(nodeID); err == nil && mn.Enabled && mn.Status == "running" && strings.TrimSpace(mn.MeshIP) != "" {
		bindIP = strings.TrimSpace(mn.MeshIP)
	}
	return &protocol.DriveAgentConfig{
		Enabled:       di.Enabled,
		RootDir:       di.RootDir,
		WebDAVEnabled: di.WebDAVEnabled && bindIP != "",
		WebDAVBindIP:  bindIP,
		WebDAVPort:    18989,
	}
}

func (h *Hub) buildProxyAgentConfig(nodeID string) *protocol.ProxyAgentConfig {
	inbs, err := h.store.ListProxyInbounds(nodeID)
	if err != nil {
		return nil
	}
	var out []protocol.ProxyAgentInbound
	for _, inb := range inbs {
		cfgJSON := inb.ConfigJSON
		if inb.Enabled && len(cfgJSON) > 0 {
			if spec, pErr := proxydeploy.ParseInboundSpec(cfgJSON); pErr == nil && spec.CertID != "" {
				if c, cErr := h.store.GetSiteCert(spec.CertID); cErr == nil && strings.TrimSpace(c.CertPEM) != "" && strings.TrimSpace(c.KeyPEM) != "" {
					if spec.CertPEM != c.CertPEM || spec.KeyPEM != c.KeyPEM || !spec.CertTrusted {
						spec.CertPEM = c.CertPEM
						spec.KeyPEM = c.KeyPEM
						spec.CertTrusted = true
						cfgJSON = proxydeploy.MarshalSpecJSON(spec)
					}
				}
			}
		}
		out = append(out, protocol.ProxyAgentInbound{
			ID:         inb.ID,
			Protocol:   inb.Protocol,
			Tag:        inb.Tag,
			ListenPort: inb.ListenPort,
			Enabled:    inb.Enabled,
			ConfigJSON: cfgJSON,
		})
	}
	var warpRaw json.RawMessage
	if raw, ok, _ := h.store.GetKV("node_proxy_warp:" + nodeID); ok && strings.TrimSpace(raw) != "" {
		warpRaw = json.RawMessage(strings.TrimSpace(raw))
	}
	return &protocol.ProxyAgentConfig{Inbounds: out, WARPJSON: warpRaw}
}

func (h *Hub) PushMeshNode(nodeID string) error {
	if node, nErr := h.store.GetNodeByID(h.cfg.TenantID, nodeID); nErr == nil && node != nil {
		if sup, ok := node.ModuleSupport["mesh"]; ok && !sup.Supported {
			return nil
		}
	}
	cfg := h.buildMeshAgentConfig(nodeID)
	if cfg == nil {
		cfg = &protocol.MeshAgentConfig{Enabled: false}
	}
	raw, _ := json.Marshal(cfg)
	return h.SendCommand(nodeID, protocol.CommandPayload{
		Action: protocol.CmdMeshApply,
		Params: map[string]string{"config_json": string(raw)},
	})
}

func (h *Hub) PushFirewallNode(nodeID string, requireConfirm bool) error {
	if node, nErr := h.store.GetNodeByID(h.cfg.TenantID, nodeID); nErr == nil && node != nil {
		if protocol.NormalizeNodeRole(node.NodeRole) == protocol.NodeRoleDevice {
			return nil
		}
		if sup, ok := node.ModuleSupport["firewall"]; ok && !sup.Supported {
			return nil
		}
	}
	if h.isPendingFirstTakeover(nodeID) {
		if h.logger != nil {
			h.logger.Info("deferring firewall push while first-time port auto-import is pending", "node_id", nodeID)
		}
		return nil
	}
	spec := h.buildFirewallAgentConfig(nodeID, requireConfirm)
	if spec == nil {
		return nil
	}
	raw, _ := json.Marshal(spec)
	return h.SendCommand(nodeID, protocol.CommandPayload{
		Action: protocol.CmdFirewallApply,
		Params: map[string]string{"config_json": string(raw)},
	})
}

func (h *Hub) PushDriveNode(nodeID string) error {
	cfg := h.buildDriveAgentConfig(nodeID)
	if cfg == nil {
		cfg = &protocol.DriveAgentConfig{Enabled: false}
	}
	raw, _ := json.Marshal(cfg)
	return h.SendCommand(nodeID, protocol.CommandPayload{
		Action: protocol.CmdDriveApply,
		Params: map[string]string{"config_json": string(raw)},
	})
}

func (h *Hub) PushProxyNode(nodeID string) error {
	cfg := h.buildProxyAgentConfig(nodeID)
	if cfg == nil {
		cfg = &protocol.ProxyAgentConfig{}
	}
	raw, _ := json.Marshal(cfg)
	return h.SendCommand(nodeID, protocol.CommandPayload{
		Action: protocol.CmdProxyApply,
		Params: map[string]string{"config_json": string(raw)},
	})
}

func (h *Hub) nodeHasActiveSites(nodeID string) (protocol.SiteNodeSettings, []protocol.SiteRecord, bool) {
	st, err := h.store.GetSiteNodeSettings(nodeID)
	if err != nil {
		return protocol.DefaultSiteNodeSettings(nodeID), nil, false
	}
	list, _ := h.store.ListSites(nodeID)
	if !st.Enabled {
		return st, list, false
	}
	if st.CustomCaddyfileMode && strings.TrimSpace(st.CustomCaddyfile) != "" {
		return st, list, true
	}
	for _, s := range list {
		if s.Enabled {
			return st, list, true
		}
	}
	return st, list, false
}

func (h *Hub) autoSiteFirewallPorts(nodeID string) []protocol.FirewallPortRule {
	st, list, active := h.nodeHasActiveSites(nodeID)
	if !active || !st.AutoOpenFirewall {
		return nil
	}
	anyHTTPS := st.CustomCaddyfileMode
	for _, s := range list {
		if s.Enabled && (s.EffectiveTLSMode() != "off" || (s.CustomBlockMode && strings.TrimSpace(s.TLSMode) == "")) {
			anyHTTPS = true
			break
		}
	}
	out := []protocol.FirewallPortRule{
		{Proto: "tcp", Port: st.HTTPPort, Action: "accept", Source: "site", Remark: "网站托管 HTTP (Caddy)"},
	}
	if anyHTTPS && st.HTTPSPort != st.HTTPPort {
		httpsProto := "both"
		if st.DisableHTTP3 {
			httpsProto = "tcp"
		}
		out = append(out, protocol.FirewallPortRule{
			Proto: httpsProto, Port: st.HTTPSPort, Action: "accept", Source: "site", Remark: "网站托管 HTTPS (Caddy)",
		})
	}
	return out
}

func (h *Hub) hydrateSiteCertRefs(list []protocol.SiteRecord) []protocol.SiteRecord {
	if len(list) == 0 {
		return list
	}
	certs, err := h.store.ListSiteCerts()
	if err != nil || len(certs) == 0 {
		return list
	}
	certMap := make(map[string]protocol.SiteCertRecord, len(certs))
	for _, c := range certs {
		certMap[c.ID] = c
	}
	out := make([]protocol.SiteRecord, len(list))
	copy(out, list)
	for i := range out {
		if out[i].CertID != "" {
			if c, ok := certMap[out[i].CertID]; ok {
				out[i].CertName = c.Name
				out[i].CustomCertPEM = c.CertPEM
				out[i].CustomKeyPEM = c.KeyPEM
				_, _, _, out[i].CustomCertInfo = protocol.ParseCertPEMMeta(c.CertPEM)
			}
		}
	}
	return out
}

func (h *Hub) buildSiteAgentConfig(nodeID string) *protocol.SiteAgentConfig {
	st, err := h.store.GetSiteNodeSettings(nodeID)
	if err != nil {
		return nil
	}
	list, _ := h.store.ListSites(nodeID)
	list = h.hydrateSiteCertRefs(list)
	return &protocol.SiteAgentConfig{
		Enabled:             st.Enabled,
		HTTPPort:            st.HTTPPort,
		HTTPSPort:           st.HTTPSPort,
		ACMEEmail:           st.ACMEEmail,
		AutoFail2ban:        st.AutoFail2ban,
		DisableHTTP3:        st.DisableHTTP3,
		PassRealIP:          st.PassRealIP,
		GlobalDirectives:    st.GlobalDirectives,
		CustomCaddyfileMode: st.CustomCaddyfileMode,
		CustomCaddyfile:     st.CustomCaddyfile,
		Sites:               list,
	}
}

func (h *Hub) PushSitesNode(nodeID string) error {
	cfg := h.buildSiteAgentConfig(nodeID)
	if cfg == nil {
		cfg = &protocol.SiteAgentConfig{}
	}
	raw, _ := json.Marshal(cfg)
	return h.SendCommand(nodeID, protocol.CommandPayload{
		Action: protocol.CmdSitesApply,
		Params: map[string]string{"config_json": string(raw)},
	})
}

// ReconcileSitesFail2banJails automatically wires Caddy's structured JSON access log into
// OmniPulse's cluster-wide Fail2ban CustomLogJails whenever any node has AutoFail2ban enabled.
func (h *Hub) ReconcileSitesFail2banJails() {
	allSettings, err := h.store.ListAllSiteNodeSettings()
	if err != nil {
		return
	}
	var targetNodes []string
	for _, st := range allSettings {
		if !st.Enabled {
			continue
		}
		list, _ := h.store.ListSites(st.NodeID)
		want := st.AutoFail2ban && (st.CustomCaddyfileMode && strings.TrimSpace(st.CustomCaddyfile) != "")
		if !want {
			for _, s := range list {
				if s.Enabled && (s.AutoFail2ban || st.AutoFail2ban) {
					want = true
					break
				}
			}
		}
		if want {
			targetNodes = append(targetNodes, st.NodeID)
		}
	}

	pol := h.LoadBanPolicy()
	kept := make([]protocol.CustomLogJail, 0, len(pol.CustomJails)+2)
	for _, j := range pol.CustomJails {
		if j.Name == "sites-probe-guard" || j.Name == "sites-flood-guard" {
			continue
		}
		kept = append(kept, j)
	}
	if len(targetNodes) > 0 {
		kept = append(kept,
			protocol.CustomLogJail{
				Name:        "sites-probe-guard",
				Enabled:     true,
				Nodes:       targetNodes,
				Source:      sites.DefaultAccessLogPath,
				Pattern:     `"(?:client_ip|remote_ip)":"(?P<ip>[0-9a-fA-F:.]+)".*"uri":"[^"]*(?:/\.env|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/\.git/|/actuator|\.\./)`,
				IgnoreRegex: `Googlebot|bingbot|UptimeRobot`,
				WindowSec:   300,
				Threshold:   2,
				BanHours:    72,
				Remark:      "网站托管自动防护：敏感路径/注入扫描秒封（自动联动）",
			},
			protocol.CustomLogJail{
				Name:        "sites-flood-guard",
				Enabled:     true,
				Nodes:       targetNodes,
				Source:      sites.DefaultAccessLogPath,
				Pattern:     `"(?:client_ip|remote_ip)":"(?P<ip>[0-9a-fA-F:.]+)".*"status":(?:401|403|404)\b`,
				IgnoreRegex: `Googlebot|bingbot|UptimeRobot`,
				WindowSec:   60,
				Threshold:   30,
				BanHours:    24,
				Remark:      "网站托管自动防护：高频 401/403/404 暴力扫描拦截（自动联动）",
			},
		)
	}
	before, _ := json.Marshal(pol.CustomJails)
	after, _ := json.Marshal(kept)
	if string(before) == string(after) {
		return
	}
	pol.CustomJails = kept
	_ = h.SaveBanPolicy(pol)
}

// SyncSiteAndFirewall applies Caddy site config, updates managed Fail2ban jails, and opens/closes
// site HTTP/HTTPS ports in nftables automatically (including Strict Whitelist exempt ports).
func (h *Hub) SyncSiteAndFirewall(nodeID string) error {
	h.ReconcileSitesFail2banJails()
	if fp, err := h.store.GetFirewallPolicy(nodeID); err == nil && fp != nil && fp.TakeoverEnabled && h.IsNodeOnline(nodeID) {
		go func(id string) { _ = h.PushFirewallNode(id, false) }(nodeID)
	}
	if h.IsNodeOnline(nodeID) {
		return h.PushSitesNode(nodeID)
	}
	return nil
}

func (h *Hub) SetShellPilotEmbedded(sockPath, secret string) {
	h.spEmbedMu.Lock()
	h.spEmbedSock = strings.TrimSpace(sockPath)
	h.spEmbedSecret = strings.TrimSpace(secret)
	h.spEmbedMu.Unlock()
}

func (h *Hub) loadShellPilotConfig() config.ShellPilotSyncConfig {
	spCfg := h.cfg.ShellPilotSync
	if rawCfg, ok, _ := h.store.GetKV("shellpilot_sync_config"); ok && rawCfg != "" {
		_ = json.Unmarshal([]byte(h.decryptSecret(rawCfg)), &spCfg)
	}
	h.spEmbedMu.RLock()
	sock, sec := h.spEmbedSock, h.spEmbedSecret
	h.spEmbedMu.RUnlock()
	if strings.ToLower(strings.TrimSpace(spCfg.Mode)) != "external" && sock != "" && sec != "" {
		spCfg.Mode = "embedded"
		spCfg.Enabled = true
		spCfg.UnixSocket = sock
		spCfg.BaseURL = "unix://" + sock
		spCfg.InternalSecret = sec
	}
	return spCfg
}

// DeleteNodeFromShellPilot deletes ONLY the exact bound ShellPilot host belonging to nodeID
// (never touching user-added non-Agent hosts) and clears external_sync_bindings.
func (h *Hub) DeleteNodeFromShellPilot(nodeID string) {
	unlock := h.lockShellPilotSync(nodeID)
	defer unlock()
	h.CloseSSHTunnelBridge(nodeID)

	binding, err := h.store.GetExternalBinding(nodeID, "shellpilot")
	if err != nil || binding == nil || strings.TrimSpace(binding.ExternalID) == "" {
		_ = h.store.DeleteExternalBinding(nodeID, "shellpilot")
		return
	}
	spCfg := h.loadShellPilotConfig()
	if spCfg.Enabled && strings.TrimSpace(spCfg.BaseURL) != "" {
		if cl, cErr := sshmgmt.NewShellPilotClient(spCfg); cErr == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = cl.DeleteHost(ctx, binding.ExternalID)
			cancel()
		}
	}
	_ = h.store.DeleteExternalBinding(nodeID, "shellpilot")
}

func (h *Hub) SyncNodeToShellPilot(nodeID string) {
	unlock := h.lockShellPilotSync(nodeID)
	defer unlock()

	spCfg := h.loadShellPilotConfig()
	if !spCfg.Enabled || strings.TrimSpace(spCfg.BaseURL) == "" {
		return
	}
	node, err := h.store.GetNodeByID(h.cfg.TenantID, nodeID)
	if err != nil {
		return
	}
	if !node.Capabilities.ShellPilot {
		h.CloseSSHTunnelBridge(nodeID)
		if binding, bErr := h.store.GetExternalBinding(nodeID, "shellpilot"); bErr == nil && binding != nil && binding.ExternalID != "" {
			if cl, cErr := sshmgmt.NewShellPilotClient(spCfg); cErr == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = cl.DeleteHost(ctx, binding.ExternalID)
				cancel()
			}
			_ = h.store.DeleteExternalBinding(nodeID, "shellpilot")
		}
		return
	}

	port := node.SSHPort
	if port <= 0 {
		port = 22
	}
	user := strings.TrimSpace(node.SSHUser)
	if user == "" {
		user = "root"
	}

	meshIP := ""
	meshRunning := false
	if mn, mErr := h.store.GetMeshNode(nodeID); mErr == nil && mn != nil {
		meshIP = strings.TrimSpace(mn.MeshIP)
		meshRunning = mn.Enabled && mn.Status == "running" && meshIP != ""
	}

	targetHost := ""
	targetPort := port
	syncedLabel := ""

	// Unified Agent Tunnel: Embedded UDS ShellPilot connects via Master's localhost loopback
	// bridge directly into the node's Agent WSS connection — zero dependency on EasyTier or public SSH ports!
	isEmbedded := strings.EqualFold(strings.TrimSpace(spCfg.Mode), "embedded") && strings.TrimSpace(spCfg.UnixSocket) != ""
	hasTunnel := h.NodeSupportsTunnel(nodeID) || (node.SysMetrics != nil && node.SysMetrics.TunnelSupported)
	if isEmbedded && hasTunnel {
		if bridgePort, bErr := h.EnsureSSHTunnelBridge(nodeID, port); bErr == nil && bridgePort > 0 {
			targetHost = "127.0.0.1"
			targetPort = bridgePort
			syncedLabel = "agent-tunnel"
		}
	}

	if targetHost == "" {
		targetHost = node.PublicIPv4
		if spCfg.PreferMeshIP && meshRunning {
			targetHost = meshIP
		}
		if targetHost == "" {
			targetHost = node.PublicIPv6
		}
		syncedLabel = targetHost
	}
	if targetHost == "" {
		return
	}

	cl, err := sshmgmt.NewShellPilotClient(spCfg)
	if err != nil {
		return
	}
	privKey := ""
	if kp := h.SSHKeyPair(); kp != nil {
		privKey = kp.PrivatePEM
	}
	payload := sshmgmt.ShellPilotHostPayload{
		Name:          node.Alias,
		Host:          targetHost,
		Port:          targetPort,
		Username:      user,
		AuthType:      "key",
		PrivateKey:    privKey,
		Group:         "OmniPulse",
		ManagedBy:     "omnipulse",
		ManagedNodeID: nodeID,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	staleExtID := ""
	if binding, bErr := h.store.GetExternalBinding(nodeID, "shellpilot"); bErr == nil && binding != nil && binding.ExternalID != "" {
		uErr := cl.UpdateHost(ctx, binding.ExternalID, payload)
		if uErr == nil {
			_ = h.store.UpsertExternalBinding(storage.ExternalSyncBinding{
				NodeID: nodeID, Target: "shellpilot", ExternalID: binding.ExternalID, SyncedAddr: syncedLabel,
			})
			return
		}
		if !sshmgmt.IsShellPilotNotFound(uErr) {
			return
		}
		staleExtID = strings.TrimSpace(binding.ExternalID)
	}

	var natEntryHost string
	if rawNat, ok, _ := h.store.GetKV("node_nat_config:" + nodeID); ok && strings.TrimSpace(rawNat) != "" {
		var nc NATConfig
		if json.Unmarshal([]byte(rawNat), &nc) == nil && nc.EntryMode == NATEntryModeCustom {
			natEntryHost = strings.TrimSpace(nc.EntryHost)
		}
	}

	var hosts []sshmgmt.ShellPilotHostRecord
	bound := make(map[string]bool)
	if listed, lErr := cl.ListHosts(ctx); lErr == nil && len(listed) > 0 {
		hosts = listed
		if allB, bErr := h.store.ListExternalBindings("shellpilot"); bErr == nil {
			for _, b := range allB {
				if b.NodeID != nodeID {
					bound[b.ExternalID] = true
				}
			}
		}

		// Pass 1: Rebind in-place by exact OmniPulse managedNodeId (survives alias/IP changes without ID churn)
		for _, rh := range hosts {
			if bound[rh.ID] || rh.ManagedBy != "omnipulse" || rh.ManagedNodeID != nodeID {
				continue
			}
			updPayload := payload
			if staleExtID != "" && staleExtID != rh.ID {
				updPayload.MigrateFromIDs = []string{staleExtID}
			}
			if cl.UpdateHost(ctx, rh.ID, updPayload) == nil {
				_ = h.store.UpsertExternalBinding(storage.ExternalSyncBinding{
					NodeID: nodeID, Target: "shellpilot", ExternalID: rh.ID, SyncedAddr: syncedLabel,
				})
				return
			}
		}

		// Pass 2: Legacy OmniPulse-group name + address match
		for _, rh := range hosts {
			if bound[rh.ID] || rh.Group != "OmniPulse" {
				continue
			}
			addrMatch := rh.Host == targetHost || rh.Host == "127.0.0.1" || (node.PublicIPv4 != "" && rh.Host == node.PublicIPv4) || (meshIP != "" && rh.Host == meshIP)
			if rh.Name == node.Alias && addrMatch {
				updPayload := payload
				if staleExtID != "" && staleExtID != rh.ID {
					updPayload.MigrateFromIDs = []string{staleExtID}
				}
				if cl.UpdateHost(ctx, rh.ID, updPayload) == nil {
					_ = h.store.UpsertExternalBinding(storage.ExternalSyncBinding{
						NodeID: nodeID, Target: "shellpilot", ExternalID: rh.ID, SyncedAddr: syncedLabel,
					})
					return
				}
			}
		}
	}

	// Pass 3: Creating a new ShellPilot host — collect replaced stale ID and any matching manual host IDs
	// so ShellPilot migrates/inherits MCP & CLI authorization cleanly instead of dropping the host out of scope.
	var migrateIDs []string
	addMigrateID := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		for _, existing := range migrateIDs {
			if existing == id {
				return
			}
		}
		migrateIDs = append(migrateIDs, id)
	}
	if staleExtID != "" {
		addMigrateID(staleExtID)
	}
	normAlias := strings.TrimSpace(node.Alias)
	for _, rh := range hosts {
		if bound[rh.ID] || rh.ManagedBy == "omnipulse" {
			continue
		}
		nameMatch := normAlias != "" && strings.EqualFold(strings.TrimSpace(rh.Name), normAlias)
		rhHost := strings.TrimSpace(rh.Host)
		ipMatch := rhHost != "" && rhHost != "127.0.0.1" && (
			(node.PublicIPv4 != "" && strings.EqualFold(rhHost, strings.TrimSpace(node.PublicIPv4))) ||
				(node.PublicIPv6 != "" && strings.EqualFold(rhHost, strings.TrimSpace(node.PublicIPv6))) ||
				(natEntryHost != "" && strings.EqualFold(rhHost, natEntryHost)) ||
				(meshIP != "" && strings.EqualFold(rhHost, meshIP)))
		if nameMatch || ipMatch {
			addMigrateID(rh.ID)
		}
	}
	if len(migrateIDs) > 0 {
		payload.MigrateFromIDs = migrateIDs
	}

	if extID, cErr := cl.CreateHost(ctx, payload); cErr == nil && extID != "" {
		_ = h.store.UpsertExternalBinding(storage.ExternalSyncBinding{
			NodeID: nodeID, Target: "shellpilot", ExternalID: extID, SyncedAddr: syncedLabel,
		})
		h.shellPilotMCPMu.Lock()
		mcpErr := cl.EnsureMCPHostAuthorized(ctx, extID)
		h.shellPilotMCPMu.Unlock()
		if mcpErr != nil && h.logger != nil {
			h.logger.Warn("auto-enable shellpilot mcp host authorization failed",
				"node_id", nodeID, "ext_id", extID, "error", mcpErr)
		}
	}
}

// CanReachDriveViaMesh checks whether nodeID's EasyTier private mesh Drive listener
// is reachable via TCP (used as a fast UI/mount hint when Agent WSS is offline).
func (h *Hub) CanReachDriveViaMesh(nodeID string) bool {
	mn, err := h.store.GetMeshNode(nodeID)
	if err != nil || mn == nil || !mn.Enabled || strings.TrimSpace(mn.MeshIP) == "" {
		return false
	}
	di, err := h.store.GetDriveInstance(nodeID)
	if err != nil || di == nil || !di.Enabled {
		return false
	}
	port := h.driveMeshPort(nodeID)
	conn, dErr := net.DialTimeout("tcp", net.JoinHostPort(strings.TrimSpace(mn.MeshIP), strconv.Itoa(port)), 500*time.Millisecond)
	if dErr != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// sendDriveRPCViaMesh routes Drive RPC calls (Web Drive UI, Per-Drive WebDAV,
// file download/management, cross-node transfers) over the encrypted EasyTier private mesh listener (<meshIP>:<port>)
// authenticated by the node's own secret.
func (h *Hub) sendDriveRPCViaMesh(ctx context.Context, nodeID string, req protocol.RPCRequestPayload) (protocol.RPCResponsePayload, error) {
	resp, _, err := h.sendDriveRPCViaMeshWithOpts(ctx, nodeID, req, false)
	return resp, err
}

func (h *Hub) sendDriveRPCViaMeshWithOpts(ctx context.Context, nodeID string, req protocol.RPCRequestPayload, requireRunning bool) (protocol.RPCResponsePayload, bool, error) {
	mn, err := h.store.GetMeshNode(nodeID)
	if err != nil || mn == nil || !mn.Enabled || strings.TrimSpace(mn.MeshIP) == "" {
		return protocol.RPCResponsePayload{}, false, errors.New("mesh not enabled for drive")
	}
	if requireRunning && mn.Status != "running" {
		return protocol.RPCResponsePayload{}, false, errors.New("mesh not running on node")
	}
	di, err := h.store.GetDriveInstance(nodeID)
	if err != nil || di == nil || !di.Enabled {
		return protocol.RPCResponsePayload{}, false, errors.New("drive not enabled on node")
	}
	nodeSecret, exists, err := h.store.GetNodeAuth(h.cfg.TenantID, nodeID)
	if err != nil || !exists || strings.TrimSpace(nodeSecret) == "" {
		return protocol.RPCResponsePayload{}, false, errors.New("node secret unavailable for mesh drive")
	}
	port := h.driveMeshPort(nodeID)
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return protocol.RPCResponsePayload{}, false, err
	}
	targetURL := "http://" + net.JoinHostPort(strings.TrimSpace(mn.MeshIP), strconv.Itoa(port)) + drive.MeshRPCPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return protocol.RPCResponsePayload{}, false, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(drive.MeshRPCHeader, drive.MeshRPCToken(nodeSecret))

	client := h.meshDriveClient
	if client == nil {
		client = &http.Client{
			Timeout: 45 * time.Second,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			},
		}
	}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return protocol.RPCResponsePayload{}, true, err
	}
	defer func() { _ = httpResp.Body.Close() }()
	if httpResp.StatusCode != http.StatusOK {
		return protocol.RPCResponsePayload{}, true, fmt.Errorf("mesh drive status %d", httpResp.StatusCode)
	}
	rawResp, err := io.ReadAll(io.LimitReader(httpResp.Body, 64<<20))
	if err != nil {
		return protocol.RPCResponsePayload{}, true, err
	}
	var rpcResp protocol.RPCResponsePayload
	if err := json.Unmarshal(rawResp, &rpcResp); err != nil {
		return protocol.RPCResponsePayload{}, true, err
	}
	if h.logger != nil {
		h.logger.Debug("drive rpc served via easytier mesh", "node_id", nodeID, "method", req.Method)
	}
	return rpcResp, true, nil
}

func (h *Hub) driveMeshPort(nodeID string) int {
	if raw, ok, _ := h.store.GetKV("drive_mesh_port:" + nodeID); ok && raw != "" {
		if p, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 18989
}

func (h *Hub) PushAllEnabledMeshNodes() {
	nodes, err := h.store.ListNodes(h.cfg.TenantID, "")
	if err != nil {
		return
	}
	live := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		live[n.ID] = true
	}
	allMesh, err := h.store.ListMeshNodes()
	if err != nil {
		return
	}
	for _, m := range allMesh {
		if m.Enabled && live[m.NodeID] {
			_ = h.PushMeshNode(m.NodeID)
		}
	}
}
