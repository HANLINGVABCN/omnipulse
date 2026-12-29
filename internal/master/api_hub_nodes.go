package master

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// --- Node Lock, Capabilities & Delete ---

func (s *Server) handleNodeSubRoutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodDelete {
		uninstall := r.URL.Query().Get("uninstall") != "0"
		cleanedRefs := 0
		if r.URL.Query().Get("cleanup_refs") == "1" {
			cleanedRefs = s.CleanupCrossNodeSiteRefs(nodeID)
		}
		sent, err := s.DeleteNodeWithUninstall(nodeID, uninstall)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": nodeID, "uninstall_sent": sent, "cleaned_site_refs": cleanedRefs})
		return
	}

	if len(parts) == 2 && parts[1] == "delete-check" && r.Method == http.MethodGet {
		refs := s.FindCrossNodeSiteRefs(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": nodeID, "cross_site_refs": refs})
		return
	}

	if len(parts) == 2 && parts[1] == "detail" && r.Method == http.MethodGet {
		s.handleNodeDetail(w, r, nodeID)
		return
	}

	if len(parts) == 2 && parts[1] == "status" && r.Method == http.MethodGet {
		s.handleNodeStatus(w, r, nodeID)
		return
	}

	if len(parts) == 2 && parts[1] == "metrics-history" {
		s.handleNodeMetricsHistory(w, r, nodeID)
		return
	}

	if len(parts) >= 2 && parts[1] == "quota" {
		sub := ""
		if len(parts) >= 3 {
			sub = parts[2]
		}
		s.handleNodeTrafficQuota(w, r, nodeID, sub)
		return
	}

	if len(parts) == 2 && parts[1] == "lock" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		var req struct {
			Locked bool `json:"locked"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := s.store.SetNodeProtectedLock(s.cfg.TenantID, nodeID, req.Locked); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = s.hub.PushConfigSync(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "protected_lock": req.Locked})
		return
	}

	if len(parts) == 2 && parts[1] == "capabilities" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Capabilities   protocol.NodeCapabilities `json:"capabilities"`
			NodeRole       *string                   `json:"node_role,omitempty"`
			ProtectedLock  *bool                     `json:"protected_lock,omitempty"`
			SSHPort        *int                      `json:"ssh_port,omitempty"`
			SSHUser        *string                   `json:"ssh_user,omitempty"`
			IPCareRegionID string                    `json:"ip_care_region_id,omitempty"`
			IPCareFeatures *config.FeatureToggles    `json:"ip_care_features,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		locked := node.ProtectedLock
		if req.ProtectedLock != nil {
			locked = *req.ProtectedLock
		}
		sshPort := node.SSHPort
		if req.SSHPort != nil {
			sshPort = *req.SSHPort
		}
		sshUser := node.SSHUser
		if req.SSHUser != nil {
			sshUser = *req.SSHUser
		}
		if err := s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, req.Capabilities, locked, "", sshPort, sshUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if req.NodeRole != nil && strings.TrimSpace(*req.NodeRole) != "" {
			_ = s.store.SetNodeRole(s.cfg.TenantID, nodeID, *req.NodeRole)
		}
		if err := s.applyIPCareCapabilityTransition(node, req.Capabilities.IPCare, req.IPCareRegionID, req.IPCareFeatures); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.syncMeshCapabilityTransition(node, req.Capabilities.Mesh)
		_ = s.hub.PushConfigSync(nodeID)
		go s.hub.NotifySSHNodesChanged(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip_care": req.Capabilities.IPCare})
		return
	}

	if len(parts) == 2 && parts[1] == "capability-toggle" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Module  string `json:"module"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		mod := strings.ToLower(strings.TrimSpace(req.Module))
		switch mod {
		case "mesh", "firewall", "proxy_deploy", "drive", "sites", "docker", "ip_care", "ssh":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "不支持的模块标识: " + mod})
			return
		}
		if node.ProtectedLock && req.Enabled && (mod == "mesh" || mod == "firewall" || mod == "proxy_deploy" || mod == "sites" || mod == "docker") {
			writeJSON(w, http.StatusLocked, map[string]any{"ok": false, "error": "该节点已开启高敏保护锁，请先到节点配置解锁后再开启此模块"})
			return
		}
		caps := node.Capabilities
		switch mod {
		case "mesh":
			caps.Mesh = req.Enabled
		case "firewall":
			caps.Firewall = req.Enabled
		case "proxy_deploy":
			caps.ProxyDeploy = req.Enabled
		case "drive":
			caps.Drive = req.Enabled
		case "sites":
			caps.Sites = req.Enabled
		case "docker":
			caps.Docker = req.Enabled
		case "ip_care":
			caps.IPCare = req.Enabled
		case "ssh":
			caps.SSH = req.Enabled
		}
		if err := s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if mod == "ip_care" {
			if err := s.applyIPCareCapabilityTransition(node, req.Enabled, "", nil); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		if mod == "mesh" {
			s.syncMeshCapabilityTransition(node, req.Enabled)
		}
		_ = s.hub.PushConfigSync(nodeID)
		if mod == "ssh" {
			go s.hub.NotifySSHNodesChanged(nodeID)
		}
		supported := true
		reason := ""
		if sup, ok := node.ModuleSupport[mod]; ok && !sup.Supported {
			supported = false
			reason = sup.Reason
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"node_id":      nodeID,
			"module":       mod,
			"enabled":      req.Enabled,
			"supported":    supported,
			"reason":       reason,
			"capabilities": caps,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "ipcare" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Enabled  bool                   `json:"enabled"`
			RegionID string                 `json:"region_id,omitempty"`
			Features *config.FeatureToggles `json:"features,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if node.NodeType == "proxy" && !req.Enabled {
			http.Error(w, "纯代理节点属于 IP 养护专用节点，不支持移出；如需移除请直接删除该代理节点", http.StatusBadRequest)
			return
		}
		caps := node.Capabilities
		caps.IPCare = req.Enabled
		if err := s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.applyIPCareCapabilityTransition(node, req.Enabled, req.RegionID, req.Features); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pushed := true
		syncMsg := "pushed live via WSS"
		if err := s.hub.PushConfigSync(nodeID); err != nil {
			pushed = false
			syncMsg = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"node_id":      nodeID,
			"ip_care":      req.Enabled,
			"pushed_live":  pushed,
			"sync_message": syncMsg,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "meta" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Alias        string  `json:"alias"`
			NodeRole     *string `json:"node_role,omitempty"`
			SSHUser      *string `json:"ssh_user"`
			SSHPort      *int    `json:"ssh_port"`
			DriveRootDir string  `json:"drive_root_dir"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		alias := strings.TrimSpace(req.Alias)
		if alias == "" {
			alias = node.Alias
		}
		detPort, detUser := s.hub.DetectedSSHForNode(nodeID)
		sshUser := node.SSHUser
		if req.SSHUser != nil {
			u := strings.TrimSpace(*req.SSHUser)
			if u == "" {
				// Explicitly cleared: adopt live detected user immediately if online, or leave "" to auto-detect on next heartbeat.
				sshUser = detUser
			} else {
				sshUser = u
			}
		}
		sshPort := node.SSHPort
		if req.SSHPort != nil {
			p := *req.SSHPort
			if p <= 0 || p > 65535 {
				// Explicitly cleared (0): adopt live detected primary port immediately if online, or save 0 to auto-detect on next heartbeat.
				sshPort = detPort
			} else {
				sshPort = p
			}
		}
		if err := s.store.UpdateNodeMeta(s.cfg.TenantID, nodeID, alias, sshPort, sshUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if req.NodeRole != nil && strings.TrimSpace(*req.NodeRole) != "" {
			_ = s.store.SetNodeRole(s.cfg.TenantID, nodeID, *req.NodeRole)
		}
		if dRoot := strings.TrimSpace(req.DriveRootDir); dRoot != "" {
			var rec storage.DriveInstanceRecord
			if curDrive, gErr := s.store.GetDriveInstance(nodeID); gErr == nil && curDrive != nil {
				rec = *curDrive
			}
			rec.NodeID = nodeID
			rec.RootDir = dRoot
			_ = s.store.UpsertDriveInstance(rec)
		}
		if sshPort != node.SSHPort {
			if sshPort > 0 {
				s.hub.UpdateSSHTunnelBridgePort(nodeID, sshPort)
			}
			s.hub.clearMeshFailure(nodeID)
			go func(id string) {
				if fp, fErr := s.store.GetFirewallPolicy(id); fErr == nil && fp.TakeoverEnabled {
					_ = s.hub.PushFirewallNode(id, false)
				}
			}(nodeID)
		}
		_ = s.hub.PushConfigSync(nodeID)
		_ = s.hub.PushDriveNode(nodeID)
		go s.hub.NotifySSHNodesChanged(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ssh_port": sshPort, "ssh_user": sshUser})
		return
	}
	http.NotFound(w, r)
}

func (s *Server) applyIPCareCapabilityTransition(node *storage.NodeRecord, enabled bool, regionID string, features *config.FeatureToggles) error {
	if node == nil || node.NodeType == "proxy" {
		return nil
	}
	if !enabled {
		// Clear live reported runtime profiles immediately; desired_config_json is kept
		// as a saved draft and PushConfigSync will send an empty Profiles slice to stop agent loops.
		_ = s.store.ClearNodeRuntimeProfiles(s.cfg.TenantID, node.ID)
		return nil
	}
	alias, tags, _, profs, err := s.store.GetNodeConfig(s.cfg.TenantID, node.ID)
	if err != nil {
		return err
	}
	regionID = strings.TrimSpace(regionID)
	changed := false
	if len(profs) == 0 {
		np := config.DefaultInitialProfile(regionID, "adaptive")
		if features != nil {
			np.ApplyFeatures(*features)
		}
		profs = []config.ProfileConfig{np}
		changed = true
	} else if regionID != "" || features != nil {
		for i := range profs {
			if regionID != "" {
				rc := config.RegionConfig{}
				if strings.Contains(regionID, "-") {
					rc.ID = regionID
				} else {
					rc.Code = strings.ToUpper(regionID)
				}
				profs[i].Region = rc
			}
			if features != nil {
				profs[i].ApplyFeatures(*features)
			}
		}
		changed = true
	}
	if !changed {
		return nil
	}
	if err := config.ValidateProfiles(profs); err != nil {
		return fmt.Errorf("invalid ip_care profiles: %w", err)
	}
	_, err = s.store.UpdateNodeConfig(s.cfg.TenantID, node.ID, alias, tags, profs)
	return err
}

// syncMeshCapabilityTransition keeps mesh_nodes.enabled and the live EasyTier process
// strictly synchronized whenever the user disables the mesh capability in node config or drawer.
func (s *Server) syncMeshCapabilityTransition(node *storage.NodeRecord, meshEnabled bool) {
	if node == nil || node.NodeType == "proxy" {
		return
	}
	if meshEnabled {
		return
	}
	mn, err := s.store.GetMeshNode(node.ID)
	if err != nil || mn == nil || !mn.Enabled {
		return
	}
	wasRelay := mn.Role == "relay"
	mn.Enabled = false
	mn.Status = "stopped"
	mn.Peers = nil
	_ = s.store.UpsertMeshNode(*mn)
	_ = s.hub.PushMeshNode(node.ID)
	if wasRelay {
		go s.hub.PushAllEnabledMeshNodes()
	}
	go s.hub.BroadcastMeshWhitelist()
}
