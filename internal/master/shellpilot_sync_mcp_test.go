package master

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestSyncNodeToShellPilotPassesMigrateFromIDsAndRebindsByManagedNodeID(t *testing.T) {
	srv, _, _ := newTestMaster(t)

	var mu sync.Mutex
	hosts := []map[string]any{
		{
			"id":       "h_9yo1xzwk",
			"name":     "tamago香港",
			"host":     "112.119.58.117",
			"port":     37756,
			"username": "root",
			"group":    "nat小鸡",
		},
	}
	var lastCreateMigrate []string
	var lastUpdateID string
	var lastUpdateMigrate []string
	createCount := 0

	spSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/hosts":
			_ = json.NewEncoder(w).Encode(hosts)
		case r.Method == http.MethodPost && r.URL.Path == "/api/hosts":
			var body struct {
				Name           string   `json:"name"`
				Host           string   `json:"host"`
				Port           int      `json:"port"`
				Username       string   `json:"username"`
				Group          string   `json:"group"`
				ManagedBy      string   `json:"managedBy"`
				ManagedNodeID  string   `json:"managedNodeId"`
				MigrateFromIDs []string `json:"migrateFromIds"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			createCount++
			newID := "h_o74kg0j5"
			if createCount > 1 {
				newID = "h_recreated2"
			}
			lastCreateMigrate = append([]string(nil), body.MigrateFromIDs...)
			hosts = append(hosts, map[string]any{
				"id":            newID,
				"name":          body.Name,
				"host":          body.Host,
				"port":          body.Port,
				"username":      body.Username,
				"group":         body.Group,
				"managedBy":     body.ManagedBy,
				"managedNodeId": body.ManagedNodeID,
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": newID})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/hosts/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/hosts/")
			var body struct {
				Name           string   `json:"name"`
				Host           string   `json:"host"`
				Port           int      `json:"port"`
				MigrateFromIDs []string `json:"migrateFromIds"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			found := false
			for _, h := range hosts {
				if h["id"] == id {
					h["name"] = body.Name
					h["host"] = body.Host
					h["port"] = body.Port
					found = true
					break
				}
			}
			if !found {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
				return
			}
			lastUpdateID = id
			lastUpdateMigrate = append([]string(nil), body.MigrateFromIDs...)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer spSrv.Close()

	spCfg := config.ShellPilotSyncConfig{
		Enabled:        true,
		Mode:           "external",
		BaseURL:        spSrv.URL,
		InternalSecret: "test-secret",
	}
	rawCfg, _ := json.Marshal(spCfg)
	_ = srv.store.SetKV("shellpilot_sync_config", string(rawCfg))

	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "node-tamago", "agent", "tamago香港", nil, "sec-1", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	if err := srv.store.SetNodeCapabilities(srv.cfg.TenantID, "node-tamago", protocol.NodeCapabilities{ShellPilot: true}, false, "", 22, "root"); err != nil {
		t.Fatalf("SetNodeCapabilities: %v", err)
	}
	if err := srv.store.UpsertHeartbeat(srv.cfg.TenantID, protocol.HeartbeatPayload{
		NodeID:     "node-tamago",
		PublicIPv4: "198.51.100.88",
	}, time.Now().UTC()); err != nil {
		t.Fatalf("UpsertHeartbeat: %v", err)
	}

	// 1. Initial sync: creates new OmniPulse host & passes manual tamago香港 (h_9yo1xzwk) in migrateFromIds!
	srv.hub.SyncNodeToShellPilot("node-tamago")
	b1, err := srv.store.GetExternalBinding("node-tamago", "shellpilot")
	if err != nil || b1 == nil || b1.ExternalID != "h_o74kg0j5" {
		t.Fatalf("expected binding h_o74kg0j5, got %+v err=%v", b1, err)
	}
	if len(lastCreateMigrate) != 1 || lastCreateMigrate[0] != "h_9yo1xzwk" {
		t.Fatalf("expected CreateHost migrateFromIds=[h_9yo1xzwk], got %+v", lastCreateMigrate)
	}

	// 2. Binding lost / stale pointing to dead ID h_dead_old while h_o74kg0j5 (managedNodeId=node-tamago) exists
	// Even after node alias changes, Pass 1 rebinds in-place by managedNodeId AND passes h_dead_old in migrateFromIds!
	_ = srv.store.UpsertExternalBinding(storage.ExternalSyncBinding{
		NodeID:     "node-tamago",
		Target:     "shellpilot",
		ExternalID: "h_dead_old",
	})
	_ = srv.store.UpdateNodeMeta(srv.cfg.TenantID, "node-tamago", "tamago香港-改名", 22, "root")
	srv.hub.SyncNodeToShellPilot("node-tamago")
	b2, _ := srv.store.GetExternalBinding("node-tamago", "shellpilot")
	if b2 == nil || b2.ExternalID != "h_o74kg0j5" {
		t.Fatalf("expected in-place rebind to h_o74kg0j5 via managedNodeId, got %+v", b2)
	}
	if lastUpdateID != "h_o74kg0j5" || len(lastUpdateMigrate) != 1 || lastUpdateMigrate[0] != "h_dead_old" {
		t.Fatalf("expected UpdateHost on h_o74kg0j5 with migrateFromIds=[h_dead_old], got id=%q migrate=%+v", lastUpdateID, lastUpdateMigrate)
	}

	// 3. Old bound ID vanished from ShellPilot completely -> CreateHost passes staleExtID in migrateFromIds!
	mu.Lock()
	hosts = nil
	mu.Unlock()
	srv.hub.SyncNodeToShellPilot("node-tamago")
	b3, _ := srv.store.GetExternalBinding("node-tamago", "shellpilot")
	if b3 == nil || b3.ExternalID != "h_recreated2" {
		t.Fatalf("expected recreated binding h_recreated2, got %+v", b3)
	}
	if len(lastCreateMigrate) != 1 || lastCreateMigrate[0] != "h_o74kg0j5" {
		t.Fatalf("expected CreateHost migrateFromIds=[h_o74kg0j5], got %+v", lastCreateMigrate)
	}
}

func TestSyncNodeToShellPilotAutoAuthorizesMCPHost(t *testing.T) {
	srv, _, _ := newTestMaster(t)

	var mu sync.Mutex
	settings := map[string]any{
		"providers":  []any{map[string]any{"id": "p1", "apiKey": "sk-secret-keep-me"}},
		"models":     []any{map[string]any{"id": "m1", "name": "test-model"}},
		"mcpEnabled": true,
		"mcpHostIds": []any{"h_existing"},
	}
	settingsPutCount := 0
	var hosts []map[string]any

	spSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/hosts":
			_ = json.NewEncoder(w).Encode(hosts)
		case r.Method == http.MethodPost && r.URL.Path == "/api/hosts":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "h_new_termux"
			hosts = append(hosts, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": "h_new_termux"})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/hosts/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/settings":
			_ = json.NewEncoder(w).Encode(settings)
		case r.Method == http.MethodPut && r.URL.Path == "/api/settings":
			var next map[string]any
			_ = json.NewDecoder(r.Body).Decode(&next)
			settings = next
			settingsPutCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer spSrv.Close()

	rawCfg, _ := json.Marshal(config.ShellPilotSyncConfig{
		Enabled:        true,
		Mode:           "external",
		BaseURL:        spSrv.URL,
		InternalSecret: "test-secret",
	})
	_ = srv.store.SetKV("shellpilot_sync_config", string(rawCfg))

	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "node-phone", "agent", "TermuxPhone", nil, "sec-p", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	_ = srv.store.SetNodeCapabilities(srv.cfg.TenantID, "node-phone", protocol.NodeCapabilities{ShellPilot: true}, false, "", 8022, "u0_a595")
	_ = srv.store.UpsertHeartbeat(srv.cfg.TenantID, protocol.HeartbeatPayload{
		NodeID:     "node-phone",
		PublicIPv4: "198.51.100.77",
	}, time.Now().UTC())

	// 1. Newly synced host must be auto-appended to mcpHostIds while preserving providers/apiKey.
	srv.hub.SyncNodeToShellPilot("node-phone")
	mu.Lock()
	gotIDs, _ := settings["mcpHostIds"].([]any)
	provs, _ := settings["providers"].([]any)
	putAfterCreate := settingsPutCount
	mu.Unlock()

	if putAfterCreate != 1 {
		t.Fatalf("expected 1 PUT /api/settings after CreateHost, got %d", putAfterCreate)
	}
	if len(gotIDs) != 2 || gotIDs[0] != "h_existing" || gotIDs[1] != "h_new_termux" {
		t.Fatalf("expected mcpHostIds=[h_existing, h_new_termux], got %#v", gotIDs)
	}
	if len(provs) != 1 || provs[0].(map[string]any)["apiKey"] != "sk-secret-keep-me" {
		t.Fatalf("expected provider apiKey preserved untouched, got %#v", provs)
	}

	// 2. If user manually unchecks h_new_termux, subsequent UpdateHost sync MUST NOT re-add it.
	mu.Lock()
	settings["mcpHostIds"] = []any{"h_existing"}
	mu.Unlock()
	srv.hub.SyncNodeToShellPilot("node-phone")
	mu.Lock()
	putAfterUpdate := settingsPutCount
	gotIDs2, _ := settings["mcpHostIds"].([]any)
	mu.Unlock()
	if putAfterUpdate != 1 || len(gotIDs2) != 1 {
		t.Fatalf("subsequent UpdateHost must not override manual MCP uncheck: puts=%d ids=%#v", putAfterUpdate, gotIDs2)
	}
}
