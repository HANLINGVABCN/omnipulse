package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// installFakeDocker installs a deterministic mock `docker` executable in a temp dir
// prepended to PATH so all Manager RPC flows can be tested without a real Docker daemon.
func installFakeDocker(t *testing.T, extWorkDir, extComposeFile string) string {
	t.Helper()
	binDir := t.TempDir()
	script := fmt.Sprintf(`#!/bin/sh
cmd="$1"
shift
case "$cmd" in
  info)
    case "$*" in
      *ContainersStopped*)
        echo "27.1.0|2|1|3|4"
        ;;
      *)
        echo "27.1.0|2|3"
        ;;
    esac
    exit 0
    ;;
  compose)
    sub="$1"
    if [ "$sub" = "version" ]; then
      echo "2.29.1"
      exit 0
    fi
    # Check for config -q dry-run validation
    for arg in "$@"; do
      if [ "$arg" = "config" ]; then
        echo "compose-config-ok"
        exit 0
      fi
    done
    echo "compose-ok:$*"
    exit 0
    ;;
  ps)
    case "$*" in
      *"com.docker.compose.project"*)
        echo "ext-1panel|%s|%s|running|1Panel-app"
        echo "my-managed|/tmp/ignored||exited|my-managed-web"
        ;;
      *"{{.Image}}|{{.Names}}"*)
        echo "nginx:alpine|/1Panel-app"
        ;;
      *)
        echo '{"ID":"abcdef1234567890","Names":"/1Panel-app","Image":"nginx:alpine","State":"running","Status":"Up 2h","Ports":"0.0.0.0:8080->80/tcp","Networks":"bridge","Labels":"com.docker.compose.project=ext-1panel,com.docker.compose.project.working_dir=%s,com.docker.compose.project.config_files=%s","CreatedAt":"2026-12-25"}'
        ;;
    esac
    exit 0
    ;;
  stats)
    echo '{"ID":"abcdef1234567890","Name":"/1Panel-app","CPUPerc":"1.5%%","MemUsage":"20MiB / 1GiB"}'
    exit 0
    ;;
  images)
    echo '{"ID":"img123","Repository":"nginx","Tag":"alpine","Size":"40MB","CreatedSince":"2 weeks ago"}'
    exit 0
    ;;
  start|stop|restart|pause|unpause|rm|update|pull|rmi|image)
    echo "docker-$cmd-ok:$*"
    exit 0
    ;;
  logs)
    echo "2026-12-25T00:00:00Z line1"
    exit 0
    ;;
  inspect)
    echo '[{"Id":"abcdef1234567890","Name":"/1Panel-app","Created":"2026-12-25","Image":"sha256:1","RestartCount":0,"State":{"Status":"running","Running":true,"Pid":99},"Config":{"Image":"nginx:alpine","Env":["NORMAL=1","DB_PASS=s3cr3t","API_KEY=k1","JWT_TOKEN=t1"],"Labels":{}},"HostConfig":{"NetworkMode":"bridge","RestartPolicy":{"Name":"unless-stopped"}},"Mounts":[],"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]},"Networks":{"bridge":{"IPAddress":"172.17.0.2"}}}}]'
    exit 0
    ;;
esac
exit 1
`, extWorkDir, extComposeFile, extWorkDir, extComposeFile)
	dockerPath := filepath.Join(binDir, "docker")
	if err := os.WriteFile(dockerPath, []byte(script), 0755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dockerPath
}

func TestExternalComposeDiscoveryBackupAntiDeleteAndAllRPCs(t *testing.T) {
	dataDir := t.TempDir()
	extDir := filepath.Join(t.TempDir(), "1panel", "apps", "app1")
	if err := os.MkdirAll(extDir, 0755); err != nil {
		t.Fatal(err)
	}
	extYml := filepath.Join(extDir, "docker-compose.yml")
	origYml := "services:\n  web:\n    image: nginx:alpine\n"
	origEnv := "APP_SECRET=old\n"
	_ = os.WriteFile(extYml, []byte(origYml), 0644)
	_ = os.WriteFile(filepath.Join(extDir, ".env"), []byte(origEnv), 0600)

	installFakeDocker(t, extDir, extYml)

	mgr := NewManager(dataDir, nil)
	ctx := context.Background()

	// 1. Status & Info
	st := mgr.Status(ctx)
	if !st.Installed || !st.DaemonRunning || !st.ComposeAvailable || st.RunningCount != 2 || st.TotalCount != 3 {
		t.Fatalf("unexpected Status: %+v", st)
	}
	rpcCall := func(method string, body any) protocol.RPCResponsePayload {
		var b64 string
		if body != nil {
			raw, _ := json.Marshal(body)
			b64 = base64.StdEncoding.EncodeToString(raw)
		}
		return mgr.HandleRPC(ctx, protocol.RPCRequestPayload{
			RequestID:  "req-1",
			Service:    "docker",
			Method:     method,
			BodyBase64: b64,
		})
	}
	if r := rpcCall("info", nil); !r.OK {
		t.Fatalf("rpc info failed: %+v", r)
	}

	// 2. List containers + stats + inspect sensitive env detection
	rList := rpcCall("list_containers", nil)
	if !rList.OK {
		t.Fatalf("list_containers failed: %+v", rList)
	}
	rInsp := rpcCall("container_inspect", map[string]any{"id": "1Panel-app"})
	if !rInsp.OK {
		t.Fatalf("container_inspect failed: %+v", rInsp)
	}
	decInsp, _ := base64.StdEncoding.DecodeString(rInsp.BodyBase64)
	var insp ContainerInspectResp
	_ = json.Unmarshal(decInsp, &insp)
	sens := 0
	for _, e := range insp.Env {
		if e.Sensitive {
			sens++
		}
	}
	if sens != 3 {
		t.Fatalf("expected 3 sensitive env vars (DB_PASS, API_KEY, JWT_TOKEN), got %d: %+v", sens, insp.Env)
	}

	// 3. Container actions, update, logs, images
	for _, act := range []string{"start", "stop", "restart", "pause", "unpause", "remove"} {
		if r := rpcCall("container_action", map[string]any{"id": "1Panel-app", "action": act, "force": true}); !r.OK {
			t.Fatalf("container_action(%s) failed: %+v", act, r)
		}
	}
	if r := rpcCall("container_action", map[string]any{"id": "1Panel-app", "action": "exec"}); r.OK {
		t.Fatal("expected unsupported container action to fail")
	}
	if r := rpcCall("container_update", map[string]any{"id": "1Panel-app", "restart_policy": "always"}); !r.OK {
		t.Fatalf("container_update failed: %+v", r)
	}
	if r := rpcCall("container_logs", map[string]any{"id": "1Panel-app", "tail": 99999}); !r.OK {
		t.Fatalf("container_logs failed: %+v", r)
	}
	if r := rpcCall("list_images", nil); !r.OK {
		t.Fatalf("list_images failed: %+v", r)
	}
	if r := rpcCall("pull_image", map[string]any{"image": "nginx:alpine"}); !r.OK {
		t.Fatalf("pull_image failed: %+v", r)
	}
	if r := rpcCall("remove_image", map[string]any{"id": "img123", "force": true}); !r.OK {
		t.Fatalf("remove_image failed: %+v", r)
	}
	if r := rpcCall("prune_images", nil); !r.OK {
		t.Fatalf("prune_images failed: %+v", r)
	}

	// 4. External Compose discovery, .omnipulse.bak backup on save, and Anti-Delete guard!
	rStacks := rpcCall("list_stacks", nil)
	if !rStacks.OK {
		t.Fatalf("list_stacks failed: %+v", rStacks)
	}
	decStacks, _ := base64.StdEncoding.DecodeString(rStacks.BodyBase64)
	if !strings.Contains(string(decStacks), "ext-1panel") || !strings.Contains(string(decStacks), "1Panel") {
		t.Fatalf("expected external 1Panel stack discovered, got: %s", string(decStacks))
	}

	// Get external stack by compose_file even with empty name (regression test for resolved projectName!)
	rGet := rpcCall("get_stack", map[string]any{"name": "", "compose_file": extYml})
	if !rGet.OK {
		t.Fatalf("get_stack external failed: %+v", rGet)
	}

	// Save external stack -> MUST create .omnipulse.bak and .env.omnipulse.bak preserving originals!
	newYml := "services:\n  web:\n    image: nginx:1.27-alpine\n"
	rSaveExt := rpcCall("save_stack", map[string]any{
		"name":         "ext-1panel",
		"compose_file": extYml,
		"compose_yaml": newYml,
		"env_text":     "APP_SECRET=new\n",
	})
	if !rSaveExt.OK {
		t.Fatalf("save_stack external failed: %+v", rSaveExt)
	}
	bakYml, err := os.ReadFile(extYml + ".omnipulse.bak")
	if err != nil || string(bakYml) != origYml {
		t.Fatalf("expected .omnipulse.bak to contain original YAML, got %q err=%v", string(bakYml), err)
	}
	bakEnv, err := os.ReadFile(filepath.Join(extDir, ".env.omnipulse.bak"))
	if err != nil || string(bakEnv) != origEnv {
		t.Fatalf("expected .env.omnipulse.bak to contain original env, got %q err=%v", string(bakEnv), err)
	}

	// Anti-delete guard: external stack MUST NEVER be deleted!
	rDelExt := rpcCall("stack_action", map[string]any{"name": "ext-1panel", "compose_file": extYml, "action": "delete"})
	if rDelExt.OK || !strings.Contains(rDelExt.Error, "安全保护") {
		t.Fatalf("expected anti-delete guard on external stack, got: %+v", rDelExt)
	}
	if _, err := os.Stat(extYml); err != nil {
		t.Fatal("external compose file must still exist after refused delete")
	}

	// External stack actions with empty name resolved cleanly via compose_file
	for _, act := range []string{"up", "pull_up", "restart", "stop", "down", "logs"} {
		if r := rpcCall("stack_action", map[string]any{"name": "", "compose_file": extYml, "action": act}); !r.OK {
			t.Fatalf("external stack_action(%s) failed: %+v", act, r)
		}
	}

	// Managed stack dry_run, save, and delete
	if r := rpcCall("save_stack", map[string]any{"name": "managed-demo", "compose_yaml": origYml, "dry_run": true}); !r.OK {
		t.Fatalf("managed dry_run failed: %+v", r)
	}
	if r := rpcCall("save_stack", map[string]any{"name": "managed-demo", "compose_yaml": origYml}); !r.OK {
		t.Fatalf("managed save failed: %+v", r)
	}
	if r := rpcCall("stack_action", map[string]any{"name": "managed-demo", "action": "delete"}); !r.OK {
		t.Fatalf("managed delete failed: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(mgr.StacksDir(), "managed-demo")); !os.IsNotExist(err) {
		t.Fatal("managed stack dir should be deleted")
	}

	// Bad base64 & unknown RPC action
	badB64 := mgr.HandleRPC(ctx, protocol.RPCRequestPayload{RequestID: "bad", Method: "info", BodyBase64: "!!!not-base64"})
	if badB64.OK {
		t.Fatal("expected invalid base64 error")
	}
	if r := rpcCall("no_such_action", nil); r.OK {
		t.Fatal("expected unknown action error")
	}

	// Source hints
	for path, want := range map[string]string{
		"/opt/1panel/apps/x":   "1Panel",
		"/data/portainer/app":  "Portainer",
		"/var/lib/casaos/app":  "CasaOS",
		"/www/server/app":      "宝塔",
		"/srv/custom/compose":  "外部已有",
	} {
		if got := detectSourceHint(path); got != want {
			t.Errorf("detectSourceHint(%q) = %q, want %q", path, got, want)
		}
	}
}
