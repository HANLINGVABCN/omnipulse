package docker

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExtractPublishedTCPPorts(t *testing.T) {
	got := ExtractPublishedTCPPorts("0.0.0.0:8080->80/tcp, :::8080->80/tcp, 127.0.0.1:3000->3000/tcp, 0.0.0.0:5353->53/udp")
	want := []int{3000, 8080}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractPublishedTCPPorts = %v, want %v", got, want)
	}
}

func TestStackValidationAndSaveList(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, nil)

	for _, bad := range []string{"", "../evil", "a/b", "bad name", "-dash", "foo;id", "a..b"} {
		if _, err := mgr.resolveStackDir(bad); err == nil {
			t.Fatalf("expected invalid stack name %q to be rejected", bad)
		}
	}

	res, err := mgr.rpcSaveStack(context.Background(), "my-blog", "", "services:\n  web:\n    image: nginx:alpine\n", "FOO=bar\n", false)
	if err != nil {
		t.Fatalf("rpcSaveStack failed: %v", err)
	}
	if res["name"] != "my-blog" {
		t.Fatalf("unexpected save result: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dir, "stacks", "my-blog", "docker-compose.yml")); err != nil {
		t.Fatalf("compose file missing: %v", err)
	}

	listed, err := mgr.rpcListStacks(context.Background())
	if err != nil {
		t.Fatalf("rpcListStacks failed: %v", err)
	}
	items, ok := listed["items"].([]StackItem)
	if !ok || len(items) != 1 || items[0].Name != "my-blog" || items[0].EnvText != "FOO=bar\n" || items[0].External {
		t.Fatalf("unexpected listed stacks: %+v", listed)
	}

	// Reject unverified arbitrary external compose_file paths
	if _, err := mgr.rpcSaveStack(context.Background(), "evil", "/etc/passwd", "services:\n  x:\n    image: alpine\n", "", false); err == nil {
		t.Fatalf("expected unverified external compose_file to be rejected")
	}

	// Reject bad container / image refs and restart policies
	if _, err := mgr.rpcContainerAction(context.Background(), "abc;rm -rf /", "restart", false); err == nil {
		t.Fatalf("expected command injection container ref to fail")
	}
	if _, err := mgr.rpcContainerUpdate(context.Background(), "ok-name", "always;id"); err == nil {
		t.Fatalf("expected invalid restart policy to fail")
	}
	if _, err := mgr.rpcRemoveImage(context.Background(), "-f;id", false); err == nil {
		t.Fatalf("expected invalid image ref to fail")
	}
	if _, err := mgr.rpcPullImage(context.Background(), "--evil"); err == nil {
		t.Fatalf("expected flag injection image ref to fail")
	}
}

func TestParseInspectJSONAndSourceHints(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, nil)

	// Create a real temp compose file to verify FileExists detection
	extDir := filepath.Join(dir, "1panel", "apps", "openresty", "openresty")
	if err := os.MkdirAll(extDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	extYml := filepath.Join(extDir, "docker-compose.yml")
	if err := os.WriteFile(extYml, []byte("services:\n  openresty:\n    image: 1panel/openresty:latest\n"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	sample := `[{
		"Id": "78c6cda63b3811223344556677889900aabbccddeeff",
		"Name": "/1Panel-openresty-JrWg",
		"Created": "2026-11-20T01:02:03Z",
		"Image": "sha256:deadbeef",
		"RestartCount": 1,
		"State": {"Status": "running", "Running": true, "Pid": 4321, "StartedAt": "2026-11-20T01:02:05Z"},
		"Config": {
			"Hostname": "vps1",
			"Image": "1panel/openresty:1.31.8.1-2-2-noble",
			"WorkingDir": "/usr/local/openresty",
			"Env": ["TZ=Asia/Shanghai", "DB_PASSWORD=supersecret", "API_TOKEN=tok123"],
			"Labels": {
				"com.docker.compose.project": "openresty",
				"com.docker.compose.service": "openresty",
				"com.docker.compose.project.working_dir": "` + filepath.ToSlash(extDir) + `",
				"com.docker.compose.project.config_files": "` + filepath.ToSlash(extYml) + `"
			}
		},
		"HostConfig": {
			"NetworkMode": "host",
			"RestartPolicy": {"Name": "always", "MaximumRetryCount": 0}
		},
		"Mounts": [
			{"Type": "bind", "Source": "/opt/1panel/apps/openresty/openresty/www", "Destination": "/www", "RW": true}
		],
		"NetworkSettings": {
			"Ports": {},
			"Networks": {"host": {"IPAddress": ""}}
		}
	}]`

	insp, err := mgr.parseInspectJSON([]byte(sample))
	if err != nil {
		t.Fatalf("parseInspectJSON: %v", err)
	}
	if insp.Name != "1Panel-openresty-JrWg" || insp.ShortID != "78c6cda63b38" || insp.NetworkMode != "host" || insp.RestartPolicy != "always" {
		t.Fatalf("unexpected inspect fields: %+v", insp)
	}
	if insp.Compose == nil || insp.Compose.Project != "openresty" || insp.Compose.Managed || insp.Compose.SourceHint != "1Panel" || !insp.Compose.FileExists {
		t.Fatalf("unexpected compose info: %+v", insp.Compose)
	}
	if len(insp.Mounts) != 1 || insp.Mounts[0].Destination != "/www" || !insp.Mounts[0].RW {
		t.Fatalf("unexpected mounts: %+v", insp.Mounts)
	}
	sensCount := 0
	for _, e := range insp.Env {
		if e.Sensitive {
			sensCount++
		}
	}
	if len(insp.Env) != 3 || sensCount != 2 {
		t.Fatalf("expected 2 sensitive env vars out of 3, got %+v", insp.Env)
	}
}
