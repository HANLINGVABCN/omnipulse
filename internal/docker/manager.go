package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

var (
	containerRefRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	stackNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	imageRefRe     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,255}$`)
	pubPortRe      = regexp.MustCompile(`(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|::1)?:(\d+)->(\d+)/(tcp|udp)`)
	sensitiveEnvRe = regexp.MustCompile(`(?i)(PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL|AUTH|PRIVATE|CERT)`)
)

// Manager manages Docker containers, images, and Compose stacks on an Agent node.
type Manager struct {
	stacksDir string
	logger    *slog.Logger
}

func NewManager(dataDir string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	// Prefer /opt/omnipulse/stacks when running under /opt/omnipulse or root, else <dataDir>/stacks.
	stacksDir := filepath.Join(dataDir, "stacks")
	if strings.TrimSpace(dataDir) == "" {
		stacksDir = "/opt/omnipulse/stacks"
	}
	return &Manager{
		stacksDir: stacksDir,
		logger:    logger,
	}
}

func (m *Manager) StacksDir() string {
	return m.stacksDir
}

func resolveDockerBin() string {
	if p, err := exec.LookPath("docker"); err == nil {
		return p
	}
	for _, c := range []string{"/usr/bin/docker", "/usr/local/bin/docker"} {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func resolveComposeCmd(ctx context.Context, dockerBin string) (string, []string) {
	if dockerBin != "" {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if err := exec.CommandContext(cctx, dockerBin, "compose", "version").Run(); err == nil {
			return dockerBin, []string{"compose"}
		}
	}
	if p, err := exec.LookPath("docker-compose"); err == nil {
		return p, nil
	}
	return "", nil
}

// Status returns a lightweight heartbeat summary (fast, 2s timeout, never blocks heartbeat).
func (m *Manager) Status(ctx context.Context) *protocol.DockerRuntimeStatus {
	st := &protocol.DockerRuntimeStatus{}
	dbin := resolveDockerBin()
	if dbin == "" {
		return st
	}
	st.Installed = true
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "info", "--format", "{{.ServerVersion}}|{{.ContainersRunning}}|{{.Containers}}").Output()
	if err != nil {
		return st
	}
	st.DaemonRunning = true
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) >= 3 {
		st.Version = strings.TrimSpace(parts[0])
		st.RunningCount, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
		st.TotalCount, _ = strconv.Atoi(strings.TrimSpace(parts[2]))
	}
	if bin, _ := resolveComposeCmd(cctx, dbin); bin != "" {
		st.ComposeAvailable = true
	}
	return st
}

// HandleRPC dispatches all "docker" RPC requests coming from Master over Agent WSS.
func (m *Manager) HandleRPC(ctx context.Context, req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	var raw json.RawMessage
	if strings.TrimSpace(req.BodyBase64) != "" {
		dec, err := base64.StdEncoding.DecodeString(req.BodyBase64)
		if err != nil {
			resp.Error = "invalid base64 body: " + err.Error()
			return resp
		}
		raw = dec
	}
	out, err := m.dispatch(ctx, req.Method, raw)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	b, mErr := json.Marshal(out)
	if mErr != nil {
		resp.Error = mErr.Error()
		return resp
	}
	resp.OK = true
	resp.BodyBase64 = base64.StdEncoding.EncodeToString(b)
	return resp
}

func (m *Manager) dispatch(ctx context.Context, action string, raw json.RawMessage) (any, error) {
	switch action {
	case "info":
		return m.rpcInfo(ctx)
	case "list_containers":
		return m.rpcListContainers(ctx)
	case "container_inspect":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcContainerInspect(ctx, p.ID)
	case "container_action":
		var p struct {
			ID     string `json:"id"`
			Action string `json:"action"` // start | stop | restart | pause | unpause | remove
			Force  bool   `json:"force"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcContainerAction(ctx, p.ID, p.Action, p.Force)
	case "container_update":
		var p struct {
			ID            string `json:"id"`
			RestartPolicy string `json:"restart_policy"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcContainerUpdate(ctx, p.ID, p.RestartPolicy)
	case "container_logs":
		var p struct {
			ID   string `json:"id"`
			Tail int    `json:"tail"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcContainerLogs(ctx, p.ID, p.Tail)
	case "list_images":
		return m.rpcListImages(ctx)
	case "pull_image":
		var p struct {
			Image string `json:"image"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcPullImage(ctx, p.Image)
	case "remove_image":
		var p struct {
			ID    string `json:"id"`
			Force bool   `json:"force"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcRemoveImage(ctx, p.ID, p.Force)
	case "prune_images":
		return m.rpcPruneImages(ctx)
	case "list_stacks":
		return m.rpcListStacks(ctx)
	case "get_stack":
		var p struct {
			Name        string `json:"name"`
			ComposeFile string `json:"compose_file"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcGetStack(ctx, p.Name, p.ComposeFile)
	case "save_stack":
		var p struct {
			Name        string `json:"name"`
			ComposeFile string `json:"compose_file"`
			ComposeYAML string `json:"compose_yaml"`
			EnvText     string `json:"env_text"`
			DryRun      bool   `json:"dry_run"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcSaveStack(ctx, p.Name, p.ComposeFile, p.ComposeYAML, p.EnvText, p.DryRun)
	case "stack_action":
		var p struct {
			Name        string `json:"name"`
			ComposeFile string `json:"compose_file"`
			Action      string `json:"action"` // up | pull_up | restart | stop | down | logs | delete
			Tail        int    `json:"tail"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid payload: %w", err)
		}
		return m.rpcStackAction(ctx, p.Name, p.ComposeFile, p.Action, p.Tail)
	default:
		return nil, fmt.Errorf("unknown docker rpc action: %s", action)
	}
}

type InfoResp struct {
	Installed        bool   `json:"installed"`
	DaemonRunning    bool   `json:"daemon_running"`
	ComposeAvailable bool   `json:"compose_available"`
	ComposeVersion   string `json:"compose_version,omitempty"`
	Version          string `json:"version,omitempty"`
	RunningCount     int    `json:"running_count"`
	StoppedCount     int    `json:"stopped_count"`
	TotalCount       int    `json:"total_count"`
	ImageCount       int    `json:"image_count"`
	StacksDir        string `json:"stacks_dir"`
	Error            string `json:"error,omitempty"`
}

func (m *Manager) rpcInfo(ctx context.Context) (InfoResp, error) {
	res := InfoResp{StacksDir: m.stacksDir}
	dbin := resolveDockerBin()
	if dbin == "" {
		res.Error = "本机尚未安装 Docker"
		return res, nil
	}
	res.Installed = true
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "info", "--format", "{{.ServerVersion}}|{{.ContainersRunning}}|{{.ContainersStopped}}|{{.Containers}}|{{.Images}}").CombinedOutput()
	if err != nil {
		res.Error = "Docker 服务未启动或无权限访问: " + strings.TrimSpace(string(out))
		return res, nil
	}
	res.DaemonRunning = true
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) >= 5 {
		res.Version = strings.TrimSpace(parts[0])
		res.RunningCount, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
		res.StoppedCount, _ = strconv.Atoi(strings.TrimSpace(parts[2]))
		res.TotalCount, _ = strconv.Atoi(strings.TrimSpace(parts[3]))
		res.ImageCount, _ = strconv.Atoi(strings.TrimSpace(parts[4]))
	}
	if bin, args := resolveComposeCmd(cctx, dbin); bin != "" {
		res.ComposeAvailable = true
		vArgs := append(append([]string{}, args...), "version", "--short")
		if vOut, vErr := exec.CommandContext(cctx, bin, vArgs...).Output(); vErr == nil {
			res.ComposeVersion = strings.TrimSpace(string(vOut))
		}
	}
	return res, nil
}

type ContainerItem struct {
	ID             string `json:"id"`
	ShortID        string `json:"short_id"`
	Name           string `json:"name"`
	Image          string `json:"image"`
	State          string `json:"state"`
	Status         string `json:"status"`
	Ports          string `json:"ports"`
	PublishedTCP   []int  `json:"published_tcp,omitempty"`
	Networks       string `json:"networks"`
	ComposeProject string `json:"compose_project,omitempty"`
	ComposeWorkDir string `json:"compose_work_dir,omitempty"`
	ComposeFile    string `json:"compose_file,omitempty"`
	CreatedAt      string `json:"created_at"`
	CPUPerc        string `json:"cpu_perc,omitempty"`
	MemUsage       string `json:"mem_usage,omitempty"`
}

func ExtractPublishedTCPPorts(portsStr string) []int {
	matches := pubPortRe.FindAllStringSubmatch(portsStr, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[int]bool)
	var out []int
	for _, m := range matches {
		if len(m) < 4 || !strings.EqualFold(m[3], "tcp") {
			continue
		}
		p, err := strconv.Atoi(m[1])
		if err == nil && p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func parseLabelsCSV(raw string) map[string]string {
	out := make(map[string]string)
	for _, kv := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

func pickComposeFile(workDir, configFiles string) string {
	for _, cand := range strings.Split(configFiles, ",") {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		if !filepath.IsAbs(cand) && workDir != "" {
			cand = filepath.Join(workDir, cand)
		}
		cand = filepath.Clean(cand)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	if workDir != "" {
		for _, fn := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
			cand := filepath.Clean(filepath.Join(workDir, fn))
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return ""
}

func detectSourceHint(dirPath string) string {
	low := strings.ToLower(filepath.ToSlash(dirPath))
	switch {
	case strings.Contains(low, "/1panel/"):
		return "1Panel"
	case strings.Contains(low, "/portainer"):
		return "Portainer"
	case strings.Contains(low, "/casaos"):
		return "CasaOS"
	case strings.Contains(low, "/bt/") || strings.Contains(low, "/www/server"):
		return "宝塔"
	default:
		return "外部已有"
	}
}

func (m *Manager) rpcListContainers(ctx context.Context) (map[string]any, error) {
	dbin := resolveDockerBin()
	if dbin == "" {
		return map[string]any{"installed": false, "items": []ContainerItem{}}, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "ps", "-a", "--no-trunc", "--format", "{{json .}}").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker ps failed: %s", strings.TrimSpace(string(out)))
	}

	var items []ContainerItem
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			ID         string `json:"ID"`
			Names      string `json:"Names"`
			Image      string `json:"Image"`
			State      string `json:"State"`
			Status     string `json:"Status"`
			Ports      string `json:"Ports"`
			Networks   string `json:"Networks"`
			Labels     string `json:"Labels"`
			CreatedAt  string `json:"CreatedAt"`
			RunningFor string `json:"RunningFor"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		shortID := raw.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		lbls := parseLabelsCSV(raw.Labels)
		proj := lbls["com.docker.compose.project"]
		workDir := lbls["com.docker.compose.project.working_dir"]
		cfgFile := pickComposeFile(workDir, lbls["com.docker.compose.project.config_files"])

		items = append(items, ContainerItem{
			ID:             raw.ID,
			ShortID:        shortID,
			Name:           strings.TrimPrefix(raw.Names, "/"),
			Image:          raw.Image,
			State:          strings.ToLower(raw.State),
			Status:         raw.Status,
			Ports:          raw.Ports,
			PublishedTCP:   ExtractPublishedTCPPorts(raw.Ports),
			Networks:       raw.Networks,
			ComposeProject: proj,
			ComposeWorkDir: workDir,
			ComposeFile:    cfgFile,
			CreatedAt:      raw.CreatedAt,
		})
	}

	// Best-effort live CPU/Mem stats for running containers (bounded to 5s so UI stays snappy).
	hasRunning := false
	for _, it := range items {
		if it.State == "running" {
			hasRunning = true
			break
		}
	}
	if hasRunning {
		sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
		sOut, sErr := exec.CommandContext(sctx, dbin, "stats", "--no-stream", "--no-trunc", "--format", "{{json .}}").Output()
		scancel()
		if sErr == nil {
			statMap := make(map[string][2]string)
			for _, ln := range strings.Split(string(sOut), "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				var sr struct {
					ID       string `json:"ID"`
					Name     string `json:"Name"`
					CPUPerc  string `json:"CPUPerc"`
					MemUsage string `json:"MemUsage"`
				}
				if json.Unmarshal([]byte(ln), &sr) == nil {
					if sr.ID != "" {
						statMap[sr.ID] = [2]string{sr.CPUPerc, sr.MemUsage}
					}
					if sr.Name != "" {
						statMap[strings.TrimPrefix(sr.Name, "/")] = [2]string{sr.CPUPerc, sr.MemUsage}
					}
				}
			}
			for i := range items {
				if st, ok := statMap[items[i].ID]; ok {
					items[i].CPUPerc = st[0]
					items[i].MemUsage = st[1]
				} else if st, ok := statMap[items[i].Name]; ok {
					items[i].CPUPerc = st[0]
					items[i].MemUsage = st[1]
				}
			}
		}
	}

	if items == nil {
		items = []ContainerItem{}
	}
	return map[string]any{"installed": true, "items": items}, nil
}

type InspectMount struct {
	Type        string `json:"type"`
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Mode        string `json:"mode,omitempty"`
	RW          bool   `json:"rw"`
}

type InspectPort struct {
	ContainerPort string `json:"container_port"`
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      string `json:"host_port,omitempty"`
	PublishedTCP  int    `json:"published_tcp,omitempty"`
}

type InspectNetwork struct {
	Name        string   `json:"name"`
	IPAddress   string   `json:"ip_address,omitempty"`
	IPv6Address string   `json:"ipv6_address,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	MacAddress  string   `json:"mac_address,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

type InspectEnv struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Sensitive bool   `json:"sensitive,omitempty"`
}

type InspectCompose struct {
	Project     string `json:"project"`
	Service     string `json:"service,omitempty"`
	WorkingDir  string `json:"working_dir,omitempty"`
	ComposeFile string `json:"compose_file,omitempty"`
	Managed     bool   `json:"managed"`
	SourceHint  string `json:"source_hint,omitempty"`
	FileExists  bool   `json:"file_exists"`
}

type ContainerInspectResp struct {
	ID            string            `json:"id"`
	ShortID       string            `json:"short_id"`
	Name          string            `json:"name"`
	Image         string            `json:"image"`
	ImageID       string            `json:"image_id"`
	CreatedAt     string            `json:"created_at"`
	State         string            `json:"state"`
	Running       bool              `json:"running"`
	Paused        bool              `json:"paused"`
	Restarting    bool              `json:"restarting"`
	OOMKilled     bool              `json:"oom_killed"`
	PID           int               `json:"pid"`
	ExitCode      int               `json:"exit_code"`
	StartedAt     string            `json:"started_at,omitempty"`
	FinishedAt    string            `json:"finished_at,omitempty"`
	Health        string            `json:"health,omitempty"`
	RestartPolicy string            `json:"restart_policy"`
	RestartCount  int               `json:"restart_count"`
	NetworkMode   string            `json:"network_mode"`
	Hostname      string            `json:"hostname,omitempty"`
	WorkingDir    string            `json:"working_dir,omitempty"`
	User          string            `json:"user,omitempty"`
	Entrypoint    []string          `json:"entrypoint,omitempty"`
	Cmd           []string          `json:"cmd,omitempty"`
	MemoryBytes   int64             `json:"memory_bytes,omitempty"`
	NanoCPUs      int64             `json:"nano_cpus,omitempty"`
	Networks      []InspectNetwork  `json:"networks"`
	Ports         []InspectPort     `json:"ports"`
	Mounts        []InspectMount    `json:"mounts"`
	Env           []InspectEnv      `json:"env"`
	Labels        map[string]string `json:"labels"`
	Compose       *InspectCompose   `json:"compose,omitempty"`
	RawJSON       string            `json:"raw_json,omitempty"`
}

func (m *Manager) isInsideManagedStacks(p string) bool {
	if p == "" {
		return false
	}
	base, err := filepath.Abs(m.stacksDir)
	if err != nil {
		return false
	}
	absP, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(base, absP)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

func (m *Manager) rpcContainerInspect(ctx context.Context, id string) (*ContainerInspectResp, error) {
	id = strings.TrimSpace(id)
	if !containerRefRe.MatchString(id) {
		return nil, fmt.Errorf("非法的容器 ID/名称: %q", id)
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "inspect", id).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker inspect 失败: %s", strings.TrimSpace(string(out)))
	}
	return m.parseInspectJSON(out)
}

func (m *Manager) parseInspectJSON(out []byte) (*ContainerInspectResp, error) {
	var rawList []struct {
		ID           string `json:"Id"`
		Name         string `json:"Name"`
		Created      string `json:"Created"`
		Image        string `json:"Image"`
		RestartCount int    `json:"RestartCount"`
		State        struct {
			Status     string `json:"Status"`
			Running    bool   `json:"Running"`
			Paused     bool   `json:"Paused"`
			Restarting bool   `json:"Restarting"`
			OOMKilled  bool   `json:"OOMKilled"`
			Pid        int    `json:"Pid"`
			ExitCode   int    `json:"ExitCode"`
			StartedAt  string `json:"StartedAt"`
			FinishedAt string `json:"FinishedAt"`
			Health     *struct {
				Status string `json:"Status"`
			} `json:"Health"`
		} `json:"State"`
		Config struct {
			Hostname   string            `json:"Hostname"`
			User       string            `json:"User"`
			Image      string            `json:"Image"`
			WorkingDir string            `json:"WorkingDir"`
			Entrypoint []string          `json:"Entrypoint"`
			Cmd        []string          `json:"Cmd"`
			Env        []string          `json:"Env"`
			Labels     map[string]string `json:"Labels"`
		} `json:"Config"`
		HostConfig struct {
			NetworkMode   string `json:"NetworkMode"`
			Memory        int64  `json:"Memory"`
			NanoCpus      int64  `json:"NanoCpus"`
			RestartPolicy struct {
				Name              string `json:"Name"`
				MaximumRetryCount int    `json:"MaximumRetryCount"`
			} `json:"RestartPolicy"`
		} `json:"HostConfig"`
		Mounts []struct {
			Type        string `json:"Type"`
			Name        string `json:"Name"`
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			Mode        string `json:"Mode"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
		NetworkSettings struct {
			Ports map[string][]struct {
				HostIp   string `json:"HostIp"`
				HostPort string `json:"HostPort"`
			} `json:"Ports"`
			Networks map[string]struct {
				IPAddress         string   `json:"IPAddress"`
				GlobalIPv6Address string   `json:"GlobalIPv6Address"`
				Gateway           string   `json:"Gateway"`
				MacAddress        string   `json:"MacAddress"`
				Aliases           []string `json:"Aliases"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.Unmarshal(out, &rawList); err != nil || len(rawList) == 0 {
		return nil, fmt.Errorf("解析容器详情失败: %v", err)
	}
	r := rawList[0]
	shortID := r.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	rp := r.HostConfig.RestartPolicy.Name
	if rp == "" {
		rp = "no"
	} else if rp == "on-failure" && r.HostConfig.RestartPolicy.MaximumRetryCount > 0 {
		rp = fmt.Sprintf("on-failure:%d", r.HostConfig.RestartPolicy.MaximumRetryCount)
	}
	health := ""
	if r.State.Health != nil {
		health = r.State.Health.Status
	}

	nets := make([]InspectNetwork, 0, len(r.NetworkSettings.Networks))
	for name, nw := range r.NetworkSettings.Networks {
		nets = append(nets, InspectNetwork{
			Name:        name,
			IPAddress:   nw.IPAddress,
			IPv6Address: nw.GlobalIPv6Address,
			Gateway:     nw.Gateway,
			MacAddress:  nw.MacAddress,
			Aliases:     nw.Aliases,
		})
	}
	sort.Slice(nets, func(i, j int) bool { return nets[i].Name < nets[j].Name })

	ports := make([]InspectPort, 0)
	for cPort, bindings := range r.NetworkSettings.Ports {
		if len(bindings) == 0 {
			ports = append(ports, InspectPort{ContainerPort: cPort})
			continue
		}
		isTCP := strings.HasSuffix(strings.ToLower(cPort), "/tcp")
		for _, b := range bindings {
			pub := 0
			if isTCP {
				pub, _ = strconv.Atoi(b.HostPort)
			}
			ports = append(ports, InspectPort{
				ContainerPort: cPort,
				HostIP:        b.HostIp,
				HostPort:      b.HostPort,
				PublishedTCP:  pub,
			})
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].ContainerPort != ports[j].ContainerPort {
			return ports[i].ContainerPort < ports[j].ContainerPort
		}
		return ports[i].HostPort < ports[j].HostPort
	})

	mounts := make([]InspectMount, 0, len(r.Mounts))
	for _, mt := range r.Mounts {
		mounts = append(mounts, InspectMount{
			Type:        mt.Type,
			Name:        mt.Name,
			Source:      mt.Source,
			Destination: mt.Destination,
			Mode:        mt.Mode,
			RW:          mt.RW,
		})
	}
	sort.Slice(mounts, func(i, j int) bool { return mounts[i].Destination < mounts[j].Destination })

	envs := make([]InspectEnv, 0, len(r.Config.Env))
	for _, kv := range r.Config.Env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			k = kv
		}
		envs = append(envs, InspectEnv{
			Key:       k,
			Value:     v,
			Sensitive: sensitiveEnvRe.MatchString(k),
		})
	}
	sort.Slice(envs, func(i, j int) bool { return envs[i].Key < envs[j].Key })

	var comp *InspectCompose
	if proj := strings.TrimSpace(r.Config.Labels["com.docker.compose.project"]); proj != "" {
		workDir := strings.TrimSpace(r.Config.Labels["com.docker.compose.project.working_dir"])
		cfgFile := pickComposeFile(workDir, r.Config.Labels["com.docker.compose.project.config_files"])
		managed := m.isInsideManagedStacks(cfgFile) || m.isInsideManagedStacks(workDir)
		hint := "OmniPulse 托管"
		if !managed {
			hint = detectSourceHint(workDir + "/" + cfgFile)
		}
		comp = &InspectCompose{
			Project:     proj,
			Service:     strings.TrimSpace(r.Config.Labels["com.docker.compose.service"]),
			WorkingDir:  workDir,
			ComposeFile: cfgFile,
			Managed:     managed,
			SourceHint:  hint,
			FileExists:  cfgFile != "",
		}
	}

	var pretty bytes.Buffer
	if json.Indent(&pretty, out, "", "  ") != nil {
		pretty.Write(out)
	}
	rawStr := pretty.String()
	const maxRaw = 256 << 10
	if len(rawStr) > maxRaw {
		rawStr = rawStr[:maxRaw] + "\n... (已截断)"
	}

	labels := r.Config.Labels
	if labels == nil {
		labels = map[string]string{}
	}

	return &ContainerInspectResp{
		ID:            r.ID,
		ShortID:       shortID,
		Name:          strings.TrimPrefix(r.Name, "/"),
		Image:         r.Config.Image,
		ImageID:       r.Image,
		CreatedAt:     r.Created,
		State:         strings.ToLower(r.State.Status),
		Running:       r.State.Running,
		Paused:        r.State.Paused,
		Restarting:    r.State.Restarting,
		OOMKilled:     r.State.OOMKilled,
		PID:           r.State.Pid,
		ExitCode:      r.State.ExitCode,
		StartedAt:     r.State.StartedAt,
		FinishedAt:    r.State.FinishedAt,
		Health:        health,
		RestartPolicy: rp,
		RestartCount:  r.RestartCount,
		NetworkMode:   r.HostConfig.NetworkMode,
		Hostname:      r.Config.Hostname,
		WorkingDir:    r.Config.WorkingDir,
		User:          r.Config.User,
		Entrypoint:    r.Config.Entrypoint,
		Cmd:           r.Config.Cmd,
		MemoryBytes:   r.HostConfig.Memory,
		NanoCPUs:      r.HostConfig.NanoCpus,
		Networks:      nets,
		Ports:         ports,
		Mounts:        mounts,
		Env:           envs,
		Labels:        labels,
		Compose:       comp,
		RawJSON:       rawStr,
	}, nil
}

func (m *Manager) rpcContainerAction(ctx context.Context, id, action string, force bool) (map[string]any, error) {
	id = strings.TrimSpace(id)
	if !containerRefRe.MatchString(id) {
		return nil, fmt.Errorf("非法的容器 ID/名称: %q", id)
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	var args []string
	switch action {
	case "start":
		args = []string{"start", id}
	case "stop":
		args = []string{"stop", id}
	case "restart":
		args = []string{"restart", id}
	case "pause":
		args = []string{"pause", id}
	case "unpause":
		args = []string{"unpause", id}
	case "remove":
		if force {
			args = []string{"rm", "-f", id}
		} else {
			args = []string{"rm", id}
		}
	default:
		return nil, fmt.Errorf("不支持的容器操作: %s", action)
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker %s 失败: %s", action, strings.TrimSpace(string(out)))
	}
	return map[string]any{"ok": true, "output": strings.TrimSpace(string(out))}, nil
}

func (m *Manager) rpcContainerUpdate(ctx context.Context, id, restartPolicy string) (map[string]any, error) {
	id = strings.TrimSpace(id)
	if !containerRefRe.MatchString(id) {
		return nil, fmt.Errorf("非法的容器 ID/名称: %q", id)
	}
	rp := strings.TrimSpace(restartPolicy)
	allowed := map[string]bool{
		"no":             true,
		"always":         true,
		"unless-stopped": true,
		"on-failure":     true,
		"on-failure:3":   true,
		"on-failure:5":   true,
		"on-failure:10":  true,
	}
	if !allowed[rp] {
		return nil, fmt.Errorf("不支持的重启策略: %q", rp)
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "update", "--restart="+rp, id).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("修改重启策略失败: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"ok": true, "restart_policy": rp, "output": strings.TrimSpace(string(out))}, nil
}

func (m *Manager) rpcContainerLogs(ctx context.Context, id string, tail int) (map[string]any, error) {
	id = strings.TrimSpace(id)
	if !containerRefRe.MatchString(id) {
		return nil, fmt.Errorf("非法的容器 ID/名称: %q", id)
	}
	if tail <= 0 {
		tail = 200
	}
	if tail > 2000 {
		tail = 2000
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "logs", "--tail", strconv.Itoa(tail), "--timestamps", id).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("读取容器日志失败: %s", strings.TrimSpace(string(out)))
	}
	const maxBytes = 512 << 10
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
	}
	return map[string]any{"ok": true, "logs": string(out)}, nil
}

type ImageItem struct {
	ID         string   `json:"id"`
	Repository string   `json:"repository"`
	Tag        string   `json:"tag"`
	Size       string   `json:"size"`
	Created    string   `json:"created"`
	UsedBy     []string `json:"used_by,omitempty"`
}

func (m *Manager) rpcListImages(ctx context.Context) (map[string]any, error) {
	dbin := resolveDockerBin()
	if dbin == "" {
		return map[string]any{"installed": false, "items": []ImageItem{}}, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "images", "--format", "{{json .}}").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker images 失败: %s", strings.TrimSpace(string(out)))
	}

	usedByRef := make(map[string][]string)
	if pOut, pErr := exec.CommandContext(cctx, dbin, "ps", "-a", "--format", "{{.Image}}|{{.Names}}").Output(); pErr == nil {
		for _, ln := range strings.Split(string(pOut), "\n") {
			img, cname, ok := strings.Cut(strings.TrimSpace(ln), "|")
			if ok && img != "" && cname != "" {
				usedByRef[img] = append(usedByRef[img], strings.TrimPrefix(cname, "/"))
			}
		}
	}

	var items []ImageItem
	for _, ln := range strings.Split(string(out), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var raw struct {
			ID           string `json:"ID"`
			Repository   string `json:"Repository"`
			Tag          string `json:"Tag"`
			Size         string `json:"Size"`
			CreatedSince string `json:"CreatedSince"`
		}
		if json.Unmarshal([]byte(ln), &raw) == nil {
			var used []string
			if raw.Repository != "" && raw.Repository != "<none>" {
				full := raw.Repository
				if raw.Tag != "" && raw.Tag != "<none>" {
					full = raw.Repository + ":" + raw.Tag
				}
				used = append(used, usedByRef[full]...)
				if raw.Tag == "latest" {
					used = append(used, usedByRef[raw.Repository]...)
				}
			}
			if raw.ID != "" {
				used = append(used, usedByRef[raw.ID]...)
			}
			items = append(items, ImageItem{
				ID:         raw.ID,
				Repository: raw.Repository,
				Tag:        raw.Tag,
				Size:       raw.Size,
				Created:    raw.CreatedSince,
				UsedBy:     dedupSortedStrings(used),
			})
		}
	}
	if items == nil {
		items = []ImageItem{}
	}
	return map[string]any{"installed": true, "items": items}, nil
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) rpcPullImage(ctx context.Context, img string) (map[string]any, error) {
	img = strings.TrimSpace(img)
	if img == "" || strings.HasPrefix(img, "-") || !imageRefRe.MatchString(img) {
		return nil, fmt.Errorf("非法的镜像名称: %q", img)
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "pull", img).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("拉取镜像失败:\n%s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"ok": true, "image": img, "output": strings.TrimSpace(string(out))}, nil
}

func (m *Manager) rpcRemoveImage(ctx context.Context, id string, force bool) (map[string]any, error) {
	id = strings.TrimSpace(id)
	if id == "" || strings.HasPrefix(id, "-") || !imageRefRe.MatchString(id) {
		return nil, fmt.Errorf("非法的镜像 ID: %q", id)
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	args := []string{"rmi", id}
	if force {
		args = []string{"rmi", "-f", id}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("删除镜像失败: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"ok": true, "output": strings.TrimSpace(string(out))}, nil
}

func (m *Manager) rpcPruneImages(ctx context.Context) (map[string]any, error) {
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("docker 未安装")
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "image", "prune", "-f").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("清理悬空镜像失败: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"ok": true, "output": strings.TrimSpace(string(out))}, nil
}

type StackItem struct {
	Name         string    `json:"name"`
	Path         string    `json:"path"`
	ComposeFile  string    `json:"compose_file"`
	Source       string    `json:"source"` // managed | external
	External     bool      `json:"external"`
	SourceHint   string    `json:"source_hint,omitempty"`
	ComposeYAML  string    `json:"compose_yaml"`
	EnvText      string    `json:"env_text"`
	RunningCount int       `json:"running_count"`
	TotalCount   int       `json:"total_count"`
	Containers   []string  `json:"containers,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (m *Manager) resolveStackDir(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !stackNameRe.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("项目名 %q 不合法（仅支持字母/数字/-/_/.，且不能包含 ..）", name)
	}
	base, err := filepath.Abs(m.stacksDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(base, name)
	rel, err := filepath.Rel(base, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", errors.New("非法项目路径")
	}
	return target, nil
}

type discoveredStack struct {
	Name        string
	WorkDir     string
	ComposeFile string
	Running     int
	Total       int
	Containers  []string
}

func (m *Manager) discoverDockerStacks(ctx context.Context) map[string]*discoveredStack {
	res := make(map[string]*discoveredStack)
	dbin := resolveDockerBin()
	if dbin == "" {
		return res
	}
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, dbin, "ps", "-a", "--format",
		`{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.project.config_files"}}|{{.State}}|{{.Names}}`).Output()
	if err != nil {
		return res
	}
	for _, ln := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.TrimSpace(ln), "|")
		if len(parts) < 5 {
			continue
		}
		proj := strings.TrimSpace(parts[0])
		if proj == "" {
			continue
		}
		workDir := strings.TrimSpace(parts[1])
		cfgFiles := strings.TrimSpace(parts[2])
		state := strings.TrimSpace(parts[3])
		cname := strings.TrimPrefix(strings.TrimSpace(parts[4]), "/")

		ds, ok := res[proj]
		if !ok {
			ds = &discoveredStack{Name: proj}
			res[proj] = ds
		}
		if ds.WorkDir == "" && workDir != "" {
			ds.WorkDir = workDir
		}
		if ds.ComposeFile == "" {
			ds.ComposeFile = pickComposeFile(workDir, cfgFiles)
		}
		ds.Total++
		if strings.EqualFold(state, "running") {
			ds.Running++
		}
		if cname != "" {
			ds.Containers = append(ds.Containers, cname)
		}
	}
	for _, ds := range res {
		ds.Containers = dedupSortedStrings(ds.Containers)
	}
	return res
}

// resolveStackTarget resolves a stack to (projectName, dir, composeFile, isExternal).
// Managed stacks live under m.stacksDir/<name>/docker-compose.yml.
// External stacks MUST match a real Compose project discovered from Docker on this host,
// preventing arbitrary filesystem read/write.
func (m *Manager) resolveStackTarget(ctx context.Context, name, requestedFile string, allowCreateManaged bool) (projectName, dir, composeFile string, isExternal bool, err error) {
	name = strings.TrimSpace(name)
	requestedFile = strings.TrimSpace(requestedFile)

	// 1. Check if this matches a discovered external Compose stack on this host.
	discovered := m.discoverDockerStacks(ctx)
	if ds, ok := discovered[name]; ok && ds.ComposeFile != "" {
		cleanDisc := filepath.Clean(ds.ComposeFile)
		if !m.isInsideManagedStacks(cleanDisc) {
			if requestedFile == "" || filepath.Clean(requestedFile) == cleanDisc {
				return ds.Name, filepath.Dir(cleanDisc), cleanDisc, true, nil
			}
		}
	}
	if requestedFile != "" {
		cleanReq := filepath.Clean(requestedFile)
		if !m.isInsideManagedStacks(cleanReq) {
			for _, ds := range discovered {
				if ds.ComposeFile != "" && filepath.Clean(ds.ComposeFile) == cleanReq && (name == "" || ds.Name == name) {
					return ds.Name, filepath.Dir(cleanReq), cleanReq, true, nil
				}
			}
			return "", "", "", false, fmt.Errorf("未找到与 Docker 编排匹配的外部配置文件: %s", requestedFile)
		}
	}

	// 2. Fall back to OmniPulse managed stacks directory.
	managedDir, err := m.resolveStackDir(name)
	if err != nil {
		return "", "", "", false, err
	}
	ymlPath := filepath.Join(managedDir, "docker-compose.yml")
	if !allowCreateManaged {
		if _, sErr := os.Stat(ymlPath); sErr != nil {
			return "", "", "", false, fmt.Errorf("未找到项目 %q 的 docker-compose.yml", name)
		}
	}
	return name, managedDir, ymlPath, false, nil
}

func (m *Manager) rpcListStacks(ctx context.Context) (map[string]any, error) {
	discovered := m.discoverDockerStacks(ctx)
	items := make([]StackItem, 0)
	seenManaged := make(map[string]bool)

	// 1. Scan OmniPulse-managed stacks under m.stacksDir.
	if entries, err := os.ReadDir(m.stacksDir); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() || !stackNameRe.MatchString(ent.Name()) {
				continue
			}
			dir := filepath.Join(m.stacksDir, ent.Name())
			ymlPath := filepath.Join(dir, "docker-compose.yml")
			st, sErr := os.Stat(ymlPath)
			if sErr != nil {
				continue
			}
			ymlBytes, _ := os.ReadFile(ymlPath)
			envBytes, _ := os.ReadFile(filepath.Join(dir, ".env"))
			var runCnt, totCnt int
			var ctrs []string
			if ds, ok := discovered[ent.Name()]; ok {
				runCnt, totCnt, ctrs = ds.Running, ds.Total, ds.Containers
			}
			seenManaged[ent.Name()] = true
			items = append(items, StackItem{
				Name:         ent.Name(),
				Path:         dir,
				ComposeFile:  ymlPath,
				Source:       "managed",
				External:     false,
				SourceHint:   "OmniPulse 托管",
				ComposeYAML:  string(ymlBytes),
				EnvText:      string(envBytes),
				RunningCount: runCnt,
				TotalCount:   totCnt,
				Containers:   ctrs,
				UpdatedAt:    st.ModTime().UTC(),
			})
		}
	}

	// 2. Append external Compose stacks auto-discovered from Docker container labels (e.g. 1Panel, manual compose).
	for proj, ds := range discovered {
		if seenManaged[proj] || ds.ComposeFile == "" {
			continue
		}
		if m.isInsideManagedStacks(ds.ComposeFile) {
			continue
		}
		st, sErr := os.Stat(ds.ComposeFile)
		if sErr != nil || st.IsDir() {
			continue
		}
		dir := filepath.Dir(ds.ComposeFile)
		ymlBytes, _ := os.ReadFile(ds.ComposeFile)
		envBytes, _ := os.ReadFile(filepath.Join(dir, ".env"))
		items = append(items, StackItem{
			Name:         proj,
			Path:         dir,
			ComposeFile:  ds.ComposeFile,
			Source:       "external",
			External:     true,
			SourceHint:   detectSourceHint(ds.ComposeFile),
			ComposeYAML:  string(ymlBytes),
			EnvText:      string(envBytes),
			RunningCount: ds.Running,
			TotalCount:   ds.Total,
			Containers:   ds.Containers,
			UpdatedAt:    st.ModTime().UTC(),
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].External != items[j].External {
			return !items[i].External
		}
		return items[i].Name < items[j].Name
	})
	return map[string]any{"stacks_dir": m.stacksDir, "items": items}, nil
}

func (m *Manager) rpcGetStack(ctx context.Context, name, composeFile string) (*StackItem, error) {
	projName, dir, ymlPath, isExternal, err := m.resolveStackTarget(ctx, name, composeFile, false)
	if err != nil {
		return nil, err
	}
	name = projName
	st, err := os.Stat(ymlPath)
	if err != nil {
		return nil, fmt.Errorf("无法读取编排文件 %s: %w", ymlPath, err)
	}
	ymlBytes, err := os.ReadFile(ymlPath)
	if err != nil {
		return nil, err
	}
	envBytes, _ := os.ReadFile(filepath.Join(dir, ".env"))
	discovered := m.discoverDockerStacks(ctx)
	var runCnt, totCnt int
	var ctrs []string
	if ds, ok := discovered[name]; ok {
		runCnt, totCnt, ctrs = ds.Running, ds.Total, ds.Containers
	}
	src := "managed"
	hint := "OmniPulse 托管"
	if isExternal {
		src = "external"
		hint = detectSourceHint(ymlPath)
	}
	return &StackItem{
		Name:         name,
		Path:         dir,
		ComposeFile:  ymlPath,
		Source:       src,
		External:     isExternal,
		SourceHint:   hint,
		ComposeYAML:  string(ymlBytes),
		EnvText:      string(envBytes),
		RunningCount: runCnt,
		TotalCount:   totCnt,
		Containers:   ctrs,
		UpdatedAt:    st.ModTime().UTC(),
	}, nil
}

func (m *Manager) rpcSaveStack(ctx context.Context, name, composeFile, composeYAML, envText string, dryRun bool) (map[string]any, error) {
	projName, dir, ymlPath, isExternal, err := m.resolveStackTarget(ctx, name, composeFile, true)
	if err != nil {
		return nil, err
	}
	name = projName
	composeYAML = strings.ReplaceAll(composeYAML, "\r\n", "\n")
	if strings.TrimSpace(composeYAML) == "" {
		return nil, errors.New("docker-compose.yml 内容不能为空")
	}
	envText = strings.ReplaceAll(envText, "\r\n", "\n")

	// Validate compose syntax via `docker compose config -q` whenever compose is installed.
	if dbin := resolveDockerBin(); dbin != "" {
		if cbin, cargs := resolveComposeCmd(ctx, dbin); cbin != "" {
			tmpDir, tErr := os.MkdirTemp("", "op-compose-check-*")
			if tErr == nil {
				defer func() { _ = os.RemoveAll(tmpDir) }()
				tmpYml := filepath.Join(tmpDir, "docker-compose.yml")
				_ = os.WriteFile(tmpYml, []byte(composeYAML), 0600)
				args := append(append([]string{}, cargs...), "-f", tmpYml)
				if strings.TrimSpace(envText) != "" {
					tmpEnv := filepath.Join(tmpDir, ".env")
					_ = os.WriteFile(tmpEnv, []byte(envText), 0600)
					args = append(args, "--env-file", tmpEnv)
				}
				if _, stErr := os.Stat(dir); stErr == nil {
					args = append(args, "--project-directory", dir)
				}
				args = append(args, "config", "-q")
				vctx, vcancel := context.WithTimeout(ctx, 15*time.Second)
				cmd := exec.CommandContext(vctx, cbin, args...)
				if _, stErr := os.Stat(dir); stErr == nil {
					cmd.Dir = dir
				} else {
					cmd.Dir = tmpDir
				}
				out, vErr := cmd.CombinedOutput()
				vcancel()
				if vErr != nil {
					return nil, fmt.Errorf("docker-compose.yml 语法校验失败:\n%s", strings.TrimSpace(string(out)))
				}
			}
		}
	}

	if dryRun {
		return map[string]any{"ok": true, "dry_run": true, "message": "docker-compose.yml 语法校验通过"}, nil
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	// For external stacks (e.g. 1Panel), create a .omnipulse.bak backup before overwriting.
	backedUp := false
	if isExternal {
		if oldBytes, rErr := os.ReadFile(ymlPath); rErr == nil {
			_ = os.WriteFile(ymlPath+".omnipulse.bak", oldBytes, 0600)
			backedUp = true
		}
		if oldEnv, rErr := os.ReadFile(filepath.Join(dir, ".env")); rErr == nil {
			_ = os.WriteFile(filepath.Join(dir, ".env.omnipulse.bak"), oldEnv, 0600)
		}
	}

	if err := os.WriteFile(ymlPath, []byte(composeYAML), 0644); err != nil {
		return nil, err
	}
	envPath := filepath.Join(dir, ".env")
	if strings.TrimSpace(envText) != "" {
		if err := os.WriteFile(envPath, []byte(envText), 0600); err != nil {
			return nil, err
		}
	} else if !isExternal {
		_ = os.Remove(envPath)
	}
	return map[string]any{
		"ok":           true,
		"name":         name,
		"path":         dir,
		"compose_file": ymlPath,
		"external":     isExternal,
		"backed_up":    backedUp,
	}, nil
}

func (m *Manager) rpcStackAction(ctx context.Context, name, composeFile, action string, tail int) (map[string]any, error) {
	projName, dir, ymlPath, isExternal, err := m.resolveStackTarget(ctx, name, composeFile, false)
	if err != nil {
		return nil, err
	}
	name = projName
	if !stackNameRe.MatchString(name) {
		return nil, fmt.Errorf("项目名 %q 不合法", name)
	}
	if _, err := os.Stat(ymlPath); err != nil {
		return nil, fmt.Errorf("未找到项目 %q 的编排文件: %s", name, ymlPath)
	}
	if action == "delete" && isExternal {
		return nil, errors.New("安全保护：外部已有编排项目禁止删除宿主机目录（避免误删 1Panel 等应用数据），请使用「停止」或「销毁容器」")
	}
	dbin := resolveDockerBin()
	if dbin == "" {
		return nil, errors.New("本机尚未安装 Docker")
	}
	cbin, cargs := resolveComposeCmd(ctx, dbin)
	if cbin == "" {
		return nil, errors.New("未找到 docker compose 插件，请安装 docker-compose-plugin")
	}

	runCompose := func(timeout time.Duration, sub ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		args := append(append([]string{}, cargs...), "-p", name, "-f", ymlPath)
		args = append(args, sub...)
		cmd := exec.CommandContext(cctx, cbin, args...)
		cmd.Dir = dir
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		err := cmd.Run()
		out := buf.String()
		if len(out) > 256<<10 {
			out = out[len(out)-(256<<10):]
		}
		return strings.TrimSpace(out), err
	}

	switch action {
	case "up":
		out, err := runCompose(3*time.Minute, "up", "-d", "--remove-orphans")
		if err != nil {
			return nil, fmt.Errorf("部署失败:\n%s", out)
		}
		return map[string]any{"ok": true, "output": out}, nil
	case "pull_up":
		pOut, pErr := runCompose(5*time.Minute, "pull")
		if pErr != nil {
			return nil, fmt.Errorf("拉取镜像失败:\n%s", pOut)
		}
		uOut, uErr := runCompose(3*time.Minute, "up", "-d", "--remove-orphans")
		if uErr != nil {
			return nil, fmt.Errorf("启动失败:\n%s", uOut)
		}
		return map[string]any{"ok": true, "output": strings.TrimSpace(pOut + "\n" + uOut)}, nil
	case "restart":
		out, err := runCompose(90*time.Second, "restart")
		if err != nil {
			return nil, fmt.Errorf("重启失败:\n%s", out)
		}
		return map[string]any{"ok": true, "output": out}, nil
	case "stop":
		out, err := runCompose(60*time.Second, "stop")
		if err != nil {
			return nil, fmt.Errorf("停止失败:\n%s", out)
		}
		return map[string]any{"ok": true, "output": out}, nil
	case "down":
		out, err := runCompose(90*time.Second, "down")
		if err != nil {
			return nil, fmt.Errorf("销毁容器失败:\n%s", out)
		}
		return map[string]any{"ok": true, "output": out}, nil
	case "logs":
		if tail <= 0 {
			tail = 200
		}
		if tail > 2000 {
			tail = 2000
		}
		out, err := runCompose(15*time.Second, "logs", "--tail", strconv.Itoa(tail), "--no-color")
		if err != nil {
			return nil, fmt.Errorf("读取日志失败:\n%s", out)
		}
		return map[string]any{"ok": true, "logs": out}, nil
	case "delete":
		baseAbs, bErr := filepath.Abs(m.stacksDir)
		dirAbs, dErr := filepath.Abs(dir)
		if isExternal || bErr != nil || dErr != nil || dirAbs == baseAbs || !m.isInsideManagedStacks(dirAbs) {
			return nil, errors.New("安全保护：禁止删除非托管目录")
		}
		_, _ = runCompose(90*time.Second, "down")
		if err := os.RemoveAll(dirAbs); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf("不支持的 Compose 操作: %s", action)
	}
}
