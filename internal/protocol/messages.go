package protocol

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

const (
	HeaderNodeID     = "X-OmniPulse-Node-ID"
	HeaderTimestamp  = "X-OmniPulse-Timestamp"
	HeaderNonce      = "X-OmniPulse-Nonce"
	HeaderSignature  = "X-OmniPulse-Signature"
	HeaderServerTime = "X-OmniPulse-Server-Time"
)

type MessageType string

const (
	MsgHeartbeat        MessageType = "heartbeat"
	MsgProbeResult      MessageType = "probe_result"
	MsgMaintenanceEvent MessageType = "maintenance_event"
	MsgIPChanged        MessageType = "ip_changed"
	MsgCommand          MessageType = "command"
	MsgCommandAck       MessageType = "command_ack"
	MsgConfigSync       MessageType = "config_sync"

	// OmniPulse unified platform messages
	MsgThreatEvent   MessageType = "threat_event"
	MsgBlacklistDiff MessageType = "blacklist_diff"
	MsgRPCRequest    MessageType = "rpc_request"
	MsgRPCResponse   MessageType = "rpc_response"
	MsgTunnelFrame   MessageType = "tunnel_frame"
)

type Envelope struct {
	Type      MessageType     `json:"type"`
	ID        string          `json:"id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload"`
}

func Wrap(msgType MessageType, id string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	env := Envelope{
		Type:      msgType,
		ID:        id,
		Timestamp: time.Now().UTC(),
		Payload:   raw,
	}
	return json.Marshal(env)
}

const (
	NodeRoleServer = "server"
	NodeRoleDevice = "device"
	NodeRoleAuto   = "auto"
)

// NormalizeNodeRole canonicalizes a persisted node role ("server" | "device").
func NormalizeNodeRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case NodeRoleDevice:
		return NodeRoleDevice
	default:
		return NodeRoleServer
	}
}

// NormalizeRequestedNodeRole allows "server", "device", or "auto" (auto-detected on first heartbeat).
func NormalizeRequestedNodeRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case NodeRoleDevice:
		return NodeRoleDevice
	case NodeRoleAuto:
		return NodeRoleAuto
	default:
		return NodeRoleServer
	}
}

// ModuleSupport describes whether a given OmniPulse functional module is supported on a node,
// and the human-readable reason when unsupported.
type ModuleSupport struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// EffectivePlatformEnv infers platform_env ("linux" | "wsl" | "darwin" | "termux") from SysMetrics,
// keeping backwards compatibility with older agents that only reported SysMetrics.OS.
func EffectivePlatformEnv(sm *SysMetrics) string {
	if sm == nil {
		return ""
	}
	if env := strings.ToLower(strings.TrimSpace(sm.PlatformEnv)); env != "" {
		return env
	}
	osLow := strings.ToLower(strings.TrimSpace(sm.OS))
	kernLow := strings.ToLower(strings.TrimSpace(sm.Kernel))
	switch {
	case strings.Contains(osLow, "termux") || strings.Contains(osLow, "android"):
		return "termux"
	case strings.Contains(osLow, "darwin") || strings.Contains(osLow, "macos"):
		return "darwin"
	case strings.Contains(osLow, "wsl") || strings.Contains(kernLow, "microsoft"):
		return "wsl"
	case osLow != "":
		return "linux"
	default:
		return ""
	}
}

// EvaluateNodeModules computes per-module support from the node role ("server" | "device")
// and runtime hardware/OS probes in SysMetrics.
func EvaluateNodeModules(role string, sm *SysMetrics) map[string]ModuleSupport {
	effRole := NormalizeNodeRole(role)
	env := EffectivePlatformEnv(sm)
	out := map[string]ModuleSupport{
		"mesh":         {Supported: true},
		"firewall":     {Supported: true},
		"proxy_deploy": {Supported: true},
		"tsubasa":      {Supported: true},
		"sites":        {Supported: true},
		"docker":       {Supported: true},
		"drive":        {Supported: true},
		"ip_care":      {Supported: true},
		"ssh":          {Supported: true},
	}

	// 1. Role-based baseline rules (personal terminal "device" vs production "server")
	if effRole == NodeRoleDevice {
		out["firewall"] = ModuleSupport{
			Supported: false,
			Reason:    "个人终端角色 (device) 默认不参与集群防火墙与黑名单联防",
		}
		out["proxy_deploy"] = ModuleSupport{
			Supported: false,
			Reason:    "个人终端角色 (device) 不作为代理服务端部署节点",
		}
		out["tsubasa"] = ModuleSupport{
			Supported: false,
			Reason:    "个人终端角色 (device) 不作为 Tsubasa 服务端节点",
		}
		out["sites"] = ModuleSupport{
			Supported: false,
			Reason:    "个人终端角色 (device) 不作为公网网站托管节点",
		}
	}

	if sm == nil {
		return out
	}

	// 2. Platform & atomic capability overrides
	switch env {
	case "termux":
		out["mesh"] = ModuleSupport{Supported: false, Reason: "Android Termux 非 root 环境不支持内核 TUN 私有组网"}
		out["firewall"] = ModuleSupport{Supported: false, Reason: "Android Termux 环境不支持 Linux nftables 防火墙接管"}
		out["proxy_deploy"] = ModuleSupport{Supported: false, Reason: "Android Termux 移动端不作为代理服务端节点"}
		out["tsubasa"] = ModuleSupport{Supported: false, Reason: "Android Termux 无 root 与内核 TUN 权限，不支持 Tsubasa 服务端"}
		out["sites"] = ModuleSupport{Supported: false, Reason: "Android Termux 移动端不支持 Caddy 网站托管"}
		out["docker"] = ModuleSupport{Supported: false, Reason: "Android Termux 环境不支持 Docker 守护进程"}
		out["drive"] = ModuleSupport{Supported: true, Detail: "仅限 Termux 用户目录 ($HOME)"}
		out["ssh"] = ModuleSupport{Supported: true, Detail: "通过 WSS 反向隧道连接本地 Termux sshd (默认 8022)"}
		return out

	case "wsl":
		out["firewall"] = ModuleSupport{Supported: false, Reason: "WSL2 与 Windows 宿主机共享网络栈，不支持 Linux nftables 防火墙接管"}
		if out["proxy_deploy"].Supported {
			out["proxy_deploy"] = ModuleSupport{Supported: false, Reason: "WSL2 位于宿主机 NAT 内网，不作为公网代理服务端节点"}
		}
		out["tsubasa"] = ModuleSupport{Supported: false, Reason: "WSL2 位于宿主机 NAT 内网，不作为 Tsubasa 服务端节点"}
		if !sm.IsRoot && !sm.HasTun {
			out["mesh"] = ModuleSupport{Supported: false, Reason: "WSL2 缺少 root 或 /dev/net/tun 权限，不支持私有组网"}
		} else if effRole == NodeRoleDevice {
			out["mesh"] = ModuleSupport{Supported: true, Detail: "支持 EasyTier 客户端模式接入内网"}
		}
		if !sm.HasDocker && effRole == NodeRoleDevice {
			out["docker"] = ModuleSupport{Supported: false, Reason: "当前 WSL2 未检测到可用的 Docker Engine / Docker Desktop"}
		}

	case "darwin":
		out["firewall"] = ModuleSupport{Supported: false, Reason: "macOS 使用 PF 防火墙，暂不支持 Linux nftables 接管"}
		out["proxy_deploy"] = ModuleSupport{Supported: false, Reason: "macOS 终端暂不支持服务端代理协议托管"}
		out["tsubasa"] = ModuleSupport{Supported: false, Reason: "macOS 终端暂不支持 Tsubasa 服务端托管"}
		out["sites"] = ModuleSupport{Supported: false, Reason: "macOS 终端暂不支持 Caddy 服务端网站托管"}
		if !sm.IsRoot {
			out["mesh"] = ModuleSupport{Supported: false, Reason: "macOS 创建 utun 虚拟网卡需要 root 权限"}
		} else {
			out["mesh"] = ModuleSupport{Supported: true, Detail: "支持 macOS EasyTier 客户端组网"}
		}
		if !sm.HasDocker {
			out["docker"] = ModuleSupport{Supported: false, Reason: "当前 macOS 未检测到运行中的 Docker Desktop"}
		}

	default: // linux (VPS / server / container)
		if !sm.IsRoot {
			out["firewall"] = ModuleSupport{Supported: false, Reason: "当前 Agent 为非 root 权限，无法操作内核 nftables 防火墙"}
			if !sm.HasTun {
				out["mesh"] = ModuleSupport{Supported: false, Reason: "当前为非 root 且无 /dev/net/tun 权限，不支持私有组网"}
			}
			out["tsubasa"] = ModuleSupport{Supported: false, Reason: "Tsubasa 服务端需要 root 权限创建 TUN 网卡与路由转发"}
		} else if !sm.HasTun && sm.PlatformEnv != "" {
			// Only enforce HasTun check when agent is new enough to report PlatformEnv/HasTun.
			out["mesh"] = ModuleSupport{Supported: false, Reason: "主机缺少 /dev/net/tun 内核设备，不支持 EasyTier 组网"}
			out["tsubasa"] = ModuleSupport{Supported: false, Reason: "主机缺少 /dev/net/tun 内核设备，不支持 Tsubasa TUN 隧道"}
		}
		if out["tsubasa"].Supported && sm.Arch != "" && sm.Arch != "amd64" && sm.Arch != "arm64" {
			out["tsubasa"] = ModuleSupport{Supported: false, Reason: fmt.Sprintf("Tsubasa 仅支持 Linux amd64/arm64（当前架构: %s）", sm.Arch)}
		}
	}

	if !sm.IsRoot && out["drive"].Detail == "" {
		out["drive"] = ModuleSupport{Supported: true, Detail: "非 root 权限，仅可访问用户有权限的目录"}
	}
	return out
}

type NodeCapabilities struct {
	Mesh        bool `json:"mesh"`
	Firewall    bool `json:"firewall"`
	Drive       bool `json:"drive"`
	IPCare      bool `json:"ip_care"`
	ProxyDeploy bool `json:"proxy_deploy"`
	Sites       bool `json:"sites"`
	Docker      bool `json:"docker"`
	SSH         bool `json:"ssh"`
}

// UnmarshalJSON defaults Sites and Docker to true for legacy records created before
// those two fields existed in NodeCapabilities JSON.
func (c *NodeCapabilities) UnmarshalJSON(data []byte) error {
	type alias NodeCapabilities
	aux := alias{
		Sites:  true,
		Docker: true,
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*c = NodeCapabilities(aux)
	return nil
}

// RequiresManagedPrivilege reports whether any enabled capability needs host-level
// managed privileges (root when installed via sudo) instead of the locked-down
// unprivileged `omnipulse` service account (ProtectHome=yes, no home directory).
// SSH is included because automatic authorized_keys injection needs write
// access to the login user's ~/.ssh directory.
func (c NodeCapabilities) RequiresManagedPrivilege() bool {
	return c.Mesh || c.Firewall || c.Drive || c.ProxyDeploy || c.SSH
}

// PrivilegeTier returns "managed" when any enabled capability requires host-level
// privileges, or "nonroot" for probe/ip_care-only nodes.
func (c NodeCapabilities) PrivilegeTier() string {
	if c.RequiresManagedPrivilege() {
		return "managed"
	}
	return "nonroot"
}

type SysMetrics struct {
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	Kernel          string   `json:"kernel,omitempty"`
	CPUModel        string   `json:"cpu_model,omitempty"`
	Virtualization  string   `json:"virtualization,omitempty"`
	BootUptimeSec   int64    `json:"boot_uptime_sec,omitempty"`
	CPUCores        int      `json:"cpu_cores,omitempty"`
	CPUPercent      float64  `json:"cpu_percent"`
	CPURestricted   bool     `json:"cpu_restricted,omitempty"`
	CPUUser         float64  `json:"cpu_user,omitempty"`
	CPUSys          float64  `json:"cpu_sys,omitempty"`
	CPUIOWait       float64  `json:"cpu_iowait,omitempty"`
	Load1           float64  `json:"load1"`
	Load5           float64  `json:"load5"`
	Load15          float64  `json:"load15"`
	MemUsed         uint64   `json:"mem_used"`
	MemTotal        uint64   `json:"mem_total"`
	MemCached       uint64   `json:"mem_cached,omitempty"`
	MemBuffers      uint64   `json:"mem_buffers,omitempty"`
	SwapUsed        uint64   `json:"swap_used,omitempty"`
	SwapTotal       uint64   `json:"swap_total,omitempty"`
	DiskUsed        uint64   `json:"disk_used"`
	DiskTotal       uint64   `json:"disk_total"`
	DiskReadRate    uint64   `json:"disk_read_rate,omitempty"`
	DiskWriteRate   uint64   `json:"disk_write_rate,omitempty"`
	NetRxBytes      uint64   `json:"net_rx_bytes"`
	NetTxBytes      uint64   `json:"net_tx_bytes"`
	NetRxRate       uint64   `json:"net_rx_rate"`
	NetTxRate       uint64   `json:"net_tx_rate"`
	TCPConns        int      `json:"tcp_conns,omitempty"`
	UDPConns        int      `json:"udp_conns,omitempty"`
	ProcsRunning    int      `json:"procs_running,omitempty"`
	ProcsTotal      int      `json:"procs_total,omitempty"`
	FDAllocated     uint64   `json:"fd_allocated,omitempty"`
	FDMax           uint64   `json:"fd_max,omitempty"`
	TemperatureC    float64  `json:"temperature_c,omitempty"`
	IsNAT           bool     `json:"is_nat,omitempty"`
	HasPublicIPv6   bool     `json:"has_public_ipv6,omitempty"`
	LowMemory       bool     `json:"low_memory,omitempty"`
	LocalIPv4s      []string `json:"local_ipv4s,omitempty"`
	HasNft          bool     `json:"has_nft,omitempty"`
	HasPython3      bool     `json:"has_python3,omitempty"`
	HasEasyTier      bool                     `json:"has_easytier,omitempty"`
	EasyTierVersion  string                   `json:"easytier_version,omitempty"`
	HasSingBox       bool                     `json:"has_singbox,omitempty"`
	SingBoxVersion   string                   `json:"singbox_version,omitempty"`
	IsRoot           bool                     `json:"is_root,omitempty"`
	TunnelSupported  bool                     `json:"tunnel_supported,omitempty"`
	PlatformEnv      string                   `json:"platform_env,omitempty"` // linux | wsl | darwin | termux
	HasSystemd       bool                     `json:"has_systemd,omitempty"`
	HasTun           bool                     `json:"has_tun,omitempty"`
	HasDocker        bool                     `json:"has_docker,omitempty"`
	HasTsubasa       bool                     `json:"has_tsubasa,omitempty"`
	TsubasaVersion   string                   `json:"tsubasa_version,omitempty"`
	TsubasaWireProto int                      `json:"tsubasa_wire_proto,omitempty"`
	TsubasaFEC       string                   `json:"tsubasa_fec,omitempty"`
	ModuleSupport    map[string]ModuleSupport `json:"module_support,omitempty"`
}

type DiskPartitionMetric struct {
	Mount       string  `json:"mount"`
	Device      string  `json:"device"`
	FSType      string  `json:"fs_type"`
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Avail       uint64  `json:"avail"`
	UsedPercent float64 `json:"used_percent"`
}

type NetInterfaceMetric struct {
	Name    string   `json:"name"`
	Up      bool     `json:"up"`
	MTU     int      `json:"mtu,omitempty"`
	MAC     string   `json:"mac,omitempty"`
	IPv4s   []string `json:"ipv4s,omitempty"`
	IPv6s   []string `json:"ipv6s,omitempty"`
	RxBytes uint64   `json:"rx_bytes"`
	TxBytes uint64   `json:"tx_bytes"`
	RxRate  uint64   `json:"rx_rate"`
	TxRate  uint64   `json:"tx_rate"`
}

type ProcessInfo struct {
	PID          int     `json:"pid"`
	PPID         int     `json:"ppid"`
	Name         string  `json:"name"`
	Cmdline      string  `json:"cmdline,omitempty"`
	User         string  `json:"user"`
	State        string  `json:"state"`
	CPUPercent   float64 `json:"cpu_percent"`
	MemPercent   float64 `json:"mem_percent"`
	RSS          uint64  `json:"rss"`
	VSize        uint64  `json:"vsize"`
	Swap         uint64  `json:"swap,omitempty"`
	Threads      int     `json:"threads"`
	Nice         int     `json:"nice"`
	FDCount      int     `json:"fd_count"`
	IOReadBytes  uint64  `json:"io_read_bytes,omitempty"`
	IOWriteBytes uint64  `json:"io_write_bytes,omitempty"`
	IOReadRate   uint64  `json:"io_read_rate,omitempty"`
	IOWriteRate  uint64  `json:"io_write_rate,omitempty"`
	StartTime    int64   `json:"start_time,omitempty"`
	UptimeSec    int64   `json:"uptime_sec,omitempty"`
	Cgroup       string  `json:"cgroup,omitempty"`
	IsKernel     bool    `json:"is_kernel,omitempty"`
}

type ProcessListSummary struct {
	Total         int     `json:"total"`
	Running       int     `json:"running"`
	Sleeping      int     `json:"sleeping"`
	DiskSleep     int     `json:"disk_sleep"`
	Zombie        int     `json:"zombie"`
	Stopped       int     `json:"stopped"`
	KernelCount   int     `json:"kernel_count"`
	ThreadsTotal  int     `json:"threads_total"`
	CPUPercent    float64 `json:"cpu_percent"`
	CPUCores      int     `json:"cpu_cores"`
	MemUsed       uint64  `json:"mem_used"`
	MemTotal      uint64  `json:"mem_total"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
	BootUptimeSec int64   `json:"boot_uptime_sec"`
}

type ProcessListResponse struct {
	CollectedAt time.Time          `json:"collected_at"`
	Summary     ProcessListSummary `json:"summary"`
	Items       []ProcessInfo      `json:"items"`
	SelfPID     int                `json:"self_pid"`
}

type ProcessChildRef struct {
	PID   int    `json:"pid"`
	Name  string `json:"name"`
	State string `json:"state"`
	RSS   uint64 `json:"rss"`
}

type ProcessPortRef struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
}

type ProcessDetailResponse struct {
	Process        ProcessInfo       `json:"process"`
	Exe            string            `json:"exe,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	ParentName     string            `json:"parent_name,omitempty"`
	PSS            uint64            `json:"pss,omitempty"`
	Children       []ProcessChildRef `json:"children,omitempty"`
	ListeningPorts []ProcessPortRef  `json:"listening_ports,omitempty"`
	EnvPreview     []string          `json:"env_preview,omitempty"`
	SelfPID        int               `json:"self_pid"`
}

type NodeStatusDetailPayload struct {
	CollectedAt time.Time             `json:"collected_at"`
	Metrics     *SysMetrics           `json:"metrics"`
	Disks       []DiskPartitionMetric `json:"disks,omitempty"`
	Interfaces  []NetInterfaceMetric  `json:"interfaces,omitempty"`
	TCPStates   map[string]int        `json:"tcp_states,omitempty"`
	TopCPU      []ProcessInfo         `json:"top_cpu,omitempty"`
	TopMem      []ProcessInfo         `json:"top_mem,omitempty"`
	ProcSummary ProcessListSummary    `json:"proc_summary"`
}

type MeshPeerInfo struct {
	Hostname    string  `json:"hostname"`
	MeshIP      string  `json:"mesh_ip"`
	ConnType    string  `json:"conn_type"`               // local | p2p | relay
	Cost        string  `json:"cost,omitempty"`          // e.g. Local | p2p | relay(1)
	TunnelProto string  `json:"tunnel_proto,omitempty"`  // e.g. tcp | udp | wg | quic
	LatencyMs   float64 `json:"latency_ms"`
	LossRate    float64 `json:"loss_rate"`
	RxBytes     string  `json:"rx_bytes,omitempty"`
	TxBytes     string  `json:"tx_bytes,omitempty"`
	NATType     string  `json:"nat_type,omitempty"`
	Version     string  `json:"version,omitempty"`
	PeerID      string  `json:"peer_id,omitempty"`
}

type MeshPortForwardRule struct {
	ID         string `json:"id"`
	ListenPort int    `json:"listen_port"`         // listens strictly on node's mesh_ip:ListenPort
	Proto      string `json:"proto"`               // tcp | udp | both
	TargetAddr string `json:"target_addr"`         // e.g. 127.0.0.1:3000, 172.18.0.5:80
	Enabled    bool   `json:"enabled"`
	Remark     string `json:"remark,omitempty"`
}

type MeshPortForwardStatus struct {
	ID         string `json:"id"`
	ListenAddr string `json:"listen_addr"`
	Proto      string `json:"proto"`
	TargetAddr string `json:"target_addr"`
	Active     bool   `json:"active"`
	LastErr    string `json:"last_err,omitempty"`
}

type MeshRuntimeStatus struct {
	Enabled         bool                    `json:"enabled"`
	Running         bool                    `json:"running"`
	EasyTierVersion string                  `json:"easytier_version,omitempty"`
	MeshIP          string                  `json:"mesh_ip"`
	Role            string                  `json:"role"` // peer | relay
	LastErr         string                  `json:"last_err,omitempty"`
	Self            *MeshPeerInfo           `json:"self,omitempty"`
	Peers           []MeshPeerInfo          `json:"peers,omitempty"`
	Forwards        []MeshPortForwardStatus `json:"forwards,omitempty"`
}

type FirewallRuntimeStatus struct {
	TakeoverEnabled bool   `json:"takeover_enabled"`
	StrictWhitelist bool   `json:"strict_whitelist"`
	State           string `json:"state"` // inactive | pending_confirm | active | rolled_back
	AppliedRevision int64  `json:"applied_revision"`
	BlacklistCount  int    `json:"blacklist_count"`
	BlacklistVer    int64  `json:"blacklist_version"`
	BlockedPackets  uint64     `json:"blocked_packets"`
	ConfirmDeadline *time.Time `json:"confirm_deadline,omitempty"`
	PendingRevision int64      `json:"pending_revision,omitempty"`
	LastErr         string     `json:"last_err,omitempty"`
}

type DriveRuntimeStatus struct {
	Enabled   bool   `json:"enabled"`
	RootDir   string `json:"root_dir"`
	DiskUsed  uint64 `json:"disk_used"`
	DiskTotal uint64 `json:"disk_total"`
	FileCount int    `json:"file_count"`
	WebDAVOn          bool   `json:"webdav_on"`
	WebDAVAddr        string `json:"webdav_addr,omitempty"`
	WebDAVWaitingMesh bool   `json:"webdav_waiting_mesh,omitempty"`
	FallbackUsed      bool   `json:"fallback_used,omitempty"`
	LastErr           string `json:"last_err,omitempty"`
}

type ProxyRuntimeStatus struct {
	Running          bool     `json:"running"`
	SingBoxVersion   string   `json:"singbox_version,omitempty"`
	ActiveCount      int      `json:"active_count"`
	Protocols        []string `json:"protocols,omitempty"`
	LastErr          string   `json:"last_err,omitempty"`
	TsubasaRunning   bool     `json:"tsubasa_running,omitempty"`
	TsubasaVersion   string   `json:"tsubasa_version,omitempty"`
	TsubasaWireProto int      `json:"tsubasa_wire_proto,omitempty"`
	TsubasaFEC       string   `json:"tsubasa_fec,omitempty"`
	TsubasaPortRange string   `json:"tsubasa_port_range,omitempty"`
	TsubasaLastErr   string   `json:"tsubasa_last_err,omitempty"`
}

type ProfileStatus struct {
	ProfileID          string     `json:"profile_id"`
	Name               string     `json:"name"`
	Tags               []string   `json:"tags"`
	EgressMode         string     `json:"egress_mode"`
	CurrentIP          string     `json:"current_ip"`
	RegionCode         string     `json:"region_code"`
	Timezone           string     `json:"timezone"`
	State              string     `json:"state"` // HEALTHY | DRIFTED | CN_LOCKED | BACKOFF | MONITOR_ONLY
	BackoffUntil       *time.Time `json:"backoff_until,omitempty"`
	MaintenanceEnabled bool       `json:"maintenance_enabled"`
	MaintenanceMode    string     `json:"maintenance_mode"`
	ActiveTasks        []string   `json:"active_tasks,omitempty"`
}

type SSHListener struct {
	Port     int    `json:"port"`
	IPFamily string `json:"ip_family,omitempty"` // "" (both) | "ipv4" | "ipv6"
}

// NormalizeIPFamily canonicalizes an IP protocol stack selector to "ipv4", "ipv6", or "" (both/dual-stack).
func NormalizeIPFamily(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ipv4", "v4", "4":
		return "ipv4"
	case "ipv6", "v6", "6":
		return "ipv6"
	default:
		return ""
	}
}

type HeartbeatPayload struct {
	NodeID               string                 `json:"node_id"`
	NodeAlias            string                 `json:"node_alias"`
	Tags                 []string               `json:"tags"`
	AgentVersion         string                 `json:"agent_version"`
	BinarySHA256         string                 `json:"binary_sha256,omitempty"`
	Arch                 string                 `json:"arch,omitempty"`
	UptimeSec            int64                  `json:"uptime_sec"`
	ConfigRevision       int64                  `json:"config_revision"`
	PublicIPv4           string                 `json:"public_ipv4,omitempty"`
	PublicIPv6           string                 `json:"public_ipv6,omitempty"`
	DetectedIPs          []string               `json:"detected_ips,omitempty"`
	DetectedSSHPort      int                    `json:"detected_ssh_port,omitempty"`
	DetectedSSHUser      string                 `json:"detected_ssh_user,omitempty"`
	DetectedSSHListeners []SSHListener          `json:"detected_ssh_listeners,omitempty"`
	ActiveTasks          []string               `json:"active_tasks,omitempty"`
	SysMetrics     *SysMetrics            `json:"sys_metrics,omitempty"`
	Mesh           *MeshRuntimeStatus     `json:"mesh,omitempty"`
	Firewall       *FirewallRuntimeStatus `json:"firewall,omitempty"`
	Drive          *DriveRuntimeStatus    `json:"drive,omitempty"`
	Proxy          *ProxyRuntimeStatus    `json:"proxy,omitempty"`
	Sites          *SiteRuntimeStatus     `json:"sites,omitempty"`
	Docker         *DockerRuntimeStatus   `json:"docker,omitempty"`
	Profiles       []ProfileStatus        `json:"profiles"`
}

type MeshAgentConfig struct {
	Enabled       bool                  `json:"enabled"`
	NetworkName   string                `json:"network_name"`
	NetworkSecret string                `json:"network_secret"`
	IPMode        string                `json:"ip_mode,omitempty"` // ipam | dhcp | manual
	MeshIP        string                `json:"mesh_ip"`
	SubnetMask    int                   `json:"subnet_mask"`
	Role          string                `json:"role"`
	ListenPort    int                   `json:"listen_port"`
	WSListenPort  int                   `json:"ws_listen_port,omitempty"` // Loopback-only ws://127.0.0.1:<port> on relay nodes for WSS 443 stealth proxy
	StealthRelay  bool                  `json:"stealth_relay,omitempty"`  // Anti-censorship client mode: WSS 443 relay only, --no-listener, --disable-p2p, no STUN/UDP hole-punching
	EnableUDPFEC  bool                  `json:"enable_udp_fec,omitempty"` // EasyTier 2.7.1+ UDP forward error correction (--enable-udp-fec)
	RelayPeers    []string              `json:"relay_peers,omitempty"`
	PortForwards  []MeshPortForwardRule `json:"port_forwards,omitempty"`
}

type FirewallPortRule struct {
	Proto    string `json:"proto"`               // tcp | udp | both
	Port     int    `json:"port"`                // single port or start port
	PortEnd  int    `json:"port_end,omitempty"`  // optional end port (> Port) for port range
	IPFamily string `json:"ip_family,omitempty"` // "" (both) | "ipv4" | "ipv6"
	Action   string `json:"action,omitempty"`    // accept (default) | drop
	AllowIPs string `json:"allow_ips,omitempty"` // optional comma-separated source IP/CIDR
	Source   string `json:"source"`              // manual | proxy | system | site
	Remark   string `json:"remark,omitempty"`
}

type FirewallSensorsConfig struct {
	SSH      bool   `json:"ssh"`
	PortScan bool   `json:"port_scan"`
	WebProbe bool   `json:"web_probe"`
	WebLog   string `json:"web_log,omitempty"`
}

type BlacklistEntry struct {
	CIDR      string     `json:"cidr"`
	TTLSec    int64      `json:"ttl_sec,omitempty"` // 0 = permanent
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// CustomLogJail defines a fail2ban-style custom log watcher rule editable via UI or YAML/JSON config.
// Source supports:
//   - Absolute file path: "/var/log/nginx/access.log"
//   - Docker container:   "docker:<container_name>"
//   - Systemd unit:       "journal:<unit_name>"
type CustomLogJail struct {
	Name        string   `json:"name" yaml:"name"`
	Enabled     bool     `json:"enabled" yaml:"enabled"`
	Nodes       []string `json:"nodes,omitempty" yaml:"nodes,omitempty"`
	Source      string   `json:"source" yaml:"source"`
	Pattern     string   `json:"pattern" yaml:"pattern"`
	IgnoreRegex string   `json:"ignore_regex,omitempty" yaml:"ignore_regex,omitempty"`
	WindowSec   int      `json:"window_sec" yaml:"window_sec"`
	Threshold   int      `json:"threshold" yaml:"threshold"`
	BanHours    int      `json:"ban_hours" yaml:"ban_hours"` // -1 = use policy base_ban_hours; 0 = permanent; >0 = exact hours
	Remark      string   `json:"remark,omitempty" yaml:"remark,omitempty"`
}

func (j CustomLogJail) MatchesNode(nodeID, alias string) bool {
	if len(j.Nodes) == 0 {
		return true
	}
	for _, n := range j.Nodes {
		s := strings.TrimSpace(n)
		if s == "" || s == "*" || s == nodeID || (alias != "" && strings.EqualFold(s, alias)) {
			return true
		}
	}
	return false
}

var (
	jailNameRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
	dockerNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	journalUnitRe   = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,128}$`)
)

func ValidateCustomJail(j CustomLogJail) error {
	name := strings.TrimSpace(j.Name)
	if !jailNameRe.MatchString(name) {
		return fmt.Errorf("自定义规则名称 %q 不合法（仅允许字母/数字/下划线/短横线，最长48字符）", j.Name)
	}
	src := strings.TrimSpace(j.Source)
	if src == "" || strings.ContainsAny(j.Source, "\r\n\x00") {
		return fmt.Errorf("规则 [%s] 的日志来源 source 不能为空或包含非法字符", name)
	}
	switch {
	case strings.HasPrefix(src, "docker:"):
		cname := strings.TrimSpace(strings.TrimPrefix(src, "docker:"))
		if !dockerNameRe.MatchString(cname) {
			return fmt.Errorf("规则 [%s] 的 Docker 容器名 %q 不合法", name, cname)
		}
	case strings.HasPrefix(src, "journal:"):
		unit := strings.TrimSpace(strings.TrimPrefix(src, "journal:"))
		if !journalUnitRe.MatchString(unit) {
			return fmt.Errorf("规则 [%s] 的 systemd 单元名 %q 不合法", name, unit)
		}
	default:
		if !strings.HasPrefix(src, "/") || strings.Contains(src, "..") {
			return fmt.Errorf("规则 [%s] 的日志文件路径 %q 必须是绝对路径且不能包含 '..'", name, src)
		}
	}
	pat := strings.TrimSpace(j.Pattern)
	if pat == "" {
		return fmt.Errorf("规则 [%s] 的匹配正则 pattern 不能为空", name)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return fmt.Errorf("规则 [%s] 的匹配正则语法错误: %v", name, err)
	}
	if re.NumSubexp() < 1 {
		return fmt.Errorf("规则 [%s] 的匹配正则必须包含至少 1 个用于提取攻击者 IP 的捕获组 (...)，例如 (?P<ip>[0-9a-fA-F:.]+)", name)
	}
	if ig := strings.TrimSpace(j.IgnoreRegex); ig != "" {
		if _, err := regexp.Compile(ig); err != nil {
			return fmt.Errorf("规则 [%s] 的忽略正则 ignore_regex 语法错误: %v", name, err)
		}
	}
	if j.WindowSec < 0 || j.WindowSec > 86400 {
		return fmt.Errorf("规则 [%s] 的统计窗口 window_sec 必须在 10~86400 秒之间", name)
	}
	if j.Threshold < 0 || j.Threshold > 10000 {
		return fmt.Errorf("规则 [%s] 的触发阈值 threshold 必须在 1~10000 次之间", name)
	}
	if j.BanHours < -1 || j.BanHours > 8760 {
		return fmt.Errorf("规则 [%s] 的封禁时长 ban_hours 必须在 -1~8760 之间（-1=沿用全局, 0=永久）", name)
	}
	return nil
}

type FirewallBanPolicy struct {
	Enabled                bool            `json:"enabled" yaml:"enabled"`
	PortScanEnabled        bool            `json:"port_scan_enabled" yaml:"port_scan_enabled"`
	PortScanWindowSec      int             `json:"port_scan_window_sec" yaml:"port_scan_window_sec"`
	PortScanDistinctPorts  int             `json:"port_scan_distinct_ports" yaml:"port_scan_distinct_ports"`
	PortScanSinglePortHits int             `json:"port_scan_single_port_hits" yaml:"port_scan_single_port_hits"`
	HoneypotEnabled        bool            `json:"honeypot_enabled" yaml:"honeypot_enabled"`
	HoneypotPorts          []int           `json:"honeypot_ports" yaml:"honeypot_ports"`
	HoneypotHits           int             `json:"honeypot_hits" yaml:"honeypot_hits"`
	SSHBruteEnabled        bool            `json:"ssh_brute_enabled" yaml:"ssh_brute_enabled"`
	SSHBruteWindowSec      int             `json:"ssh_brute_window_sec" yaml:"ssh_brute_window_sec"`
	SSHBruteThreshold      int             `json:"ssh_brute_threshold" yaml:"ssh_brute_threshold"`
	WebProbeEnabled        bool            `json:"web_probe_enabled" yaml:"web_probe_enabled"`
	WebProbeThreshold      int             `json:"web_probe_threshold" yaml:"web_probe_threshold"`
	StrictDropBanEnabled   bool            `json:"strict_drop_ban_enabled" yaml:"strict_drop_ban_enabled"`
	StrictDropThreshold    int             `json:"strict_drop_threshold" yaml:"strict_drop_threshold"`
	CBlockEnabled          bool            `json:"cblock_enabled" yaml:"cblock_enabled"`
	CBlockWindowMin        int             `json:"cblock_window_min" yaml:"cblock_window_min"`
	CBlockUniqueIPs        int             `json:"cblock_unique_ips" yaml:"cblock_unique_ips"`
	CBlockBanHours         int             `json:"cblock_ban_hours" yaml:"cblock_ban_hours"`
	CrossNodeEnabled       bool            `json:"cross_node_enabled" yaml:"cross_node_enabled"`
	CrossNodeWindowMin     int             `json:"cross_node_window_min" yaml:"cross_node_window_min"`
	CrossNodeMinNodes      int             `json:"cross_node_min_nodes" yaml:"cross_node_min_nodes"`
	CrossNodeBanHours      int             `json:"cross_node_ban_hours" yaml:"cross_node_ban_hours"`
	BaseBanHours           int             `json:"base_ban_hours" yaml:"base_ban_hours"`
	RepeatBanEnabled       bool            `json:"repeat_ban_enabled" yaml:"repeat_ban_enabled"`
	RepeatSecondHours      int             `json:"repeat_second_hours" yaml:"repeat_second_hours"`
	RepeatPermAt           int             `json:"repeat_perm_at" yaml:"repeat_perm_at"`
	CustomJails            []CustomLogJail `json:"custom_jails,omitempty" yaml:"custom_jails,omitempty"`
}

func DefaultFirewallBanPolicy() FirewallBanPolicy {
	return FirewallBanPolicy{
		Enabled:                true,
		PortScanEnabled:        true,
		PortScanWindowSec:      300,
		PortScanDistinctPorts:  4,
		PortScanSinglePortHits: 12,
		HoneypotEnabled:        true,
		HoneypotPorts:          []int{23, 445, 1433, 3389, 5900, 6379, 27017},
		HoneypotHits:           1,
		SSHBruteEnabled:        true,
		SSHBruteWindowSec:      300,
		SSHBruteThreshold:      5,
		WebProbeEnabled:        true,
		WebProbeThreshold:      3,
		StrictDropBanEnabled:   true,
		StrictDropThreshold:    6,
		CBlockEnabled:          true,
		CBlockWindowMin:        30,
		CBlockUniqueIPs:        3,
		CBlockBanHours:         72,
		CrossNodeEnabled:       true,
		CrossNodeWindowMin:     30,
		CrossNodeMinNodes:      2,
		CrossNodeBanHours:      168,
		BaseBanHours:           24,
		RepeatBanEnabled:       true,
		RepeatSecondHours:      168,
		RepeatPermAt:           0,
	}
}

func (p FirewallBanPolicy) Normalized() FirewallBanPolicy {
	clamp := func(v, lo, hi, def int) int {
		if v <= 0 {
			return def
		}
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	p.PortScanWindowSec = clamp(p.PortScanWindowSec, 30, 3600, 300)
	p.PortScanDistinctPorts = clamp(p.PortScanDistinctPorts, 2, 100, 4)
	p.PortScanSinglePortHits = clamp(p.PortScanSinglePortHits, 3, 500, 12)
	p.HoneypotHits = clamp(p.HoneypotHits, 1, 20, 1)
	p.SSHBruteWindowSec = clamp(p.SSHBruteWindowSec, 30, 3600, 300)
	p.SSHBruteThreshold = clamp(p.SSHBruteThreshold, 2, 100, 5)
	p.WebProbeThreshold = clamp(p.WebProbeThreshold, 1, 50, 3)
	p.StrictDropThreshold = clamp(p.StrictDropThreshold, 2, 200, 6)
	p.CBlockWindowMin = clamp(p.CBlockWindowMin, 5, 1440, 30)
	p.CBlockUniqueIPs = clamp(p.CBlockUniqueIPs, 2, 50, 3)
	if p.CBlockBanHours < 0 {
		p.CBlockBanHours = 72
	}
	if p.CBlockBanHours > 8760 {
		p.CBlockBanHours = 8760
	}
	p.CrossNodeWindowMin = clamp(p.CrossNodeWindowMin, 5, 1440, 30)
	p.CrossNodeMinNodes = clamp(p.CrossNodeMinNodes, 2, 20, 2)
	if p.CrossNodeBanHours < 0 {
		p.CrossNodeBanHours = 168
	}
	if p.CrossNodeBanHours > 8760 {
		p.CrossNodeBanHours = 8760
	}
	if p.BaseBanHours < 0 {
		p.BaseBanHours = 24
	}
	if p.BaseBanHours > 8760 {
		p.BaseBanHours = 8760
	}
	if p.RepeatSecondHours < 0 {
		p.RepeatSecondHours = 168
	}
	if p.RepeatSecondHours > 8760 {
		p.RepeatSecondHours = 8760
	}
	if p.RepeatPermAt < 0 {
		p.RepeatPermAt = 0
	}
	if p.RepeatPermAt > 20 {
		p.RepeatPermAt = 20
	}
	seen := make(map[int]bool)
	cleaned := make([]int, 0, len(p.HoneypotPorts))
	for _, pt := range p.HoneypotPorts {
		if pt > 0 && pt <= 65535 && !seen[pt] {
			seen[pt] = true
			cleaned = append(cleaned, pt)
		}
	}
	p.HoneypotPorts = cleaned
	if len(p.CustomJails) > 0 {
		seenJails := make(map[string]bool, len(p.CustomJails))
		cleanJails := make([]CustomLogJail, 0, len(p.CustomJails))
		for _, j := range p.CustomJails {
			j.Name = strings.TrimSpace(j.Name)
			j.Source = strings.TrimSpace(j.Source)
			j.Pattern = strings.TrimSpace(j.Pattern)
			j.IgnoreRegex = strings.TrimSpace(j.IgnoreRegex)
			j.Remark = strings.TrimSpace(j.Remark)
			if j.Name == "" || seenJails[j.Name] {
				continue
			}
			seenJails[j.Name] = true
			if j.WindowSec <= 0 {
				j.WindowSec = 120
			} else if j.WindowSec < 10 {
				j.WindowSec = 10
			} else if j.WindowSec > 86400 {
				j.WindowSec = 86400
			}
			if j.Threshold <= 0 {
				j.Threshold = 5
			} else if j.Threshold > 10000 {
				j.Threshold = 10000
			}
			if j.BanHours < -1 {
				j.BanHours = -1
			} else if j.BanHours > 8760 {
				j.BanHours = 8760
			}
			var nodes []string
			for _, n := range j.Nodes {
				if ns := strings.TrimSpace(n); ns != "" {
					nodes = append(nodes, ns)
				}
			}
			j.Nodes = nodes
			cleanJails = append(cleanJails, j)
			if len(cleanJails) >= 64 {
				break
			}
		}
		p.CustomJails = cleanJails
	}
	return p
}

func (p FirewallBanPolicy) Validate() error {
	if len(p.CustomJails) > 64 {
		return fmt.Errorf("自定义日志规则最多支持 64 条（当前 %d 条）", len(p.CustomJails))
	}
	seen := make(map[string]bool, len(p.CustomJails))
	for _, j := range p.CustomJails {
		if err := ValidateCustomJail(j); err != nil {
			return err
		}
		name := strings.TrimSpace(j.Name)
		if seen[name] {
			return fmt.Errorf("自定义规则名称 [%s] 重复", name)
		}
		seen[name] = true
	}
	return nil
}

type FirewallAgentConfig struct {
	TakeoverEnabled   bool                  `json:"takeover_enabled"`
	StrictWhitelist   bool                  `json:"strict_whitelist"`
	RequireConfirm    bool                  `json:"require_confirm"`
	ConfirmTimeoutSec int                   `json:"confirm_timeout_sec"`
	Revision          int64                 `json:"revision"`
	MeshInterface     string                `json:"mesh_interface"`
	MeshNodeIPs       []string              `json:"mesh_node_ips,omitempty"`
	UserWhitelist     []string              `json:"user_whitelist,omitempty"`
	PublicPorts       []FirewallPortRule    `json:"public_ports,omitempty"`
	StrictExemptPorts []FirewallPortRule    `json:"strict_exempt_ports,omitempty"`
	BlacklistVersion  int64                 `json:"blacklist_version"`
	Blacklist         []BlacklistEntry      `json:"blacklist,omitempty"`
	Sensors           FirewallSensorsConfig `json:"sensors"`
	BanPolicy         *FirewallBanPolicy    `json:"ban_policy,omitempty"`
}

type DriveAgentConfig struct {
	Enabled       bool   `json:"enabled"`
	RootDir       string `json:"root_dir"`
	WebDAVEnabled bool   `json:"webdav_enabled"`
	WebDAVBindIP  string `json:"webdav_bind_ip,omitempty"`
	WebDAVPort    int    `json:"webdav_port,omitempty"`
}

type ProxyAgentInbound struct {
	ID         string          `json:"id"`
	Protocol   string          `json:"protocol"`
	Tag        string          `json:"tag"`
	ListenPort int             `json:"listen_port"`
	Enabled    bool            `json:"enabled"`
	ConfigJSON json.RawMessage `json:"config_json"`
}

type ProxyAgentConfig struct {
	Inbounds []ProxyAgentInbound `json:"inbounds,omitempty"`
	WARPJSON json.RawMessage     `json:"warp_json,omitempty"`
}

// ConfigSyncPayload is pushed from Master -> Agent over WSS whenever a node connects
// or whenever its profiles/capabilities/module settings are modified on Master.
type ConfigSyncPayload struct {
	Revision       int64                  `json:"revision"`
	NodeAlias      string                 `json:"node_alias"`
	NodeRole       string                 `json:"node_role,omitempty"`
	Tags           []string               `json:"tags"`
	ProtectedLock  bool                   `json:"protected_lock"`
	Capabilities   NodeCapabilities       `json:"capabilities"`
	SSHPublicKeys  []string               `json:"ssh_public_keys,omitempty"`
	SSHUser        string                 `json:"ssh_user,omitempty"`
	Profiles       []config.ProfileConfig `json:"profiles"`
	MeshConfig     *MeshAgentConfig       `json:"mesh_config,omitempty"`
	FirewallConfig *FirewallAgentConfig   `json:"firewall_config,omitempty"`
	DriveConfig    *DriveAgentConfig      `json:"drive_config,omitempty"`
	ProxyConfig    *ProxyAgentConfig      `json:"proxy_config,omitempty"`
	SiteConfig     *SiteAgentConfig       `json:"site_config,omitempty"`
}

type ProbeResultPayload struct {
	NodeID        string            `json:"node_id"`
	ProfileID     string            `json:"profile_id"`
	CheckedAt     time.Time         `json:"checked_at"`
	DurationMs    int64             `json:"duration_ms"`
	PublicIP      string            `json:"public_ip"`
	ASN           string            `json:"asn"`
	Org           string            `json:"org"`
	IPType        string            `json:"ip_type"`
	Country       string            `json:"country"`
	City          string            `json:"city"`
	RiskScore     int               `json:"risk_score"`
	GoogleRegion  string            `json:"google_region"`
	YTPremium     string            `json:"yt_premium"`
	YTMusic       string            `json:"yt_music"`
	GoogleCaptcha bool              `json:"google_captcha"`
	DNSAligned    bool              `json:"dns_aligned"`
	DNSExitInfo   string            `json:"dns_exit_info"`
	AIServices    map[string]string `json:"ai_services"`
	MediaServices map[string]string `json:"media_services"`
	DNSBLHits     []string          `json:"dnsbl_hits"`
	Trigger       string            `json:"trigger"`
}

type MaintenanceEventPayload struct {
	NodeID         string     `json:"node_id"`
	ProfileID      string     `json:"profile_id"`
	OccurredAt     time.Time  `json:"occurred_at"`
	StateBefore    string     `json:"state_before"`
	StateAfter     string     `json:"state_after"`
	ActionsOK      int        `json:"actions_ok"`
	ActionsBlocked int        `json:"actions_blocked"`
	PersonaSummary string     `json:"persona_summary"`
	TriggerReason  string     `json:"trigger_reason"`
	BackoffUntil   *time.Time `json:"backoff_until,omitempty"`
}

type IPChangedPayload struct {
	NodeID    string    `json:"node_id"`
	ProfileID string    `json:"profile_id"`
	OldIP     string    `json:"old_ip"`
	NewIP     string    `json:"new_ip"`
	ChangedAt time.Time `json:"changed_at"`
}

type ThreatEventPayload struct {
	NodeID     string    `json:"node_id"`
	SourceIP   string    `json:"source_ip"`
	Category   string    `json:"category"` // ssh_brute | port_scan | web_probe | custom_jail
	JailName   string    `json:"jail_name,omitempty"`
	BanHours   *int      `json:"ban_hours,omitempty"` // nil or <0 = use policy default; 0 = permanent; >0 = hours
	Detail     string    `json:"detail"`
	Count      int       `json:"count"`
	Hits       int       `json:"hits,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

type BlacklistDiffPayload struct {
	Version  int64            `json:"version"`
	FullSync bool             `json:"full_sync"`
	Add      []BlacklistEntry `json:"add,omitempty"`
	Remove   []string         `json:"remove,omitempty"`
}

type RPCRequestPayload struct {
	RequestID  string            `json:"request_id"`
	Service    string            `json:"service"` // drive
	Method     string            `json:"method"`
	Params     map[string]string `json:"params,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

type RPCResponsePayload struct {
	RequestID  string            `json:"request_id"`
	OK         bool              `json:"ok"`
	Error      string            `json:"error,omitempty"`
	Meta       map[string]string `json:"meta,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

type CommandAction string

const (
	CmdTriggerProbe         CommandAction = "trigger_probe"
	CmdTriggerMaintenance   CommandAction = "trigger_maintenance"
	CmdTriggerIPMaintenance CommandAction = "trigger_ip_maintenance"
	CmdSelfUpdate           CommandAction = "self_update"
	CmdSelfUninstall        CommandAction = "self_uninstall"
	CmdToggleMaintenance    CommandAction = "toggle_maintenance"
	CmdSetMaintenanceMode   CommandAction = "set_maintenance_mode"
	CmdRenameAlias          CommandAction = "rename_alias"

	// OmniPulse control commands
	CmdMeshApply       CommandAction = "mesh_apply"
	CmdFirewallApply   CommandAction = "firewall_apply"
	CmdFirewallCommit   CommandAction = "firewall_commit"
	CmdFirewallRollback CommandAction = "firewall_rollback"
	CmdFirewallDisable  CommandAction = "firewall_disable"
	CmdDriveApply      CommandAction = "drive_apply"
	CmdProxyApply      CommandAction = "proxy_apply"
	CmdSitesApply      CommandAction = "sites_apply"
	CmdSSHInjectKey    CommandAction = "ssh_inject_key"
	CmdSyncBlacklist   CommandAction = "sync_blacklist"
)

type CommandPayload struct {
	Action    CommandAction     `json:"action"`
	ProfileID string            `json:"profile_id,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
}

type CommandAckPayload struct {
	CommandID string `json:"command_id"`
	NodeID    string `json:"node_id"`
	OK        bool   `json:"ok"`
	Message   string `json:"message"`
}

// TunnelFramePayload multiplexes full-duplex loopback TCP streams (e.g. SSH to 127.0.0.1:<port>)
// over the existing outbound Agent <-> Master WSS connection so all control-plane features
// (monitoring, firewall, drive, WebDAV & Web SSH) share one unified encrypted tunnel.
type TunnelFramePayload struct {
	StreamID   string `json:"stream_id"`
	Kind       string `json:"kind"` // "open" | "open_ok" | "data" | "close"
	TargetPort int    `json:"target_port,omitempty"`
	DataBase64 string `json:"data_base64,omitempty"`
	Error      string `json:"error,omitempty"`
}
