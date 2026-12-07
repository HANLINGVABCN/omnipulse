package mesh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// IPAM allocates unique virtual IPv4 addresses inside a configured subnet (default 10.66.0.0/16)
// backed by SQLite mesh_nodes.
type IPAM struct {
	mu     sync.Mutex
	store  *storage.Store
	prefix netip.Prefix
}

type MigrationEntry struct {
	NodeID string `json:"node_id"`
	IPMode string `json:"ip_mode"`
	OldIP  string `json:"old_ip"`
	NewIP  string `json:"new_ip"`
}

type MigrationPlan struct {
	OldSubnet         string           `json:"old_subnet"`
	NewSubnet         string           `json:"new_subnet"`
	Migrated          []MigrationEntry `json:"migrated"`
	OutOfSubnetManual []MigrationEntry `json:"out_of_subnet_manual"`
	UnchangedCount    int              `json:"unchanged_count"`
}

func parseMeshPrefix(cidr string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid mesh subnet %q: %w", cidr, err)
	}
	if !p.Addr().Is4() || p.Bits() > 30 || p.Bits() < 8 {
		return netip.Prefix{}, fmt.Errorf("mesh subnet must be IPv4 /8../30: %s", cidr)
	}
	return p.Masked(), nil
}

func isValidHostIP(prefix netip.Prefix, addr netip.Addr) bool {
	if !addr.Is4() || !prefix.Contains(addr) {
		return false
	}
	baseBytes := prefix.Addr().As4()
	baseUint := binary.BigEndian.Uint32(baseBytes[:])
	hostBits := 32 - prefix.Bits()
	total := uint32(1) << hostBits
	addrBytes := addr.As4()
	addrUint := binary.BigEndian.Uint32(addrBytes[:])
	if addrUint == baseUint || addrUint == baseUint+total-1 {
		return false
	}
	return true
}

func NewIPAM(store *storage.Store, cidr string) (*IPAM, error) {
	if cidr == "" {
		cidr = "10.66.0.0/16"
	}
	p, err := parseMeshPrefix(cidr)
	if err != nil {
		return nil, err
	}
	return &IPAM{store: store, prefix: p}, nil
}

func (m *IPAM) SubnetBits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.prefix.Bits()
}

func (m *IPAM) Subnet() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.prefix.String()
}

func (m *IPAM) SetSubnet(cidr string) error {
	p, err := parseMeshPrefix(cidr)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.prefix = p
	m.mu.Unlock()
	return nil
}

func (m *IPAM) ValidateManualIP(nodeID, rawIP string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("无效的 IPv4 地址: %s", rawIP)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !isValidHostIP(m.prefix, addr) {
		return "", fmt.Errorf("IP %s 不在当前局域网网段 %s 的可用主机范围内", addr.String(), m.prefix.String())
	}
	nodes, err := m.store.ListMeshNodes()
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		if n.NodeID != nodeID && strings.TrimSpace(n.MeshIP) == addr.String() {
			return "", fmt.Errorf("IP %s 已被节点 %s 占用", addr.String(), n.NodeID)
		}
	}
	return addr.String(), nil
}

// Allocate returns an existing in-subnet mesh IP for nodeID or picks the next free host IP.
func (m *IPAM) Allocate(nodeID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, err := m.store.GetMeshNode(nodeID); err == nil && existing.MeshIP != "" {
		if addr, pErr := netip.ParseAddr(strings.TrimSpace(existing.MeshIP)); pErr == nil && isValidHostIP(m.prefix, addr) {
			return addr.String(), nil
		}
	}

	nodes, err := m.store.ListMeshNodes()
	if err != nil {
		return "", err
	}
	used := make(map[netip.Addr]bool, len(nodes))
	for _, n := range nodes {
		if n.NodeID == nodeID {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(n.MeshIP)); err == nil {
			used[addr] = true
		}
	}

	cand, err := nextFreeIP(m.prefix, used)
	if err != nil {
		return "", err
	}
	return cand.String(), nil
}

func nextFreeIP(prefix netip.Prefix, used map[netip.Addr]bool) (netip.Addr, error) {
	baseBytes := prefix.Addr().As4()
	baseUint := binary.BigEndian.Uint32(baseBytes[:])
	hostBits := 32 - prefix.Bits()
	total := uint32(1) << hostBits
	// Skip network (.0), gateway/reserved (.1), and broadcast (total-1).
	for off := uint32(2); off < total-1; off++ {
		var ipBytes [4]byte
		binary.BigEndian.PutUint32(ipBytes[:], baseUint+off)
		cand := netip.AddrFrom4(ipBytes)
		if !used[cand] {
			return cand, nil
		}
	}
	return netip.Addr{}, errors.New("mesh subnet IP pool exhausted")
}

// PlanMigration computes a deterministic dry-run migration plan for switching to newCIDR.
func (m *IPAM) PlanMigration(newCIDR string, migrateIPAM, migrateManual bool) (*MigrationPlan, error) {
	targetPrefix, err := parseMeshPrefix(newCIDR)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	oldSubnet := m.prefix.String()
	m.mu.Unlock()
	return m.buildPlan(oldSubnet, targetPrefix, migrateIPAM, migrateManual)
}

func (m *IPAM) buildPlan(oldSubnet string, targetPrefix netip.Prefix, migrateIPAM, migrateManual bool) (*MigrationPlan, error) {
	nodes, err := m.store.ListMeshNodes()
	if err != nil {
		return nil, err
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeID < nodes[j].NodeID })

	plan := &MigrationPlan{
		OldSubnet:         oldSubnet,
		NewSubnet:         targetPrefix.String(),
		Migrated:          make([]MigrationEntry, 0),
		OutOfSubnetManual: make([]MigrationEntry, 0),
	}

	// Track IPs that remain valid in targetPrefix and won't be migrated.
	used := make(map[netip.Addr]bool, len(nodes))
	var needRealloc []storage.MeshNodeRecord

	for _, n := range nodes {
		mode := strings.TrimSpace(n.IPMode)
		if mode == "" {
			mode = "ipam"
		}
		if mode == "dhcp" {
			plan.UnchangedCount++
			continue
		}
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(n.MeshIP))
		inTarget := parseErr == nil && isValidHostIP(targetPrefix, addr)
		if inTarget {
			used[addr] = true
			plan.UnchangedCount++
			continue
		}
		if mode == "manual" {
			if migrateManual {
				needRealloc = append(needRealloc, n)
			} else {
				plan.OutOfSubnetManual = append(plan.OutOfSubnetManual, MigrationEntry{
					NodeID: n.NodeID,
					IPMode: mode,
					OldIP:  n.MeshIP,
				})
			}
			continue
		}
		if mode == "ipam" {
			if migrateIPAM {
				needRealloc = append(needRealloc, n)
			} else {
				plan.UnchangedCount++
			}
			continue
		}
		// dhcp nodes still have a stored mesh_ip column (UNIQUE); migrate if out of subnet and migrateIPAM is enabled.
		if migrateIPAM {
			needRealloc = append(needRealloc, n)
		} else {
			plan.UnchangedCount++
		}
	}

	for _, n := range needRealloc {
		cand, err := nextFreeIP(targetPrefix, used)
		if err != nil {
			return nil, err
		}
		used[cand] = true
		mode := strings.TrimSpace(n.IPMode)
		if mode == "" {
			mode = "ipam"
		}
		plan.Migrated = append(plan.Migrated, MigrationEntry{
			NodeID: n.NodeID,
			IPMode: mode,
			OldIP:  n.MeshIP,
			NewIP:  cand.String(),
		})
	}
	return plan, nil
}

// ApplyMigration validates newCIDR, updates the IPAM subnet, and atomically migrates mesh_nodes IPs in SQLite.
func (m *IPAM) ApplyMigration(newCIDR string, migrateIPAM, migrateManual bool) (*MigrationPlan, error) {
	targetPrefix, err := parseMeshPrefix(newCIDR)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	oldSubnet := m.prefix.String()
	plan, err := m.buildPlan(oldSubnet, targetPrefix, migrateIPAM, migrateManual)
	if err != nil {
		return nil, err
	}
	if len(plan.Migrated) > 0 {
		updates := make(map[string]string, len(plan.Migrated))
		for _, item := range plan.Migrated {
			updates[item.NodeID] = item.NewIP
		}
		if err := m.store.BatchUpdateMeshIPs(updates); err != nil {
			return nil, err
		}
	}
	m.prefix = targetPrefix
	return plan, nil
}
