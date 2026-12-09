package firewall

import (
	"context"
	"sync"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// Driver abstracts Linux nftables operations so unit/integration tests can inject MockDriver
// without requiring root/CAP_NET_ADMIN privileges.
type Driver interface {
	CheckRuleset(ctx context.Context, spec protocol.FirewallAgentConfig) error
	ApplyRuleset(ctx context.Context, spec protocol.FirewallAgentConfig) error
	UpdateBlacklistDiff(ctx context.Context, diff protocol.BlacklistDiffPayload) error
	Destroy(ctx context.Context) error
	ReadBlockedPackets(ctx context.Context) (uint64, error)
}

// MockDriver is an in-memory Driver implementation for safe testing without modifying host nftables.
type MockDriver struct {
	mu               sync.Mutex
	Applied          []protocol.FirewallAgentConfig
	Checked          []protocol.FirewallAgentConfig
	Diffs            []protocol.BlacklistDiffPayload
	DestroyCount     int
	ReadBlockedCount int
	CheckErr         error
	DiffErr          error
}

func (m *MockDriver) CheckRuleset(_ context.Context, spec protocol.FirewallAgentConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Checked = append(m.Checked, spec)
	return m.CheckErr
}

func (m *MockDriver) ApplyRuleset(_ context.Context, spec protocol.FirewallAgentConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.CheckErr != nil {
		return m.CheckErr
	}
	m.Applied = append(m.Applied, spec)
	return nil
}

func (m *MockDriver) UpdateBlacklistDiff(_ context.Context, diff protocol.BlacklistDiffPayload) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Diffs = append(m.Diffs, diff)
	return m.DiffErr
}

func (m *MockDriver) Destroy(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DestroyCount++
	return nil
}

func (m *MockDriver) ReadBlockedPackets(_ context.Context) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ReadBlockedCount++
	return 42, nil
}
