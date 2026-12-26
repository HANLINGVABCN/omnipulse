//go:build !linux

package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const TableName = "meshguard"

// RenderNftRuleset returns an informational comment on non-Linux hosts where nftables is unavailable.
func RenderNftRuleset(_ protocol.FirewallAgentConfig) string {
	return fmt.Sprintf("# nftables is not supported on %s\n", runtime.GOOS)
}

// RenderNftRulesetPreview returns an informational comment on non-Linux hosts.
func RenderNftRulesetPreview(spec protocol.FirewallAgentConfig) string {
	return RenderNftRuleset(spec)
}

// NftCLIDriver is a non-Linux stub that reports nftables as unsupported.
type NftCLIDriver struct {
	NftBin string
	runFn  func(ctx context.Context, script string, args ...string) error
}

func NewNftCLIDriver() *NftCLIDriver {
	return &NftCLIDriver{NftBin: "nft"}
}

func (d *NftCLIDriver) unsupportedErr() error {
	return fmt.Errorf("nftables is not supported on %s", runtime.GOOS)
}

func (d *NftCLIDriver) CheckRuleset(_ context.Context, _ protocol.FirewallAgentConfig) error {
	return d.unsupportedErr()
}

func (d *NftCLIDriver) ApplyRuleset(_ context.Context, _ protocol.FirewallAgentConfig) error {
	return d.unsupportedErr()
}

func (d *NftCLIDriver) UpdateBlacklistDiff(_ context.Context, _ protocol.BlacklistDiffPayload) error {
	return d.unsupportedErr()
}

func (d *NftCLIDriver) Destroy(_ context.Context) error {
	return nil
}

func (d *NftCLIDriver) HasMeshGuardTable(_ context.Context) bool {
	return false
}

func (d *NftCLIDriver) ReadBlockedPackets(_ context.Context) (uint64, error) {
	return 0, nil
}

func normalizeAddrOrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return ""
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			u := p.Addr().Unmap()
			bits := p.Bits() - 96
			if bits < 0 {
				return ""
			}
			return netip.PrefixFrom(u, bits).Masked().String()
		}
		return p.String()
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}
