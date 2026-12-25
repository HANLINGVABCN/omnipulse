package mesh

import (
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestAuditRegressions_BuildEasyTierArgsPortBounds(t *testing.T) {
	for _, badPort := range []int{-5, 0, 65536, 99999} {
		args := BuildEasyTierArgs("node-1", protocol.MeshAgentConfig{
			NetworkName: "net",
			MeshIP:      "10.66.0.2",
			ListenPort:  badPort,
		})
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "tcp://0.0.0.0:11010") {
			t.Fatalf("port %d should clamp to default 11010, got args: %s", badPort, joined)
		}
		if !strings.Contains(joined, "--enable-exit-node=false") {
			t.Fatalf("missing --enable-exit-node=false: %s", joined)
		}
	}
}
