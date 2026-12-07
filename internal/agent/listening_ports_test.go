package agent

import "testing"

func TestParseProcHexAddrAndScope(t *testing.T) {
	mesh := map[string]bool{"10.66.0.3": true}
	cases := []struct {
		hex   string
		ip    string
		scope string
	}{
		{"0100007F", "127.0.0.1", "local"},
		{"3500007F", "127.0.0.53", "local"},
		{"0300420A", "10.66.0.3", "mesh"},
		{"00000000", "0.0.0.0", "public"},
		{"00000000000000000000000001000000", "::1", "local"},
		{"00000000000000000000000000000000", "::", "public"},
		{"0000000000000000FFFF00000100007F", "127.0.0.1", "local"},
	}
	for _, tc := range cases {
		addr, ok := parseProcHexAddr(tc.hex)
		if !ok {
			t.Fatalf("parseProcHexAddr(%q) failed", tc.hex)
		}
		if addr.String() != tc.ip {
			t.Fatalf("parseProcHexAddr(%q) = %s, want %s", tc.hex, addr.String(), tc.ip)
		}
		if sc := classifyListenScope(addr, mesh); sc != tc.scope {
			t.Fatalf("classifyListenScope(%s) = %s, want %s", addr.String(), sc, tc.scope)
		}
	}
}
