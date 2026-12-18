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

func TestParseSSListeningStacksDistinguishesDualStackFromV6Only(t *testing.T) {
	sample := `
udp UNCONN 0 0 0.0.0.0:11010 0.0.0.0:*
udp UNCONN 0 0 *:30883 *:*
udp UNCONN 0 0 [::]:11010 [::]:*
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
tcp LISTEN 0 1024 0.0.0.0:11010 0.0.0.0:*
tcp LISTEN 0 1024 [::]:11010 [::]:*
tcp LISTEN 0 4096 *:30883 *:*
tcp LISTEN 0 128 [::]:23425 [::]:*
tcp LISTEN 0 1024 [::]:38031 [::]:*
`
	hints := parseSSListeningStacks(sample)
	if h := hints["tcp:22"]; !h.hasV4 || h.hasV6 {
		t.Fatalf("tcp:22 expected v4-only, got %+v", h)
	}
	if h := hints["tcp:23425"]; h.hasV4 || !h.hasV6 {
		t.Fatalf("tcp:23425 expected v6-only, got %+v", h)
	}
	if h := hints["tcp:30883"]; !h.hasV4 || !h.hasV6 {
		t.Fatalf("tcp:30883 (*:30883) expected dual-stack, got %+v", h)
	}
	if h := hints["udp:30883"]; !h.hasV4 || !h.hasV6 {
		t.Fatalf("udp:30883 (*:30883) expected dual-stack, got %+v", h)
	}
	if h := hints["tcp:11010"]; !h.hasV4 || !h.hasV6 {
		t.Fatalf("tcp:11010 expected dual-stack, got %+v", h)
	}
	if h := hints["tcp:38031"]; h.hasV4 || !h.hasV6 {
		t.Fatalf("tcp:38031 expected v6-only, got %+v", h)
	}
}
