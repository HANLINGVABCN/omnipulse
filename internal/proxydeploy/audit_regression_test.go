package proxydeploy

import (
	"testing"
)

func TestAuditRegressions_PortBoundsCertTagTraversalAndTestHost(t *testing.T) {
	// 1. Out-of-range ports rejected by GenerateInboundWithOptions & ApplyInboundOptions
	for _, badPort := range []int{-1, 65536, 99999} {
		if _, _, err := GenerateInboundWithOptions("n1", "alias", "1.2.3.4", "vless_reality", InboundOptions{Port: badPort}); err == nil {
			t.Errorf("expected GenerateInboundWithOptions error for port %d", badPort)
		}
	}
	spec, _, err := GenerateInboundWithOptions("n1", "alias", "1.2.3.4", "ss2022", InboundOptions{Port: 10443})
	if err != nil {
		t.Fatalf("valid GenerateInboundWithOptions failed: %v", err)
	}
	for _, badPort := range []int{-10, 65536} {
		if _, _, err := ApplyInboundOptions(spec, "alias", "1.2.3.4", InboundOptions{Port: badPort}); err == nil {
			t.Errorf("expected ApplyInboundOptions error for port %d", badPort)
		}
	}

	// 2. WriteCertFiles blocks path traversal in Tag
	certDir := t.TempDir()
	for _, badTag := range []string{"", "../evil", "a/b", `a\b`, "a\x00b"} {
		err := WriteCertFiles([]InboundSpec{{
			Tag:     badTag,
			CertPEM: "CERT",
			KeyPEM:  "KEY",
		}}, certDir)
		if err == nil {
			t.Errorf("expected WriteCertFiles to reject tag %q", badTag)
		}
	}

	// 3. isBlockedTestHost blocks trailing dots, .local, .internal, loopback, metadata
	for _, blocked := range []string{
		"", "localhost", "localhost.", "sub.localhost.",
		"printer.local", "printer.local.", "metadata.google.internal", "metadata.google.internal.",
		"127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "fe80::1",
	} {
		if !isBlockedTestHost(blocked) {
			t.Errorf("expected isBlockedTestHost(%q) = true", blocked)
		}
	}
	// Public IPs and EasyTier mesh IPs remain allowed
	for _, allowed := range []string{"1.1.1.1", "10.66.0.2", "edge.example.com"} {
		if isBlockedTestHost(allowed) {
			t.Errorf("expected isBlockedTestHost(%q) = false", allowed)
		}
	}
}
