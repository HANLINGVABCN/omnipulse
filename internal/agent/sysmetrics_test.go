package agent

import "testing"

func TestIsEasyTierIface(t *testing.T) {
	shouldMatch := []string{"et0", "et1", "et12", "ET0"}
	for _, name := range shouldMatch {
		if !isEasyTierIface(name) {
			t.Errorf("expected %q to match EasyTier interface", name)
		}
	}
	shouldNotMatch := []string{"eth0", "eth1", "eth0.100", "eth0:0", "et", "eta", "ens3", "enp1s0", "venet0", ""}
	for _, name := range shouldNotMatch {
		if isEasyTierIface(name) {
			t.Errorf("expected %q NOT to match EasyTier interface", name)
		}
	}
}

func TestIsIgnoredLocalIface(t *testing.T) {
	realNICs := []string{"eth0", "eth1", "eth0.100", "eth0:0", "ens3", "enp1s0", "eno1", "em1", "venet0", "venet0:0", "bond0", "wlan0", "wlp3s0"}
	for _, name := range realNICs {
		if isIgnoredLocalIface(name) {
			t.Errorf("real NIC %q must NOT be ignored", name)
		}
		if isVirtualContainerIface(name) {
			t.Errorf("real NIC %q must NOT be classified as virtual container iface", name)
		}
	}

	virtualNICs := []string{"lo", "et0", "et1", "docker0", "br-a1b2c3", "veth9f8e7d", "tun0", "tap0", "utun3", "wg0", "tailscale0", "Meta", "virbr0", "cni0", "zt1234", "warp0"}
	for _, name := range virtualNICs {
		if !isIgnoredLocalIface(name) {
			t.Errorf("virtual/tunnel NIC %q SHOULD be ignored", name)
		}
	}

	if !isVirtualContainerIface("et0") {
		t.Errorf("et0 should be ignored by isVirtualContainerIface")
	}
}

func TestDetectIsNAT(t *testing.T) {
	cases := []struct {
		name     string
		pubV4    string
		localV4s []string
		wantNAT  bool
	}{
		{
			name:     "direct public IPv4 on eth0",
			pubV4:    "93.184.216.34",
			localV4s: []string{"93.184.216.34"},
			wantNAT:  false,
		},
		{
			name:     "direct public IPv4 plus private LAN NIC",
			pubV4:    "93.184.216.34",
			localV4s: []string{"93.184.216.34", "10.0.0.5"},
			wantNAT:  false,
		},
		{
			name:     "direct public IPv4 before pubV4 probe finishes",
			pubV4:    "",
			localV4s: []string{"93.184.216.34"},
			wantNAT:  false,
		},
		{
			name:     "direct public IPv4 even when outbound egress uses another public IP",
			pubV4:    "104.28.1.2",
			localV4s: []string{"93.184.216.34"},
			wantNAT:  false,
		},
		{
			name:     "RFC1918 private NIC behind NAT",
			pubV4:    "93.184.216.37",
			localV4s: []string{"10.0.0.176"},
			wantNAT:  true,
		},
		{
			name:     "CGNAT 100.64 NIC behind NAT",
			pubV4:    "198.51.100.1",
			localV4s: []string{"100.64.1.2"},
			wantNAT:  true,
		},
		{
			name:     "private NIC before pubV4 probe finishes",
			pubV4:    "",
			localV4s: []string{"192.168.1.50"},
			wantNAT:  true,
		},
		{
			name:     "pure IPv6-only host with no IPv4",
			pubV4:    "",
			localV4s: nil,
			wantNAT:  false,
		},
		{
			name:     "IPv6-only host with NAT64 IPv4 egress",
			pubV4:    "198.51.100.1",
			localV4s: nil,
			wantNAT:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectIsNAT(tc.pubV4, tc.localV4s); got != tc.wantNAT {
				t.Errorf("detectIsNAT(%q, %v) = %v, want %v", tc.pubV4, tc.localV4s, got, tc.wantNAT)
			}
		})
	}
}

func TestDetectIsNATCloudVPCNotMisclassified(t *testing.T) {
	if !isCloudVPCVendor("QEMU Standard PC OracleCloud.com") {
		t.Fatalf("expected OracleCloud.com to be recognized as Cloud VPC")
	}
	if !isCloudVPCVendor("Google Compute Engine") || !isCloudVPCVendor("Amazon EC2") {
		t.Fatalf("expected GCP/AWS to be recognized as Cloud VPC")
	}
	if isCloudVPCVendor("QEMU Standard PC (i440FX + PIIX, 1996)") {
		t.Fatalf("generic KVM host must NOT be treated as Cloud VPC")
	}
	if detectIsNATWithCloud("93.184.216.36", []string{"10.0.0.252"}, true) {
		t.Fatalf("Oracle Cloud VPC host with dedicated public IPv4 should NOT be marked as NAT")
	}
	if !detectIsNATWithCloud("93.184.216.37", []string{"10.0.0.176"}, false) {
		t.Fatalf("non-cloud private NIC host SHOULD remain NAT")
	}
}
