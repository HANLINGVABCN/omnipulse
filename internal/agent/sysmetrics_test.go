package agent

import (
	"fmt"
	"strings"
	"testing"
)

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

	virtualNICs := []string{"lo", "et0", "et1", "docker0", "br-a1b2c3", "veth9f8e7d", "tun0", "tap0", "utun3", "wg0", "tailscale0", "Meta", "virbr0", "cni0", "zt1234", "warp0", "tsub0"}
	for _, name := range virtualNICs {
		if !isIgnoredLocalIface(name) {
			t.Errorf("virtual/tunnel NIC %q SHOULD be ignored", name)
		}
	}

	if !isVirtualContainerIface("et0") {
		t.Errorf("et0 should be ignored by isVirtualContainerIface")
	}

	rx, tx := aggregateProcNetDev(map[string]ifaceCounter{
		"lo":      {rx: 9999, tx: 9999},
		"eth0":    {rx: 1000, tx: 2000},
		"docker0": {rx: 500, tx: 600},
		"veth123": {rx: 300, tx: 400},
		"tsub0":   {rx: 77, tx: 88},
		"et0":     {rx: 111, tx: 222},
	})
	if rx != 1000 || tx != 2000 {
		t.Fatalf("expected only physical eth0 bytes (1000, 2000), got (%d, %d)", rx, tx)
	}
	// Fallback when no standard non-ignored NIC exists
	fbRx, fbTx := aggregateProcNetDev(map[string]ifaceCounter{
		"lo":   {rx: 9999, tx: 9999},
		"tun0": {rx: 42, tx: 84},
	})
	if fbRx != 42 || fbTx != 84 {
		t.Fatalf("expected fallback to tun0 (42, 84), got (%d, %d)", fbRx, fbTx)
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

func TestCollectAndAggregateMultiDiskPartitions(t *testing.T) {
	const gib = uint64(1024 * 1024 * 1024)
	const mib = uint64(1024 * 1024)

	mounts := strings.Join([]string{
		// Bind mount appearing BEFORE root to ensure root wins and no double count
		"/dev/disk/by-uuid/root-uuid /srv/bind ext4 rw 0 0",
		"/dev/sda1 / ext4 rw 0 0",
		"/dev/sda15 /boot/efi vfat rw 0 0",
		"/dev/sda16 /boot ext4 rw 0 0",
		"/dev/sdb1 /data ext4 rw 0 0",
		"/dev/sdb1 /var/lib/docker/volumes/x ext4 rw 0 0",
		"/dev/loop0 /mnt/snapimg squashfs ro 0 0",
		"/dev/sr0 /media/cdrom iso9660 ro 0 0",
		"rclone:gdrive /mnt/gdrive fuse.rclone rw 0 0",
		"10.0.0.1:/export /mnt/nfs nfs4 rw 0 0",
		"mergerfs /mnt/storage fuse.mergerfs rw 0 0",
		"tmpfs /run tmpfs rw 0 0",
	}, "\n")

	stats := map[string]diskStatfsResult{
		"/":          {Total: 64 * gib, Avail: 60 * gib, Fsid: [2]int32{1, 100}},
		"/srv/bind":  {Total: 64 * gib, Avail: 60 * gib, Fsid: [2]int32{1, 100}},
		"/boot/efi":  {Total: 124 * mib, Avail: 112 * mib, Fsid: [2]int32{1, 101}},
		"/boot":      {Total: 900 * mib, Avail: 700 * mib, Fsid: [2]int32{1, 102}},
		"/data":      {Total: 64 * gib, Avail: 61 * gib, Fsid: [2]int32{2, 200}},
		"/mnt/gdrive": {Total: 1024 * gib, Avail: 900 * gib, Fsid: [2]int32{9, 900}},
	}
	evalSymlinks := func(p string) (string, error) {
		if p == "/dev/disk/by-uuid/root-uuid" {
			return "/dev/sda1", nil
		}
		return p, nil
	}
	statfsFn := func(m string) (diskStatfsResult, error) {
		if v, ok := stats[m]; ok {
			return v, nil
		}
		return diskStatfsResult{}, fmt.Errorf("missing mount %s", m)
	}

	parts := collectDiskPartitionsFrom(strings.NewReader(mounts), statfsFn, evalSymlinks)
	if len(parts) != 4 {
		t.Fatalf("expected 4 physical partitions (/, /data, /boot, /boot/efi), got %d: %+v", len(parts), parts)
	}
	if parts[0].Mount != "/" || parts[1].Mount != "/data" {
		t.Fatalf("expected / then /data first, got %+v", parts)
	}

	total, used := aggregateLocalDiskUsage(parts)
	wantTotal := 128 * gib
	wantUsed := (4 + 3) * gib
	if total != wantTotal || used != wantUsed {
		t.Fatalf("aggregateLocalDiskUsage = (%d, %d), want (%d, %d)", total, used, wantTotal, wantUsed)
	}
}

func TestCollectDiskPartitionsZFSContainerRoot(t *testing.T) {
	const gib = uint64(1024 * 1024 * 1024)
	mounts := strings.Join([]string{
		"default/containers/hks-3D24I1 / zfs rw 0 0",
		"default/containers/hks-3D24I1 /dev/.incus-systemd-credentials zfs rw 0 0",
		"default/containers/extra /extra zfs rw 0 0",
	}, "\n")
	statfsFn := func(m string) (diskStatfsResult, error) {
		return diskStatfsResult{Total: 1 * gib, Avail: 800 * 1024 * 1024, Fsid: [2]int32{5, 5}}, nil
	}
	parts := collectDiskPartitionsFrom(strings.NewReader(mounts), statfsFn, nil)
	if len(parts) != 1 || parts[0].Mount != "/" {
		t.Fatalf("expected only ZFS root partition, got %+v", parts)
	}
	total, used := aggregateLocalDiskUsage(parts)
	if total != 1*gib || used != 1*gib-800*1024*1024 {
		t.Fatalf("unexpected ZFS root aggregate: total=%d used=%d", total, used)
	}
}
