package agent

import "testing"

func TestParseSSHDTestOutput(t *testing.T) {
	checked, passAuth, root := parseSSHDTestOutput(`
port 27814
permitrootlogin prohibit-password
pubkeyauthentication yes
passwordauthentication no
`)
	if !checked || passAuth || root != "prohibit-password" {
		t.Fatalf("unexpected hardened parse: checked=%v passAuth=%v root=%q", checked, passAuth, root)
	}

	checked2, passAuth2, root2 := parseSSHDTestOutput(`
permitrootlogin yes
passwordauthentication yes
`)
	if !checked2 || !passAuth2 || root2 != "yes" {
		t.Fatalf("unexpected weak parse: checked=%v passAuth=%v root=%q", checked2, passAuth2, root2)
	}
}
