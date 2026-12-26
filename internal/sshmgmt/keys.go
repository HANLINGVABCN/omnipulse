package sshmgmt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type KeyPair struct {
	PrivatePEM string
	PublicAuth string
}

// EnsureKeyPair loads an existing ED25519 keypair from keyPath or generates a new one.
func EnsureKeyPair(keyPath string) (*KeyPair, error) {
	if raw, err := os.ReadFile(keyPath); err == nil {
		signer, err := ssh.ParsePrivateKey(raw)
		if err == nil {
			pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " omnipulse-hub"
			return &KeyPair{
				PrivatePEM: string(raw),
				PublicAuth: pub,
			}, nil
		}
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return nil, err
	}
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(privKey, "omnipulse-hub")
	if err != nil {
		return nil, err
	}
	privBytes := pem.EncodeToMemory(block)
	if err := os.WriteFile(keyPath, privBytes, 0600); err != nil {
		return nil, err
	}
	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return nil, err
	}
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " omnipulse-hub"
	_ = os.WriteFile(keyPath+".pub", []byte(pubAuth+"\n"), 0644)
	return &KeyPair{
		PrivatePEM: string(privBytes),
		PublicAuth: pubAuth,
	}, nil
}

// InjectAuthorizedKey idempotently appends validated SSH public keys to username's ~/.ssh/authorized_keys.
func InjectAuthorizedKey(username string, pubKeys []string) error {
	if len(pubKeys) == 0 {
		return nil
	}
	// Never mutate the real host/container ~/.ssh/authorized_keys during `go test`.
	if testing.Testing() && os.Getenv("OMNIPULSE_ALLOW_TEST_SSH_INJECT") != "1" {
		return nil
	}
	uClean := strings.TrimSpace(username)
	if uClean != "" && uClean != "current" {
		if len(uClean) > 32 || uClean == "." || uClean == ".." || strings.ContainsAny(uClean, "/\\ \t\r\n:") {
			return fmt.Errorf("invalid ssh username %q", username)
		}
	}

	var homeDir string
	uid, gid := -1, -1
	if uClean == "" || uClean == "current" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	} else if u, err := user.Lookup(uClean); err == nil {
		homeDir = u.HomeDir
		if parsedUID, pErr := strconv.Atoi(u.Uid); pErr == nil {
			uid = parsedUID
		}
		if parsedGID, pErr := strconv.Atoi(u.Gid); pErr == nil {
			gid = parsedGID
		}
	} else if uClean == "root" {
		homeDir = "/root"
	} else if os.Geteuid() != 0 {
		// On Android/Termux (and minimal non-root containers without /etc/passwd entries),
		// user.Lookup fails for the current UID (e.g. u0_a595); fall back to current $HOME
		// when targeting the running user.
		curName := detectSSHUser()
		if uClean == curName || uClean == strings.TrimSpace(os.Getenv("USER")) {
			if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
				homeDir = h
			}
		}
		if homeDir == "" {
			return fmt.Errorf("user %q does not exist on host", uClean)
		}
	} else {
		return fmt.Errorf("user %q does not exist on host", uClean)
	}
	if homeDir == "" {
		return fmt.Errorf("cannot resolve home dir for user %q", username)
	}

	sshDir := filepath.Join(homeDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return err
	}
	authPath := filepath.Join(sshDir, "authorized_keys")
	existingBytes, _ := os.ReadFile(authPath)
	existing := string(existingBytes)

	var additions []string
	for _, k := range pubKeys {
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, "\r\n") {
			continue
		}
		// Strictly validate SSH public key syntax and strip any unauthorized key options
		pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil {
			continue
		}
		norm := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
		if comment = strings.TrimSpace(comment); comment != "" && !strings.ContainsAny(comment, "\r\n") {
			norm += " " + comment
		}
		if strings.Contains(existing, norm) || strings.Contains(existing, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))) {
			continue
		}
		additions = append(additions, norm)
	}
	if len(additions) == 0 {
		return nil
	}

	content := existing
	if len(content) > 0 && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += strings.Join(additions, "\n") + "\n"
	tf, err := os.CreateTemp(sshDir, ".authorized_keys-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tf.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tf.Chmod(0600); err != nil {
		_ = tf.Close()
		return err
	}
	if _, err := tf.WriteString(content); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		_ = os.Chown(sshDir, uid, gid)
		_ = os.Chown(tmpPath, uid, gid)
	}
	if err := os.Rename(tmpPath, authPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
