# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **OmniPulse**, please **do not** open a public issue.

Instead, report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) or contact the repository maintainer directly with:

- A clear description of the issue and affected component (`master`, `agent`, `firewall`, `mesh`, `sites`, `drive`, `web UI`, etc.)
- Minimal reproduction steps or proof-of-concept
- Potential impact and suggested remediation (if known)

We aim to acknowledge reports promptly and release fixes as quickly as possible.

## Built-in Security Practices

OmniPulse is designed with defense-in-depth defaults:

- **Zero-inbound Agent architecture**: Edge agents initiate outbound WSS connections to the Master; SSH terminal traffic tunnels over the encrypted Agent channel without requiring public SSH ports.
- **Firewall Watchdog (Dead Man Switch)**: Full `nftables` applies validate syntax first (`nft -c -f -`) and support timed confirmation with automatic rollback on lockout. First-time firewall takeover auto-scans and imports existing public listening ports before enforcing default-deny.
- **Private Mesh isolation**: EasyTier nodes enforce `--private-mode true` and `--relay-network-whitelist`; per-node Mesh port forwarders strictly bind only to private/Mesh IPs and refuse `0.0.0.0`, `::`, or public IPs.
- **Panel protection**: Cookie + TOTP authentication, IP/device ban policies, CC rate limiting, secret redaction in logs, encrypted credential storage, and SSRF validation.
- **Strict Whitelist caution**: Before enabling **Strict Whitelist Mode**, ensure your current management IP is in the global whitelist or you retain out-of-band / tunnel access.
