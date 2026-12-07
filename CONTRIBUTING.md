# Contributing to OmniPulse

Thank you for your interest in contributing to **OmniPulse**!

## Development Prerequisites

- **Go**: version matching [`go.mod`](go.mod) (pure-Go SQLite via `modernc.org/sqlite`, `CGO_ENABLED=0` supported)
- **Node.js 20+**: used for strict ES module syntax checks on embedded Web UI scripts

## Local Verification Checklist

Before opening a pull request, please make sure all checks pass:

```bash
# 1. Static analysis
go vet ./...

# 2. Full race-detector test suite
go test -race -count=1 ./...

# 3. Cross-compile check (Linux amd64 & arm64)
make build-all

# 4. Frontend JS strict syntax check
for f in internal/master/web/js/*.js internal/master/web/js/views/*.js; do
  case "$f" in
    *preboot.js|*embed-drive-bridge.js|*embed-shellpilot-bridge.js)
      node --check "$f"
      ;;
    *)
      node --input-type=module --check < "$f"
      ;;
  esac
done
```

## Conventions

- **Cache busting**: Versioned static assets under `internal/master/web/` are served with `Cache-Control: public, max-age=31536000, immutable`. Whenever you edit any CSS/JS asset under `internal/master/web/`, bump the `?v=NN` query version consistently across `internal/master/web/`.
- **WebDAV stability**: Keep existing WebDAV authentication and mount workflows intact; rely on IP/device ban policies rather than breaking WebDAV client compatibility.
- **Mesh relay policy**: Mesh nodes connect only to manually designated `relay` peers.
- **Commit style**: Use clear Conventional Commit prefixes (`feat:`, `fix:`, `perf:`, `ui:`, `docs:`, `chore:`).
- **Secrets**: Never commit real server IPs, domains, tokens, keys, `.db`, or `configs/*.yaml` files.
