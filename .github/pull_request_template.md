## Summary

<!-- Briefly describe what this PR changes and why. -->

## Changes

- 

## Verification

- [ ] `go vet ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] Frontend JS strict ESM syntax check (`node --input-type=module --check`)
- [ ] Bumped `?v=NN` cache-busting query string if any file under `internal/master/web/` changed
- [ ] No real IPs, domains, secrets, or local database files committed
