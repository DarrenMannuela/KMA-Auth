# KMA-Auth

Standalone Go authentication service for the KMA stack — owns login,
sessions, and user accounts, and nothing else. Runs alongside the main
`kma_backend` and frontend as its own Docker Compose stack, joined by
the same shared `kma_network`.

```
cp .env.example .env    # fill in real secrets: AUTH_INTERNAL_KEY, AUTH_TOTP_ENCRYPTION_KEY
go mod tidy
go run .
```

See **[README-AUTH.md](README-AUTH.md)** for the full picture: security
design decisions, the API this service exposes, how to wire it into an
existing `kma_backend` + frontend, and how backups work.

See **[AuthRotate.md](AuthRotate.md)** for the runbook on rotating
`AUTH_INTERNAL_KEY`.

In Docker (after the KMA stack, which creates `kma_network`):
```
docker compose up -d --build   # first start
./update.sh                    # after a code change: backs up first
```
`go test ./...` runs the tests. Dependencies are checked with
`GOTOOLCHAIN=go1.25.14 go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...`.

**Checks on every push.** `.github/workflows/ci.yml` runs on GitHub for
each push to `main` and each pull request: `gofmt` (fails on an
unformatted file), `go vet ./...` and `go test -race ./...`, with the Go
version from `go.mod`. The tests never see the real accounts: each one
makes its own database in a temporary folder.

`AUTH_TOTP_ENCRYPTION_KEY` (64 hex characters, `openssl rand -hex 32`)
encrypts each account's two-factor secret; without it two-factor setup
refuses every request. It belongs with the database: a moved or restored
`auth.sqlite` needs the same key, or every authenticator code stops
working. It used to be missing from `.env.example`.

**On a server of its own**, KMA's `server/setup.sh` writes this `.env`
(fresh secrets, or the Mac's own for a move) and starts this stack after
KMA's; see KMA's README, "Running on a server of its own".

Backups, restores and keeping it running are in
[README-AUTH.md](README-AUTH.md#backups). This repository is public:
never commit `.env` or anything under `auth_db_data/` or
`auth_backups/` (see [README-AUTH.md](README-AUTH.md#the-repository-is-public)).
