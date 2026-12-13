# WhySignage CLI (`whysignage-cli`)

Lightweight, single-binary (`CGO_ENABLED=0`), AI-agent-friendly CLI for **WhySignage Core (`v2.54.0+`)**.

Built for autonomous AI agents, CI/CD pipelines, and Zero-Trust operators who need structured machine-readable JSON output, safe dry-run preflight checks, mandatory audit intent tracking, and deterministic exit codes without pulling heavy runtimes.

## Install from a GitHub Release

Download the matching OS and architecture archive from the
[CLI releases](https://github.com/whysignage/whysignage-cli/releases) page.
Check the archive against the published `SHA256SUMS.txt` before extracting.
Archives are available for Linux, macOS and Windows on x86-64 and ARM64.
Extract the binary and put it on your PATH, then run `whysignage-cli version --json`.
The GitHub release downloads do not require a local Go installation.

## Global Flags (Supported on Every Command)

- `--json` — Outputs **100% valid structured JSON** on `stdout`. All human/diagnostic logs go strictly to `stderr`.
- `--dry-run` — Validates permissions, blast-radius tags, `device_capabilities`, and strict JSON schemas on Core without mutating state or creating drafts.
- `--intent "<reason>"` — Mandatory human-readable business motivation (≥ 10 characters) stored in the immutable audit trail for every mutation.
- `--server <url>` (or `WHYSIGNAGE_URL`) — WhySignage Core base URL (default: `http://127.0.0.1:8080`). Non-loopback servers **require `https://`** unless `--allow-insecure-http` is explicitly passed.
- `--token-file <path>` (or `WHYSIGNAGE_AGENT_TOKEN`) — Preferred secure way to pass an OAuth 2.1 access token (`wsao_...`) without exposing it in shell history or `ps`. (`--token` is still accepted with a warning on `stderr`.)
- `--signing-secret-file <path>` (or `WHYSIGNAGE_AGENT_SIGNING_SECRET`) — Preferred secure way to pass the optional HMAC-SHA256 signing key.
- `--admin-token-file <path>` (or `WHYSIGNAGE_ADMIN_TOKEN`) — Preferred secure way to pass a Workspace Admin JWT for emergency commands like `agents revoke-and-rollback`.
- `--allow-insecure-http` — Explicit opt-in to permit cleartext `http://` to a non-loopback host (emits a security warning on `stderr`).

## Deterministic Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success (read completed, `--dry-run` valid, or auto-committed mutation succeeded) |
| `1` | Transport, network, or unexpected server error |
| `2` | Validation error, `--intent` < 10 chars, anti-injection rejection, or `device_capabilities` mismatch (`400` / `422`) |
| `3` | Permission denied, blast-radius violation, hard-coded denylist, frozen, or quarantined agent (`401` / `403` / `423` / `429` / `402`) |
| `4` | Draft created and awaiting Human-in-the-Loop (HITL) approval (`202 Accepted`) |

## Commands

```bash
# Read-only discovery
whysignage-cli devices list --json
whysignage-cli devices capabilities <device-id> --json
whysignage-cli devices schedule <device-id> --json
whysignage-cli plugins catalog --json
whysignage-cli playlists list --json
whysignage-cli drafts get <draft-id> --json
whysignage-cli analytics pop-summary --json

# Declarative Draft-Only mutations (with --dry-run and --intent)
whysignage-cli slides create --json --dry-run \
  --intent "Create weekend promo card for checkout screens" \
  --title "Weekend Promo" \
  --headline "20% Off Coffee" \
  --tags "promo-cassa"

whysignage-cli plugins assign --json \
  --intent "Assign weather ticker to checkout zone" \
  --plugin "weather" --template "tpl-main" --zone "zone-footer" \
  --tags "promo-cassa" --config '{"city":"Milan"}'

whysignage-cli playlists update --json \
  --intent "Rotate morning promo playlist items" \
  --playlist "pl-1" --tags "promo-cassa" \
  --items '[{"asset_id":"asset-1","duration_ms":10000}]'

# OAuth 2.1 PKCE token exchange & rotation
whysignage-cli oauth exchange --json --code "<code>" --client-id "<id>" --redirect-uri "<uri>" --code-verifier "<verifier>"
whysignage-cli oauth refresh --json --refresh-token-file /run/secrets/whysignage_oauth_refresh_token

# Human admin 1-click PQC kill-switch (uses WHYSIGNAGE_ADMIN_TOKEN or --admin-token-file)
export WHYSIGNAGE_URL="https://signage.example.com"
whysignage-cli agents revoke-and-rollback --json --admin-token-file /run/secrets/admin_jwt --agent-id "<agent-id>"
```

## Build & Test

```bash
go test -race -count=1 -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/whysignage-cli ./cmd/whysignage-cli
```

## Licensing

Dual-licensed under **AGPLv3** ([`LICENSE`](./LICENSE)) and the **WhySignage Commercial License** ([`COMMERCIAL-LICENSE.md`](./COMMERCIAL-LICENSE.md)).

OAuth grants and client credentials can be supplied without shell arguments:
`--code-file`, `--code-verifier-file`, `--refresh-token-file` and
`--client-secret-file`, or their `WHYSIGNAGE_OAUTH_CODE`,
`WHYSIGNAGE_OAUTH_CODE_VERIFIER`, `WHYSIGNAGE_OAUTH_REFRESH_TOKEN` and
`WHYSIGNAGE_OAUTH_CLIENT_SECRET` environment equivalents. Use owner-only regular
files (typically mode 0600 or 0400). On Windows, use credential environment
variables supplied by a secret manager because this CLI cannot verify owner-only
Windows ACLs through POSIX file modes. API redirects are not followed; configure
`--server` with the final Core base URL.
