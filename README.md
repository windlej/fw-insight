# fw-insight

Firewall configuration analysis. Upload a Palo Alto, FortiGate or Cisco ASA config and get
a normalized view of its rules, a health score, and findings such as overly permissive rules,
services exposed to the internet, and rules that can never match.

Runs fully locally: no external API calls, data stays in a local SQLite file.

## Quick start (Docker)

```bash
docker compose up --build
# open http://localhost:8080
```

The port is bound to `127.0.0.1` by default. Firewall configs are sensitive: before exposing
it on a network, set `FW_INSIGHT_AUTH_USER` / `FW_INSIGHT_AUTH_PASSWORD` in
`docker-compose.yml`.

## Local development

Requires Python 3.12+ and Node 22+.

```bash
make install   # .venv + Python and web dependencies
make seed      # load the sample configs (optional)
make run       # API on :8000 (auto-reload) + UI on http://localhost:5173
make check     # lint, type check, tests, web build (what CI runs)
```

`make serve` builds the UI and runs the single production-style server on `:8080`.

**PDF export** uses WeasyPrint, which needs the Pango libraries. The Docker image includes
them. Locally: `brew install pango` (macOS; the Makefile sets `DYLD_FALLBACK_LIBRARY_PATH`
for you) or `apt install libpango-1.0-0 libpangoft2-1.0-0` (Debian/Ubuntu). Everything else
works without it, and the app says so clearly if it's missing.

## CLI

The vendor is auto-detected; pass `--vendor` only if detection fails.

```bash
fw-insight analyze config.xml                      # summary in the terminal
fw-insight analyze config.xml --exit-on-severity high   # CI gate: exit 1 on high+
fw-insight report config.conf --format pdf -o report.pdf
fw-insight diff old.conf new.conf
fw-insight export config.conf -o model.json        # vendor-neutral JSON
fw-insight serve --port 8080
```

See [docs/cli-reference.md](docs/cli-reference.md).

## Checks

| ID | Severity | What it finds |
|----|----------|---------------|
| FW-001 | high | Allow rule from any source to any destination on any service |
| FW-002 | high | Allow rule from any source (internet) to an internal address |
| FW-003 | medium | Source or destination of /8 or larger |
| FW-004 | medium | Allow rule without session-end logging |
| FW-005 | low | Rule that can never match: an earlier rule with the same action covers it |
| FW-006 | low | Exact duplicate of an earlier rule |
| FW-007 | medium | Rule that can never take effect: an earlier rule with a *different* action covers it |

Shadowing and duplicates are computed exactly over addresses (IPv4/IPv6, ranges, unions of
objects), ports, protocols, zones, users, applications and schedules, within each rulebase
(an ASA ACL, a PAN-OS vsys). Values that can't be evaluated numerically, like FQDNs, are
handled conservatively: the checks only report coverage they can prove.

**Health score** (0–100) is weighted findings per rule, capped by the worst finding:
any critical caps it below 40, any high below 70, any medium below 90.

## Supported vendors

| Vendor | Input | Status |
|--------|-------|--------|
| Palo Alto PAN-OS | XML export | Supported (zones, App-ID, users, vsys) |
| FortiGate | CLI config backup | Supported (zones and interfaces) |
| Cisco ASA / Firepower (ASA mode) | `show running-config` | Supported (per-interface ACLs, remarks, inactive, time-range) |
| UniFi | controller / gateway | Planned |

Adding a vendor: [docs/adding-a-vendor.md](docs/adding-a-vendor.md). Adding a check:
[docs/adding-a-check.md](docs/adding-a-check.md). Data model: [docs/schema.md](docs/schema.md).

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `STORAGE_PATH` | `data/fw-insight.db` | SQLite database file |
| `MAX_RULES` | `5000` | Reject configs with more security rules |
| `MAX_UPLOAD_MB` | `50` | Reject larger uploads |
| `FW_INSIGHT_AUTH_USER` / `FW_INSIGHT_AUTH_PASSWORD` | unset | Require HTTP Basic auth (everything except `/health`) |
| `FW_INSIGHT_CORS_ORIGINS` | unset | Comma-separated origins allowed cross-origin |
| `FW_INSIGHT_STATIC_DIR` | `./static`, then `./web/dist` | Built web UI to serve |

## Architecture

```
Web UI (React) / CLI
        │
   FastAPI server ── SQLite
        │
  parsers/<vendor>  →  canonical model (core/models.py)  →  analysis checks
  parse + normalize                                         (core/analysis)
```

Performance: a 5,000-rule config uploads and analyzes in about a second.

## License

Apache 2.0
