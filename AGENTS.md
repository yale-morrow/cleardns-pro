# Codex handoff: ClearDNS Pro

## Objective
Build and maintain a personal, private DNS-over-HTTPS ad blocker optimized for an
individual's iPhone Chrome browsing. Continue development from this repository.

## Current status
- App: FastAPI + dnspython DoH GET/POST, hashed device tokens, SQLite stats,
  dashboard in `cleardns/static`, Caddy Docker deploy, blocklists, iOS profiles.
- Run `python -m pytest -q` before and after edits. 22 tests passed during deployment preparation.
- Public VPS deployment and real-device iPhone compatibility are untested.
- Use `DEPLOYMENT.md` and `Deploy-Cloud.ps1` for VPS setup and verification.
- iOS 27+ uses the local declarations `.mobileconfig`. The raw declaration JSON is for management workflows.

## Protect secrets
- Never print, commit, summarize or expose `.env`, `secrets/*`, `data/*`.
- Never insert admin token or device secret into GitHub issues, PRs, chat output,
  logging, public URLs, screenshots, or pasted diagnostic commands.
- Don't disable TLS, client authentication, HTTPS validation, rate limits,
  access log privacy, or turn on query history without explicit instruction.
- DNS queries may expose personal browsing metadata. Store only aggregate counts
  by default. Consult user before changing privacy retention or external sharing.
- Never run `docker compose down -v` on a real installation: it deletes TLS data.
- Never deploy, purchase a domain/VPS, alter public DNS, or install a profile
  without the user's explicit action/consent.

## Development priorities
1. Verify full DoH handling with realistic DNS GET/POST on the VPS.
2. Verify the local declarations profile installs and takes effect on the actual iPhone.
3. Compare Chrome browsing on Wi-Fi and cellular with protection toggled.
4. Add optional, safe resolver caching with real DNS TTL handling.
5. Harden service: metrics, backups, HTTPS checks, tests for offline recovery.

## Expected commands
```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tools\setup.py --domain dns.YOUR_REAL_DOMAIN.com
.\.venv\Scripts\python.exe tools\run_local.py
```

## Important technical notes
- The server has two independent auth planes: `Authorization: Bearer ADMIN_TOKEN`
  for `/api/*` and a random device token in `/dns-query/{token}`. Never mix them.
- Device hashes are stored in SQLite; device token revealed only on creation.
- `DNS_DOMAIN` config must resolve publicly for Caddy automatic HTTPS to work.
- Docker app runs as UID 10001; `data` must be owned by that UID on Linux host.
- `Caddyfile` limits public routes to DoH and health and suppresses request logs.
- The VPS dashboard is loopback-only. Connect via SSH tunnel.
- A broken phone DNS setup can interrupt internet access: preserve removal steps.
- Keep the response honest about app-level limitations, especially YouTube,
  Instagram and TikTok ads, and Chrome's lack of iOS extension support.
