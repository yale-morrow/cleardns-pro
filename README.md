# ClearDNS Pro

**Personal DNS-over-HTTPS ad blocker for iPhone, Chrome, and other compatible apps.**

A complete, self-hostable *beta* application written in Python (FastAPI + dnspython), a
single-page dashboard (vanilla JS/CSS), SQLite for configuration and aggregate metrics,
Docker Compose/Caddy for public TLS, and per-device private DNS URLs.

**Status (Nov 10, 2026):** The deployment scripts and both profile formats have been prepared. Public VPS hosting and actual iPhone Chrome routing still require live verification. This is not an audited
consumer VPN, and it isn't a replacement for a browser content blocker. Treat
production deployment as a beta and keep a rollback path.

## Where it helps and where it doesn't

| Experience | What DNS blocking can accomplish |
| --- | --- |
| Reading articles in **Chrome on iPhone** | Blocks many known third-party ad/tracking domains; some ad placeholders remain. |
| Some free mobile games | Often blocks ad SDK lookups, but may affect rewards / login. |
| Tracking infrastructure | Many known domain-level trackers blocked. |
| TikTok, Instagram, YouTube apps | Little or no control over first-party injected ads. |
| Cookie banners, overlays, page CSS, pop-up HTML | Can't reliably remove them; requires browser/page-level filtering. |

Other apps or VPNs can use their own resolvers, so not every app uses your chosen DNS.
Your upstream DNS provider sees allowed lookups; the VPS sees the requested domain
names and must be trusted. DNS is **not** the same as encrypting all web traffic.

## Implemented features

- RFC 8484 DNS-over-HTTPS GET + POST using real DNS wire messages.
- Encrypted forwarding to Cloudflare, with Quad9 as fallback after upstream errors.
- StevenBlack base hosts and HaGeZi Light domain-only lists (balanced baseline).
- Atomic blocklist refresh every 12 hours, last-good cached list on download failure.
- Suffix-matched blocking, user allow/deny rules, CNAME-target filtering.
- Authenticated admin API, responsive dashboard, pause/resume protection.
- Per-device randomly generated tokens, hashed in SQLite, with revocation.
- Global 1,200 lookups/minute rate limit per device (adjust for busy devices).
- Private daily aggregate counts, client usage, 14-day activity visualization.
- Optional query history, disabled by default and erased when switched off.
- Local + cloud Docker setup, TLS auto-cert with Caddy, no access logs.
- Removable iOS 14–26 and iOS 27+ configuration profiles.
- Backup utility, DNS probe, automated tests, CI configuration.

## 1. Quick start in Windows PowerShell

Requirements: Python 3.12+; optionally VS Code, Node.js (for Codex), and Docker Desktop.
Python uses the normal Windows virtual environment, no Mac/Xcode needed for this server.

```powershell
# Extract the ZIP, then open PowerShell in its ClearDNS-Pro folder.
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
```

Or run `.\Start-Local.ps1` to install
dependencies, run tests, generate a local-only placeholder configuration, and
launch the dashboard. With a real hostname already set up, run
`.\Start-Local.ps1 -Domain dns.yourdomain.com` instead. The shortcut does
not deploy anything or purchase services.

For local-only testing the script uses `dns.example.invalid` by default.
The cloud deployment script creates fresh credentials and profiles with the
public hostname on the VPS. Install the production profile after public HTTPS
and DoH have passed verification.

```powershell
.\.venv\Scripts\python.exe tools\setup.py --domain dns.yourdomain.com
.\.venv\Scripts\python.exe tools\run_local.py
```

`setup.py` creates these **private** files and the SQLite database:

- `.env` contains your admin token and hostname.
- `secrets/admin-access-token.txt` contains the dashboard login key.
- `secrets/ClearDNS-iPhone.mobileconfig` is the classic profile for iOS 14–26.
- `secrets/ClearDNS-iOS27.mobileconfig` uses Apple's locally installable declarations payload.
- `secrets/ClearDNS-iOS27-declaration.json` is for supported device-management workflows only.

All are gitignored. **Never share or upload these secrets to public repositories.**

While the local server runs, open `http://127.0.0.1:8053` on the laptop.
Paste the token from `secrets/admin-access-token.txt` into the dashboard.
You can test blocked domains via the dashboard or run:

```powershell
.\.venv\Scripts\python.exe tools\check.py --profile .\secrets\ClearDNS-iPhone.mobileconfig --local --domain doubleclick.net
```

Expected: `NXDOMAIN` for a blocked domain; `NOERROR` for an ordinary domain.
If the upstream is offline, the latter may return `SERVFAIL`; check network access.

**Do not install the profile on your iPhone until public HTTPS is live.**
The laptop-only server is not usable from cellular or outside your home network.

## 2. Cloud deployment so it runs when your laptop is off

Follow [DEPLOYMENT.md](DEPLOYMENT.md) to prepare an Ubuntu VPS and run
`Deploy-Cloud.ps1` from Windows. The script deploys source over SSH, creates
production credentials on the VPS, and checks public HTTPS and DoH.
Use an SSH tunnel to access the private dashboard on port 18053 on your laptop.

## 3. Connecting an iPhone with Chrome

Use the profile for your installed iOS version after the public HTTPS and
DoH checks pass. On iOS 27+, the `ClearDNS-iOS27.mobileconfig` profile embeds
the DNS declaration and activation for local installation. On iOS 14–26,
use `ClearDNS-iPhone.mobileconfig`. Follow the Wi-Fi and cellular tests
and removal steps in [DEPLOYMENT.md](DEPLOYMENT.md#3-install-and-check-on-iphone).

## 4. Dashboard usage

- **Block domain**: add a full advertising hostname, e.g. `ads.example.com`.
- **Allow domain**: override public and personal rules for that domain and subdomains.
- **Domain lookup**: test which rule would apply *without* triggering a DNS query.
- **Pause filtering**: allow every lookup while continuing private DNS forwarding.
- **Query history**: off by default; turning it on stores domain + action + device
  for up to 24 hours. Turning it off immediately erases existing history.
- **New device**: generates a separate private DNS profile. The token is shown
  only once; save it or create a replacement token if lost.
- **Revoke**: invalidates an individual device's DNS URL immediately.

Don't block `example.com` if your problem is an ad on `example.com`: that stops
the *entire site*. DNS can only stop known domains, not alter a webpage's DOM.

## 5. Codex in PowerShell

Codex is an AI code agent you launch *inside* PowerShell. Use it to continue
local development, run tests, and debug live deployment. It isn't required to
run ClearDNS. On Windows with Node installed:

```powershell
npm install -g @openai/codex
cd C:\path\to\ClearDNS-Pro
codex
```

Or see the official native Windows installer: https://github.com/openai/codex .
The usage limit of ChatGPT Work doesn't guarantee unlimited separate Codex use.
Read `AGENTS.md` for a security-aware Codex handoff prompt.

## 6. Troubleshooting

| Symptom | Checks |
| --- | --- |
| Dashboard won't load on VPS | Domain DNS record, inbound 80/443, Caddy logs/certificate. |
| `Unauthorized` in dashboard | Use admin token from `.env`, not the device URL token. |
| Phone loses internet | Remove/disable DNS profile immediately; check resolver HTTPS and upstream access. |
| No ads blocked, count `0` | First blocklist download may have failed; run manual refresh. |
| Chrome looks unchanged | Ads may be first-party; test `doubleclick.net` and check query counts first. |
| Game login breaks | Pause protection, then add an allowlist rule for the affected domain. |
| No DNS requests counted | Check the active DNS profile, any VPN, and whether Chrome reaches the resolver. |
| Docker permission denied SQLite | `sudo chown -R 10001:10001 data`. |
| Caddy 502 | `docker compose logs cleardns`, check app startup or missing admin token. |
| `Too many requests` | Per-device rate limit; inspect whether the secret leaked or traffic is unusually high. |

## 7. Design constraints and next enhancements

This version intentionally **does not** implement a packet-filtering VPN, HTML
rewriting, Chrome extension (not available on iOS), certificate MITM, browser
fingerprinting, or app-specific ad evasion. Such strategies bring significant
platform, trust, or reliability issues and cannot promise TikTok/Instagram ads
will disappear. It also lacks a multi-region failover deployment, an
enterprise-grade audit, caching or advanced per-device policy groups.

Useful next milestones: real iOS 27 onboarding validation; server response
cache with correct TTL revalidation; signed backups; local network DNS failover;
mobile PWA install; and lightweight VPS health checks. **Try real Chrome
browsing tests before spending effort on a native iOS app.**

## Privacy and safety

Daily totals are retained for up to one year for local analytics. Device name,
token hash, and last-used time persist until revoked. Optional per-domain
history is retained for at most 24 hours in dashboard queries and periodically
pruned. HTTPS encrypts DNS between your phone and your VPS, then the VPS forwards
allowed requests to upstream DoH providers over HTTPS. The DNS service and
upstream may still see domain lookups. Your browsing content isn't decrypted.

**This repository is an educational, self-hosted beta, not a production-certified
privacy service.** See `SECURITY.md` and `AGENTS.md` before using in public.
