# Security and privacy assumptions

ClearDNS is a personal project with a small attack surface, **not security-audited**.

## Trust boundaries
- Public interface: Caddy 443 + DNS query URL with high-entropy per-device bearer
  token. Requests without a valid token return 404. Rate-limited per device.
- Admin API: requires a separate random bearer token sent in `Authorization`.
  Dashboard stores it only in `sessionStorage`, not URL/cookies/localStorage.
- Private dashboard: FastAPI port 8053 binds to loopback on the VPS. Use an SSH
  tunnel and the dashboard's admin token. Caddy serves DoH and health only.
- Upstream providers: Cloudflare and Quad9 learn allowed domain lookups. DNS
  message wire format is forwarded over HTTPS; traffic content isn't decrypted.
- Files: SQLite persists hashed device secrets, rule edits, aggregate counts,
  and optional short-lived domain history. `.env` stores the plaintext admin token.
- Logs: Caddy request and request-error logs suppressed, Uvicorn access logs disabled. Infrastructure
  and host OS may still log request metadata or errors.

## Known limitations
- No independent security assessment, WAF, abuse detection beyond per-device
  rate limit, high-availability cluster or auto-rollback on server failure.
- A compromised dashboard admin token grants management control. Rotate the
  `.env` admin secret and restart the service if leaked.
- Device profile contains a live token. Revoke exposed device tokens promptly.
- An unavailable VPS can break browsing on phones where DNS fallback is disabled.
  Remove or disable the profile immediately to restore default DNS.
- The iOS 27 local declarations profile follows Apple's schema. Installation and
  Chrome routing still require a physical iPhone test.
- Domain filtering may break game reward ads or services on shared domains.
- CNAME filtering checks explicit targets, not arbitrary ad traffic over HTTPS.
- Session storage and a strong bearer token are appropriate for a personal beta,
  not a security-hardened multiuser product.

## Privacy choices
- Query history defaults to disabled. Enabling it captures individual domain
  lookup metadata; disabling history deletes the local history immediately.
- The dashboard filters out entries older than 24 hours; a scheduled process
  periodically purges them from SQLite. Deletions in SQLite WAL/backups may leave
  historical bytes in older backup/media images until cleaned/expired.
- Daily aggregates are stored up to 365 days (not an individual browsing history).
- The server has no third-party telemetry or JavaScript analytics.

## Safest operations
- Keep packages patched and monitor hosted VPS health.
- Use a private DNS hostname and working HTTPS certificate.
- Never expose `.env`, profiles, SQLite, or port 8053 publicly.
- Back up `.env` and SQLite securely to a location you control.
- Don't configure irreversible/permanent MDM controls on a personal device.
