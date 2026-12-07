# ClearDNS Pro cloud deployment

The scripts deploy to an existing Ubuntu VPS and verify the public HTTPS endpoint from Windows. They package source files, generate fresh production credentials on the VPS, and leave the existing Windows configuration and database in place. Production starts with the standard blocklists and no query history. Re-enter any custom rules you want to carry over.

## 1. Prepare the VPS and DNS

Use an existing Ubuntu 24.04 LTS VPS if you have one. One option for a new server is the [DigitalOcean Basic 1 GiB Droplet](https://www.digitalocean.com/pricing/droplets), listed at $6/month before optional extras and any domain purchase. Use public IPv4 and add your SSH public key. On your provider's VPS console, run `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` and compare the fingerprint with the one shown on your first SSH connection. A regular SSH user with sudo works. Use an existing domain if you have one.

- In the provider firewall, allow TCP 22 from your current public IP only. Allow TCP 80 and 443 from the internet for certificate issuance and DoH. Keep TCP/UDP 53 and TCP 8053 closed publicly. The VPS needs outbound DNS and HTTPS.
- Create one DNS-only A record such as `dns.yourdomain.com` pointing to the VPS IPv4. Leave the AAAA record unset for this setup. If your DNS provider offers proxying, leave this record unproxied. Caddy uses the hostname to obtain and renew a publicly trusted certificate. [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https)
- Follow the [Docker Engine on Ubuntu instructions](https://docs.docker.com/engine/install/ubuntu/) to install current Docker Engine, Buildx and the Compose plugin from Docker's apt repository. On the VPS, run `sudo systemctl enable --now docker` and verify that `sudo docker compose version` works. The deployment checks for Engine 28 or later because earlier releases have limitations around publishing loopback-only ports. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

## 2. Deploy from Windows

In PowerShell, go to the folder containing this file. Replace the sample public IP, SSH user and DNS hostname. The script uses the existing ClearDNS Python environment by default. If needed, pass `-Python` with the path to a Python executable that has `httpx` and `dnspython` installed.

```powershell
.\Deploy-Cloud.ps1 -VpsIPv4 '203.0.113.10' -SshUser 'ubuntu' -DnsName 'dns.yourdomain.com'
```

The script checks DNS, deploys over SSH, and verifies normal TLS certificate validation. It requires the dashboard and admin API to return 404 publicly and an unknown device token to be rejected. It then checks that both DNS GET and POST return `NXDOMAIN` for `doubleclick.net` and an answer for `example.com`. Proceed to the phone only once all checks pass. The verified profile is saved under `%LOCALAPPDATA%\ClearDNS-Pro\<DNS name>`. Use `-LegacyProfile` for iOS 14–26.

To administer the VPS, keep this SSH session open in a PowerShell window. Open `http://127.0.0.1:18053` on your laptop while the tunnel is open.

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18053:127.0.0.1:8053 ubuntu@203.0.113.10
```

Copy the dashboard token directly to the Windows clipboard from a second PowerShell window. Paste it into the dashboard and then clear the clipboard. Avoid this route if your clipboard is shared or synced.

```powershell
ssh ubuntu@203.0.113.10 'cat cleardns-pro/secrets/admin-access-token.txt' | Set-Clipboard
# After pasting
Set-Clipboard -Value ''
```

If deployment fails, check the VPS with `cd ~/cleardns-pro`, `sudo docker compose ps` and `sudo docker compose logs --tail=40 caddy cleardns`. If the app is healthy and a known blocked name resolves, check that filtering is enabled and that the dashboard shows a loaded blocklist. After addressing the cause, rerun the PowerShell script to reuse the existing production credentials and data. Keep `.env`, the SQLite database, and the device profiles in private backups. Use a SQLite backup rather than copying a live database file. Preserve the Caddy volumes during updates.

## 3. Install and check on iPhone

1. Check **Settings → General → About → iOS Version**. Use `ClearDNS-iOS27.mobileconfig` on iOS 27+ or `ClearDNS-iPhone.mobileconfig` on iOS 14–26. The iOS 27 file embeds the DNS and activation declarations in Apple's locally installable profile payload. Apple documents this DNS configuration for local installation on all networks. [Apple declarations payload](https://developer.apple.com/documentation/devicemanagement/declarations) · [Apple DNS configuration](https://developer.apple.com/documentation/devicemanagement/networkdnssettings)
2. Transfer the verified file privately to your own iPhone, such as through an unshared folder in your iCloud Drive. The file grants access to your resolver, so keep it out of shared folders. Open it on the iPhone, then go to **Settings → Profile Downloaded → Install** within eight minutes. Review the profile name and settings before installing. If Settings shows a DNS selection under **General → VPN & Device Management**, select ClearDNS. [Apple's installation steps](https://support.apple.com/en-us/102400)
3. On Wi-Fi, add a temporary **Block domain** rule for a working HTTPS hostname you have not recently opened on the phone, such as `www.iana.org`. In Chrome, open that host and confirm it fails to resolve. Open a normal site such as `example.com` and confirm it loads. Refresh the dashboard and check that the iPhone's **Last query** advanced and the blocked total increased. Remove the temporary rule.
4. Turn Wi-Fi off in Settings and repeat on cellular with a different hostname, such as `www.ietf.org`, to reduce cached results. Remove that temporary rule too. If the outcome is unclear, check which DNS profile or VPN is active. Keep query history off for this test. Chrome's ability to load ordinary sites and respect the temporary deny rule is the phone-side check.
5. To restore the phone's default DNS, go to **Settings → General → VPN & Device Management**, select the ClearDNS profile, and remove it. Automatic DNS is also available if iOS presents a DNS selector. Save this removal path before relying on the resolver. The profile's DNS failover is disabled, so an offline VPS can interrupt browsing. [Apple's profile removal steps](https://support.apple.com/guide/iphone/iph6c493b19/ios)

The local tests check the generated profile and resolver code. A public HTTPS check requires a live VPS, and compatibility with your phone's installed iOS and Chrome requires steps 2–4 on the phone.
