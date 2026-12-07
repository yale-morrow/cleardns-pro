[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$VpsIPv4,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z_][a-z0-9_-]*$')]
    [string]$SshUser,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?\.[a-zA-Z][a-zA-Z0-9-]*$')]
    [string]$DnsName,
    [string]$Python = (Join-Path $env:USERPROFILE 'ClearDNS-Pro\.venv\Scripts\python.exe'),
    [switch]$LegacyProfile
)

$ErrorActionPreference = 'Stop'
$address = $null
if ($VpsIPv4 -notmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}$' -or
    -not [System.Net.IPAddress]::TryParse($VpsIPv4, [ref]$address) -or
    $address.ToString() -ne $VpsIPv4) {
    throw 'Enter the VPS public IPv4 address in dotted decimal notation.'
}

& $Python -B -c 'import dns.message, httpx'
if ($LASTEXITCODE) { throw 'Use -Python to point to a Python environment with the ClearDNS dependencies.' }

$DnsName = $DnsName.ToLowerInvariant()
$records = @(Resolve-DnsName -Name $DnsName -Server 1.1.1.1 -DnsOnly -Type A |
    Where-Object Type -eq 'A' | Select-Object -ExpandProperty IPAddress)
if ($records.Count -ne 1 -or $records[0] -ne $VpsIPv4) {
    throw 'Set a single DNS-only A record pointing to the VPS IPv4 address and wait for it to resolve.'
}
$ipv6 = @(Resolve-DnsName -Name $DnsName -Server 1.1.1.1 -DnsOnly -Type AAAA -ErrorAction SilentlyContinue |
    Where-Object Type -eq 'AAAA')
if ($ipv6.Count) { throw 'Remove the AAAA record for this IPv4 setup before deploying.' }

$target = "$SshUser@$VpsIPv4"
$archiveName = 'cleardns-source-' + [Guid]::NewGuid().ToString('N') + '.tar.gz'
$archive = Join-Path ([System.IO.Path]::GetTempPath()) $archiveName
$files = @(
    'Caddyfile', 'compose.yaml', 'Dockerfile', '.dockerignore', 'requirements.txt',
    'cleardns/__init__.py', 'cleardns/app.py', 'cleardns/profiles.py', 'cleardns/rules.py',
    'cleardns/storage.py', 'cleardns/static/app.css', 'cleardns/static/app.js',
    'cleardns/static/index.html', 'tools/setup.py', 'tools/backup.py', 'tools/deploy-vps.sh'
)

try {
    & tar.exe -czf $archive -C $PSScriptRoot @files
    if ($LASTEXITCODE) { throw 'Could not package the source files.' }
    & ssh.exe $target 'umask 077; mkdir -p cleardns-pro'
    if ($LASTEXITCODE) { throw 'Could not prepare the VPS directory over SSH.' }
    & scp.exe $archive "${target}:cleardns-pro/$archiveName"
    if ($LASTEXITCODE) { throw 'Could not transfer the source files.' }
    $deploy = "umask 077; cd cleardns-pro && tar -xzf $archiveName && rm -f -- $archiveName && bash tools/deploy-vps.sh $DnsName"
    & ssh.exe -t $target $deploy
    if ($LASTEXITCODE) { throw 'VPS setup failed. Check the output above before retrying.' }
} finally {
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
}

$ready = $false
for ($attempt = 0; $attempt -lt 24; $attempt++) {
    & curl.exe --noproxy '*' --silent --fail --max-time 5 -o NUL "https://$DnsName/healthz"
    if ($LASTEXITCODE -eq 0) {
        $ready = $true
        break
    }
    Start-Sleep -Seconds 5
}
if (-not $ready) { throw 'Public HTTPS is still unavailable. Check DNS, the cloud firewall and Caddy logs.' }

$profileName = 'ClearDNS-iOS27.mobileconfig'
if ($LegacyProfile) { $profileName = 'ClearDNS-iPhone.mobileconfig' }
$profileFolder = Join-Path $env:LOCALAPPDATA "ClearDNS-Pro\$DnsName"
[void](New-Item -ItemType Directory -Path $profileFolder -Force)
$profile = Join-Path $profileFolder $profileName
& scp.exe "${target}:cleardns-pro/secrets/$profileName" $profile
if ($LASTEXITCODE) { throw 'Could not retrieve the private iPhone profile over SSH.' }

& $Python -B (Join-Path $PSScriptRoot 'tools/check.py') --profile $profile --verify-deployment
if ($LASTEXITCODE) { throw 'Public DoH verification failed. Resolve the issue before installing the profile.' }
Write-Host "Public HTTPS and DoH passed. Your private profile is saved at $profile"
Write-Host "Dashboard tunnel: ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18053:127.0.0.1:8053 $target"
