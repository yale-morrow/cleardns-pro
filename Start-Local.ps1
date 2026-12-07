
# ClearDNS Windows developer convenience script.
# Runs locally and never uploads credentials.

param([string]$Domain = 'dns.example.invalid')

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'

if (-not (Test-Path $python)) {
    Write-Host 'Creating Python virtual environment...'
    py -3 -m venv .venv
}

Write-Host 'Installing requirements...'
& $python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    throw 'Dependency installation failed.'
}

Write-Host 'Running tests...'
& $python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw 'Tests did not pass.'
}

if (-not (Test-Path (Join-Path $PSScriptRoot '.env'))) {
    if ($Domain -eq 'dns.example.invalid') {
        Write-Warning 'Local test hostname only. Configure a real domain before public deployment.'
    }

    & $python tools\setup.py --domain $Domain
    if ($LASTEXITCODE -ne 0) {
        throw 'Configuration setup failed.'
    }
}

# Ensure Python can find the ClearDNS package.
$env:PYTHONPATH = $PSScriptRoot

Write-Host ''
Write-Host 'Starting ClearDNS...'
Write-Host 'Dashboard: http://127.0.0.1:8053'
Write-Host 'Admin token: secrets\admin-access-token.txt'
Write-Host 'Press Ctrl+C to stop.'
Write-Host ''

# Start the server as a Python module.
& $python -m tools.run_local

if ($LASTEXITCODE -ne 0) {
    throw 'ClearDNS server failed to start.'
}
