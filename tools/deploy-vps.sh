#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")/.."
domain=${1:?Pass the public DNS hostname}
if [[ ! $domain =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z][a-z0-9-]*$ ]]; then
    echo "Pass a public DNS hostname such as dns.yourdomain.com." >&2
    exit 1
fi

if [[ $EUID == 0 ]]; then
    docker_command=(docker)
    root_command=()
else
    docker_command=(sudo docker)
    root_command=(sudo)
fi

engine_version=$("${docker_command[@]}" version --format '{{.Server.Version}}')
if [[ ! $engine_version =~ ^([0-9]+)\. ]] || (( BASH_REMATCH[1] < 28 )); then
    echo "Install Docker Engine 28 or later for loopback-only port publishing." >&2
    exit 1
fi

if [[ ! -f .env ]]; then
    python3 tools/setup.py --domain "$domain"
fi
if ! grep -Fxq -- "DNS_DOMAIN=$domain" .env; then
    echo "The hostname differs from this installation's .env. Review the existing deployment." >&2
    exit 1
fi
if [[ ! -s secrets/admin-access-token.txt || ! -s secrets/ClearDNS-iOS27.mobileconfig || ! -s secrets/ClearDNS-iPhone.mobileconfig ]]; then
    echo "An existing installation is missing bootstrap files. Recover them before retrying." >&2
    exit 1
fi
chmod 600 .env
"${root_command[@]}" install -d -o 10001 -g 10001 -m 700 data
"${root_command[@]}" chown 10001:10001 data/cleardns.sqlite3

"${docker_command[@]}" compose config --quiet
"${docker_command[@]}" compose run --rm --no-deps caddy caddy validate --config /etc/caddy/Caddyfile
"${docker_command[@]}" compose up -d --build --wait --wait-timeout 150
"${docker_command[@]}" compose ps
