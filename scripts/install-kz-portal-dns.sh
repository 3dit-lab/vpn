#!/usr/bin/env bash
set -euo pipefail

backup_ip=${1:?Pass the KZ-1 portal IPv4 address}
shift
source_dir=$(cd "$(dirname "$0")" && pwd)
configuration=/etc/vpn-dnsd.json
daemon=/opt/vpn-dns/vpn-dnsd.py
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

cp -p "$configuration" "$work/config.original"
cp -p "$daemon" "$work/daemon.original"
python3 "$source_dir/configure-kz-portal-dns.py" "$configuration" "$backup_ip" "$@" >"$work/config"
python3 -m py_compile "$source_dir/vpn-dnsd.py"
read -r listen zone < <(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c["listen"],c["zone"])' "$work/config")

ready() {
    for attempt in {1..5}; do
        if systemctl is-active --quiet vpn-dnsd &&
            dig @"$listen" +time=1 +tries=1 +noall +answer "$zone" SOA | grep -qw SOA; then
            return 0
        fi
        sleep 1
    done
    return 1
}

if install -m 0644 "$work/config" "$configuration" &&
    install -m 0755 "$source_dir/vpn-dnsd.py" "$daemon" &&
    systemctl restart vpn-dnsd && ready; then
    exit 0
fi

cp -p "$work/config.original" "$configuration"
cp -p "$work/daemon.original" "$daemon"
systemctl restart vpn-dnsd
exit 1
