#!/usr/bin/env python3
"""Advertise a self-contained DNS/routing profile on Happ subscriptions."""

import base64
import json
import sys
from pathlib import Path


PROFILE = {
    "Name": "3DIT VPN",
    "GlobalProxy": True,
    "RemoteDNSType": "DoH",
    "RemoteDNSDomain": "https://cloudflare-dns.com/dns-query",
    "RemoteDNSIP": "1.1.1.1",
    "Geoipurl": "",
    "Geositeurl": "",
    "DnsHosts": {"cloudflare-dns.com": "1.1.1.1"},
    "DirectSites": [],
    "DirectIp": [],
    "ProxySites": [],
    "ProxyIp": [],
    "BlockSites": [],
    "BlockIp": [],
    "DomainStrategy": "AsIs",
    "FakeDNS": False,
}


def patch(source):
    marker = '    return happ_text("\\n".join(lines))\n'
    if "happ://routing/onadd/" in source:
        raise ValueError("A Happ routing profile is already published")
    if source.count(marker) != 1:
        raise ValueError("Unexpected Happ subscription handler")
    payload = base64.b64encode(json.dumps(PROFILE, separators=(",", ":")).encode()).decode()
    link = f"happ://routing/onadd/{payload}"
    replacement = (
        '    response = happ_text("\\n".join(lines))\n'
        f'    response.headers["routing"] = {link!r}\n'
        '    return response\n'
    )
    updated = source.replace(marker, replacement, 1)
    compile(updated, "portal.py", "exec")
    return updated


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(source), encoding="utf-8")
