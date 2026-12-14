#!/usr/bin/env python3
"""Advertise a self-contained DNS/routing profile on Happ subscriptions."""

import base64
import json
import re
import sys
from pathlib import Path


PROFILE = {
    "Name": "3DIT VPN",
    "GlobalProxy": True,
    "RemoteDNSType": "DoH",
    "RemoteDNSDomain": "https://cloudflare-dns.com/dns-query",
    "RemoteDNSIP": "1.1.1.1",
    "DomesticDNSType": "DoH",
    "DomesticDNSDomain": "https://dns.google/dns-query",
    "DomesticDNSIP": "8.8.8.8",
    "Geoipurl": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    "Geositeurl": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
    "UseChunkFiles": True,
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
    generated = (
        r'    route_profile = \'happ://routing/onadd/[A-Za-z0-9+/=]+\'\n'
        r'    return happ_text\("\\n"\.join\(\[\*lines\[:3\], route_profile, \*lines\[3:\]\]\)\)\n'
    )
    previous_header = (
        r'    response = happ_text\("\\n"\.join\(lines\)\)\n'
        r'    response\.headers\["routing"\] = \'happ://routing/onadd/[A-Za-z0-9+/=]+\'\n'
        r'    return response\n'
    )
    source = re.sub(generated + "|" + previous_header, lambda _: marker, source)
    if source.count(marker) != 1:
        raise ValueError("Unexpected Happ subscription handler")
    payload = base64.b64encode(json.dumps(PROFILE, separators=(",", ":")).encode()).decode()
    link = f"happ://routing/onadd/{payload}"
    replacement = (
        f'    route_profile = {link!r}\n'
        '    return happ_text("\\n".join([*lines[:3], route_profile, *lines[3:]]))\n'
    )
    updated = source.replace(marker, replacement, 1)
    compile(updated, "portal.py", "exec")
    return updated


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(source), encoding="utf-8")
