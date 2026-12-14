#!/usr/bin/env python3
"""Publish the FI-1 HTTPS compatibility endpoint next to the REALITY entries."""

import re
import sys
from pathlib import Path
from urllib.parse import quote, urlencode


ENDPOINTS = (
    ("fi-1-vpn.3dit.ru", "fi-1-vpn.3dit.ru", "Финляндия 1"),
    ("45.144.235.58", "fi-2-vpn.3dit.ru", "Финляндия 2"),
    ("138.124.4.13", "ee-1-vpn.3dit.ru", "Эстония"),
    ("kz-1-vpn.3dit.ru", "kz-1-vpn.3dit.ru", "Казахстан"),
)


def patch(source):
    marker = '    return happ_text("\\n".join([*lines[:3], route_profile, *lines[3:]]))\n'
    if source.count(marker) != 1:
        raise ValueError("Unexpected Happ subscription handler")
    source = re.sub(
        r'(?m)^    lines\.append\(f"vless://\{credential\}@[^"\n]*path=%2Fhapp-connect#[^"\n]*"\)\n',
        "",
        source,
    )
    additions = []
    for endpoint, host, title in ENDPOINTS:
        query = urlencode({
            "encryption": "none", "security": "tls", "sni": host, "type": "ws",
            "host": host, "path": "/happ-connect",
        })
        label = quote(f"{title} · HTTPS 443")
        additions.append(f'    lines.append(f"vless://{{credential}}@{endpoint}:443?{query}#{label}")\n')
    addition = "".join(additions)
    updated = source.replace(marker, addition + marker, 1)
    compile(updated, "portal.py", "exec")
    return updated


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(source), encoding="utf-8")
