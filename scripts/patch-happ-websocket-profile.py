#!/usr/bin/env python3
"""Publish the FI-1 HTTPS compatibility endpoint next to the REALITY entries."""

import sys
from pathlib import Path
from urllib.parse import quote, urlencode


def patch(source):
    marker = '    return happ_text("\\n".join([*lines[:3], route_profile, *lines[3:]]))\n'
    if source.count(marker) != 1 or "/happ-connect" in source:
        raise ValueError("Unexpected Happ subscription handler")
    host = "fi-1-vpn.3dit.ru"
    query = urlencode({
        "encryption": "none", "security": "tls", "sni": host, "type": "ws",
        "host": host, "path": "/happ-connect",
    })
    title = quote("Финляндия 1 · HTTPS 443")
    addition = f'    lines.append(f"vless://{{credential}}@{host}:443?{query}#{title}")\n'
    updated = source.replace(marker, addition + marker, 1)
    compile(updated, "portal.py", "exec")
    return updated


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(source), encoding="utf-8")
