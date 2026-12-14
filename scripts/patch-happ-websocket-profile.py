#!/usr/bin/env python3
"""Publish the four verified HTTPS profiles in the Happ subscription."""

import ast
import sys
from pathlib import Path
from urllib.parse import quote, urlencode


ENDPOINTS = (
    ("fi-1-vpn.3dit.ru", "fi-1-vpn.3dit.ru", "🇫🇮 Финляндия 1"),
    ("45.144.235.58", "fi-2-vpn.3dit.ru", "🇫🇮 Финляндия 2"),
    ("138.124.4.13", "ee-1-vpn.3dit.ru", "🇪🇪 Эстония"),
    ("kz-1-vpn.3dit.ru", "kz-1-vpn.3dit.ru", "🇰🇿 Авто-обход Казахстан"),
)


def patch(source):
    handler = next(node for node in ast.parse(source).body
                   if isinstance(node, ast.FunctionDef) and node.name == "happ_subscription")
    assignments = {node.targets[0].id: node for node in handler.body
                   if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    entries = assignments["lines"]
    route = assignments["route_profile"]
    response = handler.body[-1]
    metadata = [ast.get_source_segment(source, item) for item in entries.value.elts[:3]]
    if len(metadata) != 3 or not isinstance(response, ast.Return) or not entries.lineno < route.lineno < response.lineno:
        raise ValueError("Unexpected Happ subscription metadata")
    profiles = []
    for endpoint, host, title in ENDPOINTS:
        query = urlencode({
            "encryption": "none", "security": "tls", "sni": host, "type": "ws",
            "host": host, "path": "/happ-connect",
        })
        profiles.append(f'f"vless://{{credential}}@{endpoint}:443?{query}#{quote(title)}"')
    replacement = "    lines = [\n" + "".join(f"        {item},\n" for item in metadata + profiles) + "    ]\n"
    lines = source.splitlines(keepends=True)
    route_lines = lines[route.lineno - 1:route.end_lineno]
    lines[entries.lineno - 1:response.lineno - 1] = [replacement, *route_lines]
    updated = "".join(lines)
    compile(updated, "portal.py", "exec")
    return updated


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(source), encoding="utf-8")
