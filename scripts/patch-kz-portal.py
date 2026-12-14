#!/usr/bin/env python3
"""Stage KZ relay options on an existing Happ-enabled portal build."""
import sys
from pathlib import Path


def patch(source):
    def replace_one(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError(f"Portal layout differs at {old.splitlines()[0]!r}")
        source = source.replace(old, new, 1)

    if "KZ_RELAY_HOST = " in source:
        raise ValueError("KZ relay support is already present")
    replace_one(
        'WG_SERVERS = parse_servers(os.environ.get("PORTAL_WG_SERVERS"))\n',
        '''WG_SERVERS = parse_servers(os.environ.get("PORTAL_WG_SERVERS"))
KZ_RELAY_HOST = os.environ.get("PORTAL_KZ_RELAY_HOST", "")
KZ_RELAY = None
if re.fullmatch(r"[A-Za-z0-9.-]{1,253}", KZ_RELAY_HOST):
    KZ_RELAY = {"key": "kzrelay", "host": KZ_RELAY_HOST, "title": "Авто-обход Казахстан", "full": True}
    SERVERS.append(KZ_RELAY)
    if WG_SERVERS:
        WG_SERVERS.append(KZ_RELAY)
''',
    )
    replace_one(
        '''        WG_GATEWAYS = {s["key"]: Gateway(f"{s['host']}:{port}", key, dns) for s in WG_SERVERS}\n''',
        '''        WG_GATEWAYS = {s["key"]: Gateway(f"{s['host']}:{52822 if s['key'] == 'kzrelay' else port}",
                                         key, dns) for s in WG_SERVERS}
''',
    )
    replace_one(
        '        suffix = "-wg"\n    elif chosen:\n',
        '''        suffix = "-kzrelay-wg" if KZ_RELAY and request.args.get("srv") == "kzrelay" else "-wg"
    elif chosen is KZ_RELAY and KZ_RELAY:
        from relay_profile import tunnel_profile
        try:
            body = tunnel_profile(body, f"{KZ_RELAY_HOST}:52820")
        except ValueError:
            return Response("Не удалось собрать профиль KZ-1", status=503, mimetype="text/plain")
        body = re.sub(rb"(?m)^AllowedIPs\\s*=.*$", b"AllowedIPs = 0.0.0.0/0, ::/0", body)
        suffix = "-kzrelay"
    elif chosen:
''',
    )
    replace_one(
        '    return happ_text("\\n".join(lines))\n',
        '''    fi2 = extra.get("fi2") if isinstance(extra, dict) else None
    if KZ_RELAY and isinstance(fi2, dict) and fi2.get("host"):
        lines.append(happ_vless(credential, KZ_RELAY_HOST, KZ_RELAY["title"],
                                {**state, **fi2, "port": 9443}))
    return happ_text("\\n".join(lines))
''',
    )
    compile(source, "portal.py", "exec")
    return source


if __name__ == "__main__":
    original = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(original), encoding="utf-8")
