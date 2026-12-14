#!/usr/bin/env python3
"""Build a loopback WebSocket inbound using the current authorized VLESS users."""

import json
import sys
from pathlib import Path


def main():
    source = json.loads(Path(sys.argv[1]).read_text())
    reality = next(
        entry for entry in source["inbounds"]
        if entry["protocol"] == "vless" and entry["streamSettings"]["security"] == "reality"
    )
    clients = [{key: value for key, value in client.items() if key != "flow"}
               for client in reality["settings"]["clients"]]
    if not clients:
        raise ValueError("No authorized VLESS users")
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "happ-websocket", "listen": "127.0.0.1",
            "port": 18443, "protocol": "vless",
            "settings": {"decryption": "none", "clients": clients},
            "streamSettings": {"network": "ws", "wsSettings": {"path": "/happ-connect"}},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"},
                      {"tag": "block", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
        ]},
    }
    Path(sys.argv[2]).write_text(json.dumps(config) + "\n")


if __name__ == "__main__":
    main()
