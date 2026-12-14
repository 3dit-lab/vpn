#!/usr/bin/env python3
"""Render DNS configuration with KZ-1 as a portal-only standby."""

import argparse
import ipaddress
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("--nameserver", action="append", default=[])
    parser.add_argument("--wireguard-from", type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    config["servers"] = [
        {**entry, "portal_health": True}
        for entry in config["servers"]
        if entry["name"] != "kz-1" and entry["ip"] != str(args.address)
    ]
    if not any(not entry.get("backup") for entry in config["servers"]):
        parser.error("at least one primary portal endpoint is required")
    config["servers"].append({
        "name": "kz-1", "ip": str(args.address), "port": 443,
        "portal_health": True, "backup": True,
    })
    if args.nameserver:
        config["ns"] = list(dict.fromkeys(args.nameserver))
    if args.wireguard_from and not config.get("wireguard_servers"):
        config["wireguard_servers"] = json.loads(
            args.wireguard_from.read_text())["wireguard_servers"]
    print(json.dumps(config, indent=2))


if __name__ == "__main__":
    main()
