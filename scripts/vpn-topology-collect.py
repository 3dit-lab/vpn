#!/usr/bin/env python3
"""Collect only infrastructure WireGuard links and distribute the admin snapshot."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import re
import subprocess
import time

NODES = {"KZ-1": "5.180.40.128", "FI-1": "222.167.212.56",
         "FI-2": "91.211.114.164", "EE-1": "138.124.4.13"}
CLUSTER = {f"10.77.240.{n}": node for n, node in enumerate(("FI-1", "FI-2", "EE-1", "KZ-1"), 1)}
RELAYS = {"kz-fi2": ("FI-2", "fi2-kz"), "kz-fi2-main": ("FI-2", "kz-fi2-main"),
          "kz-fi2-alt": ("FI-2", "kz-fi2-alt"), "kz-fi1-main": ("FI-1", "kz-fi1-main"),
          "kz-ee1-main": ("EE-1", "kz-ee1-main"), "kz-ee1-alt": ("EE-1", "kz-ee1-alt")}
PEER_FIELDS = ("endpoints", "allowed-ips", "latest-handshakes")
REMOTE_DIR = "/var/lib/vpn-topology"
SSH = ["ssh", "-T", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
       "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/root/.ssh/known_hosts.vpn-admin",
       "-o", "IdentitiesOnly=yes", "-i", "/root/.ssh/vpn-admin"]


def run(argv, timeout=8, payload=None):
    return subprocess.run(argv, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=True).stdout


def read_wg(iface, field):
    return dict(line.split(None, 1) for line in run(["wg", "show", iface, field]).decode().splitlines()
                if len(line.split(None, 1)) == 2)


def peer_links(node, iface):
    try:
        endpoints, allowed, handshakes = (read_wg(iface, field) for field in PEER_FIELDS)
    except (OSError, subprocess.SubprocessError):
        return []
    links = []
    for key, networks in allowed.items():
        ips = networks.replace(",", " ").split()
        if iface == "vpn-cluster":
            candidates = [(cidr.split("/")[0], CLUSTER.get(cidr.split("/")[0])) for cidr in ips]
            mapped = next(((ip, target) for ip, target in candidates if target and target != node), None)
            if not mapped:
                continue
            ip, peer = mapped
            link_id = "cluster:" + ":".join(sorted((node, peer)))
        else:
            name, peer = next(
                ((name, target if node == "KZ-1" else "KZ-1")
                 for name, (target, remote_if) in RELAYS.items()
                 if (node == "KZ-1" and name == iface) or (node == target and remote_if == iface)),
                (None, None),
            )
            if not peer or len(ips) != 1 or not ips[0].endswith("/32"):
                continue
            ip = ips[0].split("/")[0]
            link_id = "relay:" + name
        links.append({"id": link_id, "peer": peer, "iface": iface, "tunnel": ip,
                      "endpoint": endpoints.get(key, "(none)"),
                      "handshake": int(handshakes.get(key, "0"))})
    return links


def probe(link):
    try:
        output = run(["ping", "-nq", "-c", "2", "-i", "0.3", "-W", "2", "-I",
                      link["iface"], link["tunnel"]], timeout=6).decode()
        average = re.search(r"= [\d.]+/([\d.]+)/", output)
        link["rtt_ms"] = round(float(average.group(1)), 1) if average else None
        link["reachable"] = True
    except (OSError, subprocess.SubprocessError):
        link["reachable"] = False
    return link


def local(node):
    addresses = json.loads(run(["ip", "-j", "-4", "address", "show", "scope", "global"]))
    public = sorted({entry["local"] for interface in addresses for entry in interface["addr_info"]
                     if entry.get("local") and ipaddress.ip_address(entry["local"]).is_global})
    interfaces = run(["wg", "show", "interfaces"]).decode().split()
    relevant = {"vpn-cluster"} | {local_if if node == "KZ-1" else remote_if
                                  for local_if, (target, remote_if) in RELAYS.items()
                                  if node in {"KZ-1", target}}
    links = [link for iface in interfaces if iface in relevant for link in peer_links(node, iface)]
    with ThreadPoolExecutor(max_workers=12) as pool:
        return {"name": node, "addresses": public, "observed": int(time.time()),
                "links": list(pool.map(probe, links))}


def collect(node, source):
    try:
        if node == "KZ-1":
            return local(node)
        output = run(SSH + [f"root@{NODES[node]}", "python3", "-", "--local", node], 25, source)
        prefix = b"VPN_TOPOLOGY="
        line = next(line for line in output.splitlines() if line.startswith(prefix))
        return json.loads(line[len(prefix):])
    except (OSError, subprocess.SubprocessError, ValueError, StopIteration):
        return {"name": node, "addresses": [], "observed": 0, "links": []}


def distribute(node, snapshot):
    command = (f"set -e; install -d -m 0755 {REMOTE_DIR}; "
               f"p=$(mktemp {REMOTE_DIR}/.snapshot.XXXXXX); "
               'trap \'rm -f "$p"\' EXIT; cat > "$p"; chmod 0644 "$p"; '
               f'mv "$p" {REMOTE_DIR}/snapshot.json')
    target = ["sh", "-c"] if node == "KZ-1" else SSH + [f"root@{NODES[node]}"]
    run(target + [command], 15, snapshot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", choices=NODES)
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    if args.local:
        print("VPN_TOPOLOGY=" + json.dumps(local(args.local)))
        return
    from pathlib import Path
    source = Path(__file__).read_bytes()
    with ThreadPoolExecutor(max_workers=4) as pool:
        nodes = list(pool.map(lambda node: collect(node, source), NODES))
    snapshot = json.dumps({"time": int(time.time()), "nodes": nodes}).encode()
    if args.publish:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda node: distribute(node, snapshot), NODES))
    print(f"VPN topology: {sum(bool(node['observed']) for node in nodes)}/{len(nodes)} nodes observed")
    if not args.publish:
        print(snapshot.decode())


if __name__ == "__main__":
    main()
