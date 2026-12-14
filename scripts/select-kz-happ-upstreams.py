#!/usr/bin/env python3
"""Rank private KZ routes by HTTPS transfer speed and WebSocket availability."""

import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


LINKS = (
    ("10.77.241.2", "fi-2"), ("10.77.242.2", "fi-2"),
    ("10.77.242.4", "fi-2"), ("10.77.242.6", "ee-1"),
    ("10.77.242.8", "ee-1"), ("10.77.242.10", "fi-1"),
)
ZONE = "vpn.3dit.ru"
INCLUDE = Path("/etc/nginx/conf.d/happ-kz-upstream.conf")
STATE = Path("/var/lib/happ-kz-paths/state.json")
SAMPLE_INTERVAL = 300


def curl(address, path, *args):
    return subprocess.run(
        ["curl", "--noproxy", "*", "--silent", "--http1.1", "--max-time", "3",
         "--resolve", f"{ZONE}:443:{address}", *args, f"https://{ZONE}{path}"],
        capture_output=True, text=True, timeout=5,
    )


def measure(link, previous, now):
    address, exit_node = link
    response = curl(address, "/happ-connect", "-D", "-", "-o", "/dev/null",
                    "-H", "Connection: Upgrade", "-H", "Upgrade: websocket",
                    "-H", "Sec-WebSocket-Version: 13",
                    "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")
    healthy = response.stdout.startswith("HTTP/1.1 101 ")
    result = {"exit": exit_node, "healthy": healthy,
              "rate": previous.get("rate", 0), "sampled": previous.get("sampled", 0)}
    if healthy and now - result["sampled"] >= SAMPLE_INTERVAL:
        sample = curl(address, "/happ-link-probe", "-o", "/dev/null",
                      "-w", "%{http_code} %{size_download} %{time_starttransfer} %{time_total}")
        if sample.returncode == 0:
            status, size, first, total = sample.stdout.split()
            if status == "200" and int(size) == 262144:
                speed = int(size) / max(float(total) - float(first), 0.001)
                result.update(rate=round(0.7 * result["rate"] + 0.3 * speed)
                              if result["rate"] else round(speed), sampled=now)
    return address, result


def rank(results, current):
    healthy = sorted(
        (address for address, item in results.items() if item["healthy"]),
        key=lambda address: (-results[address]["rate"], address),
    )
    if not healthy:
        return []
    best = healthy[0]
    chosen = next((address for address in healthy if address in current
                   and results[address]["rate"] >= 0.8 * results[best]["rate"]), best)
    primary = [address for address in healthy
               if results[address]["exit"] == results[chosen]["exit"]
               and results[address]["rate"] >= 0.8 * results[chosen]["rate"]]
    return primary


def render(results, primary):
    peers = []
    for address, _ in LINKS:
        if address in primary:
            suffix = ""
        elif results[address]["healthy"]:
            suffix = " backup"
        else:
            suffix = " down"
        peers.append(f"    server {address}:443 max_fails=1 fail_timeout=10s{suffix};")
    return "upstream happ_kz_paths {\n    least_conn;\n" + "\n".join(peers) + "\n}\n"


def replace(path, contents):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            os.fchmod(out.fileno(), 0o644)
            out.write(contents)
            out.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    previous = json.loads(STATE.read_text()) if STATE.exists() else {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(LINKS)) as pool:
        results = dict(pool.map(lambda link: measure(
            link, previous.get("links", {}).get(link[0], {}), int(time.time())), LINKS))
    primary = rank(results, previous.get("primary", []))
    if not primary:
        print("No healthy WebSocket route; keeping the last upstream configuration")
        return
    new = render(results, primary)
    old = INCLUDE.read_text() if INCLUDE.exists() else None
    if new != old:
        replace(INCLUDE, new)
        try:
            subprocess.run(["nginx", "-t"], check=True)
            subprocess.run(["systemctl", "reload", "nginx"], check=True)
        except subprocess.CalledProcessError:
            if old is None:
                INCLUDE.unlink()
            else:
                replace(INCLUDE, old)
            raise
    STATE.parent.mkdir(parents=True, exist_ok=True)
    replace(STATE, json.dumps({"primary": primary, "links": results}, indent=2) + "\n")
    print("Selected:", ", ".join(primary))


if __name__ == "__main__":
    main()
