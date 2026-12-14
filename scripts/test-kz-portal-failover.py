#!/usr/bin/env python3
"""Exercise the DNS failover loop with a real standby HTTPS endpoint."""

import argparse
import http.server
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from dnslib import DNSRecord, QTYPE


class Primary(http.server.BaseHTTPRequestHandler):
    healthy = True

    def do_GET(self):
        healthy = self.healthy and self.path == "/healthz"
        self.send_response(200 if healthy else 503)
        self.end_headers()
        self.wfile.write(b"OK\n" if healthy else b"Unavailable\n")

    def log_message(self, *_):
        pass


def await_answer(zone, port, expected):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            response = DNSRecord.parse(DNSRecord.question(zone).send(
                "127.0.0.1", port, timeout=1))
            if {str(rr.rdata) for rr in response.rr if rr.rtype == QTYPE.A} == {expected}:
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"DNS did not switch to {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dns_script", type=Path)
    parser.add_argument("zone")
    parser.add_argument("standby")
    parser.add_argument("certificate", type=Path)
    parser.add_argument("key", type=Path)
    args = parser.parse_args()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Primary) as primary:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.certificate, args.key)
        primary.socket = context.wrap_socket(primary.socket, server_side=True)
        worker = threading.Thread(target=primary.serve_forever, daemon=True)
        worker.start()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = {
            "zone": args.zone, "listen": "127.0.0.1", "port": port,
            "ns": [f"ns.{args.zone}"], "interval": 0.3, "fails": 2, "ttl": 1,
            "servers": [
                {"name": "primary", "ip": "127.0.0.1",
                 "port": primary.server_port, "portal_health": True},
                {"name": "kz-1", "ip": args.standby,
                 "port": 443, "portal_health": True, "backup": True},
            ],
        }
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "dns.json"
            path.write_text(json.dumps(config))
            dns = subprocess.Popen([sys.executable, str(args.dns_script), str(path)])
            try:
                for healthy, expected in ((True, "127.0.0.1"), (False, args.standby),
                                          (True, "127.0.0.1")):
                    Primary.healthy = healthy
                    await_answer(args.zone, port, expected)
                    print(f"primary healthy={healthy}: DNS returned {expected}", flush=True)
            finally:
                dns.terminate()
                dns.wait(timeout=5)
                primary.shutdown()


if __name__ == "__main__":
    main()
