#!/usr/bin/env python3
"""Attach the topology component to an existing superadmin portal build."""
from pathlib import Path
import sys


def patch(source):
    edits = (
        ('app.jinja_loader = DictLoader(TEMPLATES)', 'import vpn_topology\nTEMPLATES["vpn_topology.html"] = vpn_topology.TEMPLATE\napp.jinja_loader = DictLoader(TEMPLATES)'),
        ('  <a href="#organizations">Организации</a>', '  <a href="#vpn-topology">Карта узлов VPN</a>\n  <a href="#organizations">Организации</a>'),
        ('<section id="organizations" class="card" aria-labelledby="org-heading">', '{% include "vpn_topology.html" %}\n\n<section id="organizations" class="card" aria-labelledby="org-heading">'),
        ('return page("super.html", orgs=orgs,', 'return page("super.html", topology=vpn_topology.overview(), orgs=orgs,'),
    )
    if 'TEMPLATES["vpn_topology.html"]' in source:
        raise ValueError("Topology already installed")
    for old, new in edits:
        if source.count(old) != 1:
            raise ValueError(f"Unexpected portal layout: {old}")
        source = source.replace(old, new, 1)
    compile(source, "portal.py", "exec")
    return source


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(patch(Path(sys.argv[1]).read_text()), encoding="utf-8")
