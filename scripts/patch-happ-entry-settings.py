#!/usr/bin/env python3
"""Use the advertised FI-1 endpoint's REALITY settings on every portal replica."""

import re
import sys
from pathlib import Path


def patch(source):
    marker = "def happ_vless(credential, host, title, state):\n"
    if "def happ_primary_settings(" in source:
        return source
    call = r'(happ_vless\(credential, HAPP_HOST, "[^"\n]*", )state\)'
    source, count = re.subn(call, r'\g<1>happ_primary_settings(state))', source)
    if source.count(marker) != 1 or count != 2:
        raise ValueError("Unexpected Happ portal layout")
    helper = '''def happ_primary_settings(state):
    try:
        primary = json.loads(HAPP_NODES.read_text())["fi1"]
        if not isinstance(primary, dict):
            raise TypeError("Invalid FI-1 entry")
        return {**state, **primary}
    except (OSError, ValueError, TypeError, KeyError):
        return state


'''
    source = source.replace(marker, helper + marker, 1)
    compile(source, "portal.py", "exec")
    return source


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    Path(sys.argv[2]).write_text(patch(source), encoding="utf-8")
