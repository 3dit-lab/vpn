"""Render a relay endpoint from a profile for the same, verified exit server."""

import re
from urllib.parse import quote, urlsplit, urlunsplit


def tunnel_profile(config, endpoint):
    """Replace the transport endpoint while preserving all peer and client parameters."""
    body, replacements = re.subn(
        rb"(?m)^(Endpoint[ \t]*=[ \t]*)[^\s]+",
        lambda match: match.group(1) + endpoint.encode("ascii"),
        config,
    )
    if replacements != 1:
        raise ValueError("Expected one VPN endpoint in the exit profile")
    return body


def happ_profile(link, endpoint, title):
    """Keep the original REALITY parameters and credential."""
    parts = urlsplit(link.strip())
    if parts.scheme != "vless" or not parts.username or not parts.hostname or parts.password:
        raise ValueError("Expected a VLESS exit profile")
    return urlunsplit((parts.scheme, f"{parts.username}@{endpoint}", parts.path,
                       parts.query, quote(title, safe="")))
