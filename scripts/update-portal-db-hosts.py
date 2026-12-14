#!/usr/bin/env python3
"""Update a deployed portal DSN host list without exposing credentials."""

import argparse
import os
from pathlib import Path
import re
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("env", type=Path)
    args = parser.parse_args()
    path = args.env
    original = path.read_text()
    pattern = r'(?m)^(PORTAL_DB_DSN=["\']?host=)10\.77\.240\.[1-4](?:,10\.77\.240\.[1-4])*(?=\s)'
    updated, count = re.subn(pattern, r'\g<1>10.77.240.2,10.77.240.1,10.77.240.4,10.77.240.3', original)
    if count != 1:
        parser.error("expected one keyword-style cluster DSN")
    if original == updated:
        return
    stat = path.stat()
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        pending = Path(out.name)
        try:
            os.fchown(out.fileno(), stat.st_uid, stat.st_gid)
            os.fchmod(out.fileno(), 0o600)
            out.write(updated)
            out.flush()
            os.fsync(out.fileno())
            pending.replace(path)
        finally:
            if pending.exists():
                pending.unlink()


if __name__ == "__main__":
    main()
