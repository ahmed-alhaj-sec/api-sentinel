#!/usr/bin/env python3
"""Create an API Sentinel identities file from CI secret environment variables."""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="identities.ci.json")
    args = parser.parse_args()

    required = ("ALICE_TOKEN", "BOB_TOKEN")
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        parser.error("required CI secret environment variable(s) missing: " + ", ".join(missing))

    payload = {
        "identities": [
            {"name": "alice", "headers": {"Authorization": "Bearer " + os.environ["ALICE_TOKEN"]},
             "owns": ["1001"]},
            {"name": "bob", "headers": {"Authorization": "Bearer " + os.environ["BOB_TOKEN"]},
             "owns": ["2001"]},
        ]
    }
    destination = Path(args.output).expanduser()
    parent = destination.parent.resolve()
    if not parent.is_dir():
        parser.error("output directory does not exist")

    fd, temporary_name = tempfile.mkstemp(prefix=".api-sentinel-identities-", suffix=".tmp", dir=str(parent))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, destination)
        if os.name == "posix":
            os.chmod(destination, 0o600)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise
    print("Created protected API Sentinel identities file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
