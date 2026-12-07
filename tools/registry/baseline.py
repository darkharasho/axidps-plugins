#!/usr/bin/env python3
"""Prints a popularity baseline: the download count of every mirrored zip right now, which
build_index.py subtracts so downloads made before the store counted them don't count.

    python3 -I tools/registry/baseline.py --repo darkharasho/axidps-plugins > popularity-baseline.json

Needs GH_TOKEN (or a logged-in gh)."""

import argparse
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_index  # noqa: E402
import publish  # noqa: E402


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    a = ap.parse_args(argv)
    counts = publish.counts_of(publish.releases(a.repo))
    now = datetime.datetime.now(datetime.UTC).strftime(build_index.TIME)
    print(json.dumps({"recorded": now, "counts": counts}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
