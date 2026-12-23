#!/usr/bin/env python3
"""MobiVPN text decoder entrypoint (mobi:// v1/v2/v3).

No own file extension was observed in the APK (import is paste-code
only); .mobi/.juan files containing a mobi:// code decode through
the same shared JuanScript codec. Synthetic verified; real sample
still missing.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from MobiVPN import run, self_test  # noqa: E402

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    data = open(sys.argv[1], "rb").read() if len(sys.argv) > 1 else sys.stdin.buffer.read()
    print(run(data))
