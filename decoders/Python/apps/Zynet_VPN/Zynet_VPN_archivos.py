#!/usr/bin/env python3
"""Zynet VPN .zynet file decoder: file content is the zynet-server://
v1/v2 text (shared_servers/<name>.zynet). Synthetic verified; real
exported .zynet sample still missing."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from Zynet_VPN import run, self_test  # noqa: E402

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    data = open(sys.argv[1], "rb").read() if len(sys.argv) > 1 else sys.stdin.buffer.read()
    print(run(data))
