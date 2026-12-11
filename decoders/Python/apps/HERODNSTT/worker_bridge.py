#!/usr/bin/env python3
"""Worker entry point for .hdt files of HERODNSTT.

Contract with cloud/workers/python/engine.py (protected "hdt" route):
the engine invokes this file as [python, worker_bridge.py, <input.hdt>]
and pipes the credentials JSON ({"password": ...}) on stdin when the
caller supplied a password. --password-stdin keeps passwords out of
argv, exactly like the OneFTunnel/Tunneltweak worker bridges.
"""
import sys

from herodnstt_archivos import main

if __name__ == "__main__":
    sys.argv.append("--password-stdin")
    raise SystemExit(main())
