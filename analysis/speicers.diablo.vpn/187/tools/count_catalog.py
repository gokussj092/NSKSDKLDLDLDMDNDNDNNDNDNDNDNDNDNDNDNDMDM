#!/usr/bin/env python3
"""Count a local SV5C copy via the repo decoder; prints no catalog data."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from decoders.Python.apps.SuperFlash_VPN.server_catalog_decoder import run

def leaves(x, nonempty=False):
    if isinstance(x, dict): return sum(leaves(v, nonempty) for v in x.values())
    if isinstance(x, list): return sum(leaves(v, nonempty) for v in x)
    return 1 if (x not in ("", None) or not nonempty) else 0

doc = json.loads(run(Path(sys.argv[1]).read_bytes()))
arr = doc.get("Servers") or doc.get("Usuarios") or []
print(json.dumps({"version": doc.get("Version"), "records": len(arr),
                  "leaves": leaves(doc), "nonempty": leaves(doc, True)}))
