#!/usr/bin/env python3
"""Live v2 catalog check with operator env secrets; prints counts only."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', '..'))
from decoders.Python.apps.Halcon_R_Net.server_catalog_decoder import download
from decoders.Python.apps.Halcon_R_Net.codec import decode_catalog

def leaves(obj):
    if isinstance(obj, dict):
        return sum(leaves(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(leaves(v) for v in obj)
    return 1

if __name__ == '__main__':
    data, stamp = download()
    doc = decode_catalog(data, stamp)
    print(json.dumps({'version': doc['version'], 'servers': len(doc['servers']),
                      'leafFields': leaves(doc), 'sealedFields': 0,
                      'envelopeBytes': len(data)}))
