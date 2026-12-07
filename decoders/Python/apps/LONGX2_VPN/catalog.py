#!/usr/bin/env python3
"""LONGX2 VPN 4.1 server catalog ("nube") — observed endpoints + OFFLINE
decode of a FUJI-enveloped catalog blob.

Observed from the app's ``Lkn`` class (authorized APK, versionCode 25).
The catalog is a set of files in a PUBLIC GitHub repository, fetched over
three mirrors and then decoded with the ``FUJI`` descriptor of the shared
Fuji envelope (``fuji_envelope.FUJI``). No authentication token is sent;
the only header is a fixed ``User-Agent``.

    raw:       https://raw.githubusercontent.com/hahacrunchyrollls/fujivpn/<branch>/<path>
    jsDelivr:  https://cdn.jsdelivr.net/gh/hahacrunchyrollls/fujivpn@<ref>/<path>
    contents:  https://api.github.com/repos/hahacrunchyrollls/fujivpn/contents/<path>?ref=<branch>
    trees:     https://api.github.com/repos/hahacrunchyrollls/fujivpn/git/trees/<branch>
    branches tried, in order: ["main", "master"]
    request header: User-Agent: LONG2X-VPN-Android   (no Authorization)

STATUS: PENDING / NOT WIRED. No real catalog file has been supplied, so
the network fetch is deliberately NOT implemented here (evidence policy:
do not claim a functional catalog without a real sample, and the worker
contract forbids live fetches). The route stays offline: this module only
documents the endpoints and can decode a catalog blob that is supplied
out of band. The content format below (a FUJI envelope wrapping JSON) is
OBSERVED_FROM_CODE and validated by synthetic round-trip only.

Nothing in this module performs I/O.
"""
from __future__ import annotations

import json

if __package__:
    from . import fuji_envelope as fuji
else:
    import fuji_envelope as fuji

REPO = "hahacrunchyrollls/fujivpn"
BRANCHES = ("main", "master")
USER_AGENT = "LONG2X-VPN-Android"

RAW_TEMPLATE = "https://raw.githubusercontent.com/{repo}/{branch}/{path}"
JSDELIVR_TEMPLATE = "https://cdn.jsdelivr.net/gh/{repo}@{ref}/{path}"
CONTENTS_TEMPLATE = "https://api.github.com/repos/{repo}/contents/{path}?ref={branch}"
TREES_TEMPLATE = "https://api.github.com/repos/{repo}/git/trees/{branch}"


def raw_url(path: str, branch: str = "main") -> str:
    return RAW_TEMPLATE.format(repo=REPO, branch=branch, path=path.lstrip("/"))


def jsdelivr_url(path: str, ref: str = "main") -> str:
    return JSDELIVR_TEMPLATE.format(repo=REPO, ref=ref, path=path.lstrip("/"))


def contents_url(path: str, branch: str = "main") -> str:
    return CONTENTS_TEMPLATE.format(repo=REPO, path=path.lstrip("/"), branch=branch)


def trees_url(branch: str = "main") -> str:
    return TREES_TEMPLATE.format(repo=REPO, branch=branch)


def decode_catalog(blob):
    """Decode a FUJI-enveloped catalog file supplied OUT OF BAND.

    ``blob`` may be the raw envelope bytes, a ``longx2://`` / FUJI CONFIG
    text form, or a bare Base64 string. Returns the parsed catalog JSON.
    Performs no network access. Raises :class:`fuji_envelope.FujiError`.
    """
    if isinstance(blob, str):
        envelope = fuji.unwrap_text(blob)
    elif isinstance(blob, (bytes, bytearray)):
        envelope = bytes(blob)
    else:
        raise fuji.FujiError("catalog blob must be bytes or str", code="NOT_FUJI")
    plaintext = fuji.decode_envelope(envelope)
    try:
        return json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise fuji.FujiError("catalog plaintext is not JSON") from None
