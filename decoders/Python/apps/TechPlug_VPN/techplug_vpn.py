"""TECHPLUG VPN 1.0.3 (za.co.techplug.vpn) bundle decoder.

The app has no file export and no public catalog.  Access is an
activation code bound to an EC P-256 device key (Android Keystore in
the app); the account service returns the assigned profiles and, per
profile, a complete Xray (VLESS/Trojan) config.  The SP-DECODE broker
performs that authenticated fetch server-side and hands this worker a
plain JSON bundle:

    {"kind": "spdecode-techplug-v1",
     "account": {...},
     "profiles": [{...}, ...],
     "connects": [{"profile": {...}, "config": {...}}, ...]}

The bundle carries decrypted account data only: no activation code, no
bearer token and no connection lease.  This decoder validates the
bundle strictly, strips lease/token/code keys defensively wherever
they appear, and returns the clean document with stats.  Nothing is
sealed: every field in the bundle is already cleartext, so the sealed
count is always 0 for an accepted bundle.

Standard library only.
"""

import copy
import json

__all__ = ["DecodeError", "decode_bundle", "decode_catalog", "BUNDLE_KIND"]

BUNDLE_KIND = "spdecode-techplug-v1"
MAX_BUNDLE_BYTES = 8 * 1024 * 1024
MAX_PROFILES = 64
MAX_DEPTH = 32
MAX_NODES = 200_000

# Session/credential material that must never reach a result document.
# The broker already excludes these; strip again defensively.
_STRIP_KEYS = frozenset({
    "lease",
    "lease_seconds",
    "token",
    "access_token",
    "code",
    "activation_code",
})

_TOP_KEYS = frozenset({"kind", "account", "profiles", "connects"})
_CONNECT_KEYS = frozenset({"profile", "config"})


class DecodeError(ValueError):
    """Raised when the bundle is not a valid TECHPLUG bundle."""


def _reject_constant(value):
    raise DecodeError("non-finite JSON number: %r" % (value,))


def _load(raw):
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        if not raw or len(raw) > MAX_BUNDLE_BYTES:
            raise DecodeError("bundle size out of range")
        try:
            raw = bytes(raw).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise DecodeError("bundle is not UTF-8") from exc
    if not isinstance(raw, str) or not raw.strip():
        raise DecodeError("bundle must be JSON bytes, text or dict")
    if len(raw.encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise DecodeError("bundle size out of range")
    try:
        return json.loads(raw, parse_constant=_reject_constant)
    except DecodeError:
        raise
    except (ValueError, RecursionError) as exc:
        raise DecodeError("bundle is not valid JSON") from exc


def _check_tree(value, depth=0, counter=None):
    """Bound depth/size and confirm plain JSON leaf types."""
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise DecodeError("bundle has too many nodes")
    if depth > MAX_DEPTH:
        raise DecodeError("bundle is nested too deeply")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise DecodeError("object key is not a string")
            _check_tree(child, depth + 1, counter)
    elif isinstance(value, list):
        for child in value:
            _check_tree(child, depth + 1, counter)
    elif value is None or isinstance(value, (str, bool, int)):
        pass
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise DecodeError("non-finite number in bundle")
    else:
        raise DecodeError("unsupported value type: %s" % type(value).__name__)
    return counter[0]


def _strip(value):
    if isinstance(value, dict):
        return {key: _strip(child) for key, child in value.items()
                if key not in _STRIP_KEYS}
    if isinstance(value, list):
        return [_strip(child) for child in value]
    return copy.deepcopy(value)


def _leaf_count(value):
    if isinstance(value, dict):
        return sum(_leaf_count(child) for child in value.values())
    if isinstance(value, list):
        return sum(_leaf_count(child) for child in value)
    return 1


def _profile_id(profile, where):
    if not isinstance(profile, dict) or not profile:
        raise DecodeError("%s profile must be a non-empty object" % where)
    profile_id = profile.get("id")
    if not isinstance(profile_id, str) or not profile_id.strip():
        raise DecodeError("%s profile has no id" % where)
    engine = profile.get("engine")
    if engine is not None and engine != "xray":
        raise DecodeError("%s profile engine is not xray" % where)
    return profile_id


def _validate_config(config, where):
    if not isinstance(config, dict) or not config:
        raise DecodeError("%s config must be a non-empty object" % where)
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise DecodeError("%s config has no outbounds" % where)
    tunnels = 0
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            raise DecodeError("%s outbound must be an object" % where)
        if outbound.get("protocol") in ("vless", "trojan"):
            settings = outbound.get("settings")
            if not isinstance(settings, dict) or not settings:
                raise DecodeError(
                    "%s tunnel outbound has no settings" % where)
            tunnels += 1
    if not tunnels:
        raise DecodeError("%s config has no vless/trojan outbound" % where)
    for key in ("inbounds",):
        if key in config and not isinstance(config[key], list):
            raise DecodeError("%s config %s must be a list" % (where, key))
    for key in ("dns", "routing", "log", "policy", "stats"):
        if key in config and not isinstance(config[key], dict):
            raise DecodeError("%s config %s must be an object" % (where, key))
    return tunnels


def decode_bundle(raw):
    """Decode a spdecode-techplug-v1 bundle.

    Returns ``(doc, stats)`` where doc is
    ``{"account": ..., "profiles": [...], "connects": [...]}`` with
    lease/token/code keys stripped at every level, and stats carries
    the profile/connect/leaf counts with ``sealed == 0``.
    """
    bundle = _load(raw)
    if not isinstance(bundle, dict):
        raise DecodeError("bundle must be a JSON object")
    _check_tree(bundle)
    extra = set(bundle) - _TOP_KEYS - _STRIP_KEYS
    if extra:
        raise DecodeError("unexpected bundle keys: %s" % sorted(extra))
    if bundle.get("kind") != BUNDLE_KIND:
        raise DecodeError("bundle kind is not %s" % BUNDLE_KIND)

    account = bundle.get("account")
    if not isinstance(account, dict) or not account:
        raise DecodeError("bundle account must be a non-empty object")

    profiles = bundle.get("profiles")
    if (not isinstance(profiles, list) or not profiles
            or len(profiles) > MAX_PROFILES):
        raise DecodeError("bundle profiles must be a list of 1..%d"
                          % MAX_PROFILES)
    profile_ids = [_profile_id(p, "profiles[%d]" % i)
                   for i, p in enumerate(profiles)]
    if len(set(profile_ids)) != len(profile_ids):
        raise DecodeError("duplicate profile id in bundle")

    connects = bundle.get("connects")
    if not isinstance(connects, list) or len(connects) != len(profiles):
        raise DecodeError("bundle connects must match profiles count")
    connect_ids = []
    tunnels = 0
    for i, connect in enumerate(connects):
        where = "connects[%d]" % i
        if not isinstance(connect, dict):
            raise DecodeError("%s must be an object" % where)
        extra = set(connect) - _CONNECT_KEYS - _STRIP_KEYS
        if extra:
            raise DecodeError("unexpected %s keys: %s"
                              % (where, sorted(extra)))
        connect_ids.append(_profile_id(connect.get("profile"), where))
        tunnels += _validate_config(connect.get("config"), where)
    if set(connect_ids) != set(profile_ids) or \
            len(set(connect_ids)) != len(connect_ids):
        raise DecodeError("connect profiles do not match profiles")

    doc = {
        "account": _strip(account),
        "profiles": _strip(profiles),
        "connects": [
            {"profile": _strip(connect["profile"]),
             "config": _strip(connect["config"])}
            for connect in connects
        ],
    }
    leaves = _leaf_count(doc)
    stats = {
        "sealed": 0,
        "servers": len(profiles),
        "profiles": len(profiles),
        "connects": len(connects),
        "tunnelOutbounds": tunnels,
        "fields": leaves,
        "leaves": leaves,
    }
    return doc, stats


def decode_catalog(raw):
    """Catalog entry point: same bundle, same (doc, stats) contract."""
    return decode_bundle(raw)
