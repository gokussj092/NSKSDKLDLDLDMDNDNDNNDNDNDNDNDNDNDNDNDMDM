"""Local adapter for the same file and text dispatcher used by SP-DECODE Cloud."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.request
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from cloud.workers.python import engine
from .config import PROJECT_DIR
from .utils import split_copy_suffix


FILE_FORMATS = engine.load_runtime_file_engines()
_FILE_SUFFIXES = tuple(sorted(FILE_FORMATS, key=len, reverse=True))
# Multipart sessions and configured local HAPP keys retain their Telegram handlers.
# V2Box text retains its normalization step before opening a password session.
_BOT_TEXT_HANDLERS = {"tls", "ssc", "dark", "happ", "v2box"}
TEXT_FORMATS = {
    item["prefix"]: item["name"]
    for item in json.loads(
        (PROJECT_DIR / "cloud/web/content/text-formats.json").read_text(encoding="utf-8")
    )["formats"]
    if item["kind"] == "text" and item["suffix"] not in _BOT_TEXT_HANDLERS
}
_TEXT_PREFIXES = tuple(sorted(TEXT_FORMATS, key=len, reverse=True))


def file_suffix(filename: str) -> str | None:
    base_name, _ = split_copy_suffix(filename)
    lower = base_name.lower()
    return next((suffix for suffix in _FILE_SUFFIXES if lower.endswith("." + suffix)), None)


def text_prefix(text: str) -> str | None:
    lower = text.strip().lower()
    return next((prefix for prefix in _TEXT_PREFIXES if lower.startswith(prefix.lower())), None)


@dataclass(frozen=True, slots=True)
class DecodeResult:
    text: str
    partial: bool = False


# OneSSH cloud: explicit references only; a bare code is ambiguous with
# HTTP Injector Cloud and is never claimed. The HWID is required before
# any fetch (a wrong-HWID fetch could burn a one-import link) and the
# fetched lock is cached briefly so a password retry does not refetch.
_ONESSH_CLOUD_RE = re.compile(
    r"^(?:https://cloud\.onessh\.net/c/|onessh-cloud://cloud\.onessh\.net/"
    r"|onessh://cloud/|onessh-cloud://)([A-Za-z0-9]{6,32})/?$", re.I)
_onessh_lock_cache: dict[str, tuple[float, bytes]] = {}


def _onessh_cloud_payload(payload: bytes, credentials) -> bytes:
    try:
        text = payload.decode("utf-8").strip()
    except UnicodeDecodeError:
        return payload
    match = _ONESSH_CLOUD_RE.match(text)
    if not match:
        return payload
    hwid = (credentials or {}).get("hwid")
    if not isinstance(hwid, str) or not re.fullmatch(r"[A-Za-z0-9-]{4,128}", hwid or ""):
        raise engine.DecodeFailure("HWID_REQUIRED")
    key = hashlib.sha256((match.group(1) + "\0" + hwid).encode()).hexdigest()
    hit = _onessh_lock_cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    url = f"https://cloud.onessh.net/cfg/{match.group(1)}?d={hwid}"
    try:
        with urllib.request.urlopen(url, timeout=20) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
    except OSError as error:
        raise engine.DecodeFailure("DECODE_FAILED") from error
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise engine.DecodeFailure("DECODE_FAILED") from error
    lock = obj.get("lock") if isinstance(obj, dict) and obj.get("ok") is True else None
    if not isinstance(lock, str) or not re.fullmatch(r"onessh-lock://[A-Za-z0-9_-]+", lock):
        raise engine.DecodeFailure("DECODE_FAILED")
    data = lock.encode("utf-8")
    if len(_onessh_lock_cache) >= 64:
        _onessh_lock_cache.pop(next(iter(_onessh_lock_cache)))
    _onessh_lock_cache[key] = (time.monotonic() + 600, data)
    return data


def decode(
    payload: bytes,
    *,
    suffix: str | None,
    timeout_seconds: int,
    credentials: dict[str, str] | None = None,
) -> DecodeResult:
    """Keep Cloud's resource-controlled subprocess launcher out of Telegram threads."""
    limit = engine.MAX_INPUT_BYTES if suffix is not None else 250_000 * 4
    if not payload or len(payload) > limit:
        raise engine.DecodeFailure("INPUT_TOO_LARGE" if payload else "INVALID_INPUT")
    if suffix is not None and suffix not in FILE_FORMATS:
        raise engine.DecodeFailure("UNSUPPORTED_FORMAT")

    if suffix is None:
        payload = _onessh_cloud_payload(payload, credentials)
    timeout = min(timeout_seconds, engine.TIMEOUT_SECONDS)
    worker_credentials = {k: v for k, v in (credentials or {}).items() if k == "password"}
    encoded_credentials = json.dumps(worker_credentials).encode("utf-8")
    if len(encoded_credentials) > 8192:
        raise engine.DecodeFailure("INVALID_CREDENTIALS")
    with TemporaryDirectory(prefix="spdecode-telegram-") as directory:
        path = Path(directory) / "input"
        path.write_bytes(payload)
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "LANG": "C.UTF-8",
            "HOME": directory,
            "TMPDIR": directory,
        }
        # The shared engine can try a second historical reader. Each attempt
        # has its own timeout and kills its decoder process group on expiry.
        try:
            result = subprocess.run(
                [sys.executable, "-B", "-m", "spdecode.decoder_runtime",
                 suffix or "-", str(path), str(timeout)],
                input=encoded_credentials,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=PROJECT_DIR,
                env=env,
                timeout=2 * timeout + 10,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise engine.DecodeFailure("ENGINE_TIMEOUT") from error
        except OSError as error:
            raise engine.DecodeFailure("ENGINE_UNAVAILABLE") from error

    try:
        value = json.loads(result.stdout)
        if result.returncode == 0 and isinstance(value["text"], str) and value["text"]:
            return DecodeResult(value["text"], value["partial"] is True)
        if result.returncode == 3 and isinstance(value["error"], str):
            raise engine.DecodeFailure(value["error"])
    except (ValueError, TypeError, KeyError):
        pass
    raise engine.DecodeFailure("ENGINE_UNAVAILABLE")


def _run() -> int:
    suffix, path, timeout = sys.argv[1:]
    raw = Path(path).read_bytes()
    credentials = json.load(sys.stdin) or None
    try:
        if suffix == "-":
            result = engine.decode_text(raw.decode("utf-8"), timeout=int(timeout), credentials=credentials)
        else:
            result = engine.decode_file(
                suffix, raw, timeout=int(timeout), credentials=credentials, full_hat=True,
            )
    except engine.DecodeFailure as error:
        print(json.dumps({"error": error.code}))
        return 3
    print(json.dumps({"text": result["rawText"], "partial": result["isPartial"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(_run())
