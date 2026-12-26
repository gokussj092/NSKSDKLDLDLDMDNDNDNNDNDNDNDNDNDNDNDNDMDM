"""Temporary APK download links for the Telegram bot (/apk-descarga/<token>).

The bot (writer) stores each APK under a random 256-bit token in a dedicated
directory; the web service (reader, cloud/web/lib/apk-descarga.mjs) serves it
from the exclusive https://spdecode.xyz/apk-descarga/<token> route. This is
separate from the app-analysis download routes: no job, account or signature
is involved, the unguessable token in the URL is the only credential.

On-disk layout, one pair per link, never listed anywhere:
    <token>.apk    the APK bytes exactly as received
    <token>.json   {"fileName", "size", "sha256", "createdAt", "expiresAt"}

Links expire after DEFAULT_TTL_SECONDS (12 hours, also the hard maximum:
MAX_TTL_SECONDS). No configuration or caller can keep an APK longer than
12 hours from when it was stored; entries written by older versions with a
longer expiresAt are treated as expired once createdAt + 12 hours passes.
Expired pairs are removed by cleanup_expired() (called by the bot on every
upload/regeneration and periodically by a daemon thread, see
start_periodic_cleanup) and the web route refuses expired tokens even if
the files are still on disk.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import threading
import time
import zipfile
from pathlib import Path
from tempfile import NamedTemporaryFile

from spdecode.utils import clean_filename

# Same cap as the existing APK analysis limit (MAX_APK_BYTES in
# cloud/web/lib/app-analysis.mjs): 150 MB.
MAX_APK_BYTES = 150 * 1000 * 1000
# Stored APKs live at most 12 hours so they cannot fill the server disk;
# the default and the hard cap are the same value on purpose.
MAX_TTL_SECONDS = 12 * 3600
DEFAULT_TTL_SECONDS = MAX_TTL_SECONDS
# How often the bot's daemon thread sweeps expired pairs on its own,
# without waiting for a new upload.
CLEANUP_INTERVAL_SECONDS = 15 * 60
# secrets.token_urlsafe(32) -> 43 chars, 256 bits of entropy.
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_APK_MIME = "application/vnd.android.package-archive"
_MAX_FILENAME_CHARS = 180
# Local Bot API server (--local) runs in Docker (cloud/compose.yaml): getFile
# returns an absolute path *inside the container*, while the bot process runs
# on the host and sees the same directory bind-mounted at the host path.
LOCAL_BOT_API_CONTAINER_DIR = Path("/var/lib/telegram-bot-api")
LOCAL_BOT_API_HOST_DIR = Path("/opt/spdecode/telegram-bot-api")


class ApkDownloadError(ValueError):
    """Validation/storage failure with a stable machine-readable code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def is_valid_token(token: object) -> bool:
    return isinstance(token, str) and TOKEN_RE.fullmatch(token) is not None


def capped_ttl_seconds(ttl_seconds: object) -> int:
    """Clamp a requested TTL to (0, MAX_TTL_SECONDS]; junk means default."""
    try:
        ttl = int(ttl_seconds)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return DEFAULT_TTL_SECONDS
    if ttl <= 0:
        return DEFAULT_TTL_SECONDS
    return min(ttl, MAX_TTL_SECONDS)


def _epoch(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def effective_expires_at(entry: dict) -> int:
    """Real expiry of a stored entry, honouring the 12-hour maximum.

    Entries written before the cap may carry an expiresAt days in the
    future; they still expire at createdAt + MAX_TTL_SECONDS. A missing or
    invalid expiresAt means already expired (0); an invalid createdAt
    leaves expiresAt as the only bound.
    """
    expires = _epoch(entry.get("expiresAt"))
    if expires is None:
        return 0
    created = _epoch(entry.get("createdAt"))
    if created is not None and created > 0:
        return min(expires, created + MAX_TTL_SECONDS)
    return expires


def safe_apk_filename(filename: str | None) -> str:
    """Basename-only .apk name, length-capped, safe for Content-Disposition."""
    name = clean_filename(filename or "app.apk")
    if not name.lower().endswith(".apk") or len(name) <= len(".apk"):
        raise ApkDownloadError("NOT_APK")
    if len(name) > _MAX_FILENAME_CHARS:
        name = name[: _MAX_FILENAME_CHARS - len(".apk")].rstrip() + ".apk"
    return name


def validate_apk(payload: bytes, filename: str | None,
                 max_bytes: int = MAX_APK_BYTES) -> str:
    """Return the safe filename, or raise ApkDownloadError.

    Only real APKs: .apk name, within the size cap, a ZIP container that
    carries AndroidManifest.xml at its root.
    """
    name = safe_apk_filename(filename)
    if not payload:
        raise ApkDownloadError("EMPTY")
    if len(payload) > max_bytes:
        raise ApkDownloadError("TOO_LARGE")
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, OSError, EOFError) as exc:
        raise ApkDownloadError("NOT_APK") from exc
    if "AndroidManifest.xml" not in names:
        raise ApkDownloadError("NOT_APK")
    return name


def _paths(root: Path, token: str) -> tuple[Path, Path]:
    if not is_valid_token(token):
        raise ApkDownloadError("INVALID_TOKEN")
    return root / f"{token}.apk", root / f"{token}.json"


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile("wb", dir=path.parent, prefix=".tmp-",
                               delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # The web container reads as a different uid; the token, not the
        # file mode, is the access control.
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_entry(root: Path, token: str) -> dict | None:
    """Metadata for a token, or None when missing/corrupt. Never raises."""
    try:
        _, metadata_path = _paths(Path(root), token)
        entry = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (ApkDownloadError, OSError, ValueError):
        return None
    if not isinstance(entry, dict):
        return None
    return entry


def store_apk(root: Path, payload: bytes, filename: str | None, *,
              now: int | None = None,
              ttl_seconds: int = DEFAULT_TTL_SECONDS,
              max_bytes: int = MAX_APK_BYTES) -> dict:
    """Validate and store an APK under a fresh token; return its entry."""
    root = Path(root)
    name = validate_apk(payload, filename, max_bytes=max_bytes)
    created = int(time.time()) if now is None else int(now)
    cleanup_expired(root, now=created)
    for _ in range(8):  # token collision is practically impossible; retry anyway
        token = secrets.token_urlsafe(32)
        apk_path, metadata_path = _paths(root, token)
        if not apk_path.exists() and not metadata_path.exists():
            break
    else:  # pragma: no cover
        raise ApkDownloadError("TOKEN_COLLISION")
    entry = {
        "token": token,
        "fileName": name,
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "createdAt": created,
        "expiresAt": created + capped_ttl_seconds(ttl_seconds),
    }
    _write_atomic(apk_path, payload)
    try:
        _write_atomic(
            metadata_path,
            json.dumps({k: entry[k] for k in
                        ("fileName", "size", "sha256", "createdAt", "expiresAt")},
                       ensure_ascii=False).encode("utf-8"),
        )
    except Exception:
        apk_path.unlink(missing_ok=True)
        raise
    return entry


def regenerate(root: Path, token: str, *,
               now: int | None = None,
               ttl_seconds: int = DEFAULT_TTL_SECONDS) -> dict:
    """Issue a new token for a stored APK, invalidating the old link.

    The expiry restarts from now (createdAt moves too, so the renewed link
    gets a fresh 12-hour window). Raises ApkDownloadError when the old link
    is unknown or already expired under the 12-hour maximum.
    """
    root = Path(root)
    moment = int(time.time()) if now is None else int(now)
    cleanup_expired(root, now=moment)
    entry = read_entry(root, token)
    apk_path, metadata_path = _paths(root, token)
    if entry is None or not apk_path.is_file():
        raise ApkDownloadError("NOT_FOUND")
    if effective_expires_at(entry) <= moment:
        raise ApkDownloadError("EXPIRED")
    for _ in range(8):
        new_token = secrets.token_urlsafe(32)
        new_apk, new_metadata = _paths(root, new_token)
        if not new_apk.exists() and not new_metadata.exists():
            break
    else:  # pragma: no cover
        raise ApkDownloadError("TOKEN_COLLISION")
    updated = dict(entry)
    updated["createdAt"] = moment
    updated["expiresAt"] = moment + capped_ttl_seconds(ttl_seconds)
    # Write the new metadata first, then move the APK: a crash in between
    # leaves the old link dead rather than two live links for one file.
    _write_atomic(new_metadata, json.dumps(
        {k: updated[k] for k in
         ("fileName", "size", "sha256", "createdAt", "expiresAt")},
        ensure_ascii=False).encode("utf-8"))
    os.replace(apk_path, new_apk)
    metadata_path.unlink(missing_ok=True)
    updated["token"] = new_token
    return updated


def cleanup_expired(root: Path, *, now: int | None = None) -> int:
    """Remove expired pairs, stale temp files and orphaned halves.

    Expiry honours the 12-hour maximum (effective_expires_at), so pairs
    stored by older versions with a 7-day expiresAt are removed once they
    are 12 hours old. Returns how many links were removed. Best-effort:
    unreadable entries older than the TTL are dropped, anything unexpected
    is left alone, and a missing/unreadable root removes nothing.
    """
    root = Path(root)
    moment = int(time.time()) if now is None else int(now)
    removed = 0
    try:
        children = list(root.iterdir())
    except OSError:
        return 0
    for child in children:
        try:
            if child.name.startswith(".tmp-"):
                if child.stat().st_mtime < moment - 3600:
                    child.unlink(missing_ok=True)
                continue
            if child.suffix != ".json" or not is_valid_token(child.stem):
                continue
            entry = read_entry(root, child.stem)
            apk_path, metadata_path = _paths(root, child.stem)
            if entry is not None and effective_expires_at(entry) > moment:
                continue
            if entry is None and child.stat().st_mtime > moment - DEFAULT_TTL_SECONDS:
                continue  # corrupt but recent: leave for inspection
            apk_path.unlink(missing_ok=True)
            metadata_path.unlink(missing_ok=True)
            removed += 1
        except OSError:
            continue
    # Orphan .apk halves whose metadata is gone and that outlived the TTL.
    for child in children:
        try:
            if (child.suffix == ".apk" and is_valid_token(child.stem)
                    and not (root / f"{child.stem}.json").exists()
                    and child.stat().st_mtime < moment - DEFAULT_TTL_SECONDS):
                child.unlink(missing_ok=True)
        except OSError:
            continue
    return removed


_cleanup_threads: dict[str, threading.Thread] = {}
_cleanup_threads_lock = threading.Lock()


def start_periodic_cleanup(
        root: Path,
        *,
        interval_seconds: float = CLEANUP_INTERVAL_SECONDS,
        stop_event: threading.Event | None = None) -> threading.Thread:
    """Sweep expired APK pairs now and then every interval, in a daemon.

    Automatic deletion must not depend on a new upload arriving, so the
    bot starts this at startup: the first sweep runs immediately (old
    7-day entries past the 12-hour maximum go right away) and then every
    ~15 minutes. Best-effort throughout: a missing or unwritable
    directory, or any cleanup failure, never takes the bot down.
    Starting twice for the same root returns the running thread.
    """
    root = Path(root)
    key = str(root)
    with _cleanup_threads_lock:
        running = _cleanup_threads.get(key)
        if running is not None and running.is_alive():
            return running
        stop = stop_event if stop_event is not None else threading.Event()

        def sweep() -> None:
            while True:
                try:
                    cleanup_expired(root)
                except Exception:
                    pass  # best-effort: retry on the next interval
                if stop.wait(max(1.0, float(interval_seconds))):
                    return

        thread = threading.Thread(
            target=sweep, name="apk-download-cleanup", daemon=True)
        _cleanup_threads[key] = thread
        thread.start()
        return thread


def resolve_local_bot_api_path(
        file_path: str,
        host_dir: Path | str | None = None,
        container_dir: Path | str = LOCAL_BOT_API_CONTAINER_DIR) -> Path | None:
    """Map a local Bot API getFile path to the file as the bot sees it.

    With ``--local`` the server already downloaded the file and getFile
    returns an absolute path. That path is inside the Docker container
    (``/var/lib/telegram-bot-api/<bot-token>/documents/...``); on the host
    the same bytes live under the bind mount (``/opt/spdecode/
    telegram-bot-api/...`` by default, ``SPDECODE_TELEGRAM_BOT_API_DIR`` in
    compose). Opening the container path verbatim on the host finds nothing,
    which used to be misreported as "not a valid APK" for every large APK.

    Returns the host path (which may not exist yet), or None when
    ``file_path`` is not an absolute local path or would escape the mount.
    Never log the returned path: it contains the bot token.
    """
    if not file_path or not file_path.startswith("/"):
        return None
    candidate = Path(file_path)
    container_root = Path(container_dir)
    try:
        relative = candidate.relative_to(container_root)
    except ValueError:
        # Already a host path (server not containerised, or a test fixture).
        return candidate
    if not relative.parts or ".." in relative.parts:
        return None
    host_root = Path(host_dir) if host_dir else Path(
        os.getenv("SPDECODE_TELEGRAM_BOT_API_DIR")
        or LOCAL_BOT_API_HOST_DIR)
    resolved = host_root.joinpath(*relative.parts)
    # Defence in depth: the mapped path must stay inside the mount.
    try:
        resolved.resolve().relative_to(host_root.resolve())
    except (OSError, ValueError):
        return None
    return resolved



def download_telegram_file(bot, file_id: str,
                           host_dir: Path | str | None = None) -> bytes:
    """Download a Telegram file by file_id, local Bot API aware.

    With the local Bot API server (--local) getFile returns an absolute
    container path and bot.download_file() builds a /file/bot<token>/<path>
    URL from it, which the local server rejects. Map the path to the host
    bind mount and read the bytes directly, as the APK download flow does.
    Cloud Bot API file paths are relative and keep using download_file().
    Never log the resolved path: it contains the bot token.
    """
    file_info = bot.get_file(file_id)
    file_path = file_info.file_path
    local_path = resolve_local_bot_api_path(file_path, host_dir=host_dir)
    if local_path is not None:
        return local_path.read_bytes()
    return bot.download_file(file_path)


def download_url(base_url: str, token: str) -> str:
    if not is_valid_token(token):
        raise ApkDownloadError("INVALID_TOKEN")
    return f"{str(base_url).rstrip('/')}/apk-descarga/{token}"


def store_apk_file(root: Path, source: Path, filename: str | None, *,
                   now: int | None = None,
                   ttl_seconds: int = DEFAULT_TTL_SECONDS,
                   max_bytes: int = MAX_APK_BYTES) -> dict:
    """Store an APK already on disk (local Bot API getFile path), streaming.

    Never loads the whole APK into RAM: validates the ZIP directory, then
    copies in 1 MiB chunks while hashing. Source must be a regular file
    within the cap; symlinks are refused.
    """
    root = Path(root); source = Path(source)
    name = safe_apk_filename(filename)
    if source.is_symlink() or not source.is_file():
        # A missing source is a path/deployment problem (e.g. the local Bot
        # API container path was not mapped to the host mount), not proof
        # that the user's file is not an APK: keep the codes distinct so
        # the reply and the logs say so.
        raise ApkDownloadError("SOURCE_NOT_FOUND")
    size = source.stat().st_size
    if not size:
        raise ApkDownloadError("EMPTY")
    if size > max_bytes:
        raise ApkDownloadError("TOO_LARGE")
    try:
        with zipfile.ZipFile(source) as archive:
            if "AndroidManifest.xml" not in archive.namelist():
                raise ApkDownloadError("NOT_APK")
    except (zipfile.BadZipFile, OSError, EOFError) as exc:
        raise ApkDownloadError("NOT_APK") from exc
    created = int(time.time()) if now is None else int(now)
    cleanup_expired(root, now=created)
    for _ in range(8):
        token = secrets.token_urlsafe(32)
        apk_path, metadata_path = _paths(root, token)
        if not apk_path.exists() and not metadata_path.exists():
            break
    else:
        raise ApkDownloadError("TOKEN_COLLISION")
    root.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(); written = 0; temporary = None
    try:
        with NamedTemporaryFile("wb", dir=root, prefix=".tmp-", delete=False) as out:
            temporary = Path(out.name)
            with source.open("rb") as inp:
                while chunk := inp.read(1024 * 1024):
                    written += len(chunk)
                    if written > max_bytes:
                        raise ApkDownloadError("TOO_LARGE")
                    digest.update(chunk); out.write(chunk)
            out.flush(); os.fsync(out.fileno())
        os.chmod(temporary, 0o644); os.replace(temporary, apk_path); temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    entry = {"token": token, "fileName": name, "size": written,
             "sha256": digest.hexdigest(), "createdAt": created,
             "expiresAt": created + capped_ttl_seconds(ttl_seconds)}
    try:
        _write_atomic(metadata_path, json.dumps(
            {k: entry[k] for k in ("fileName","size","sha256","createdAt","expiresAt")},
            ensure_ascii=False).encode("utf-8"))
    except Exception:
        apk_path.unlink(missing_ok=True); raise
    return entry
