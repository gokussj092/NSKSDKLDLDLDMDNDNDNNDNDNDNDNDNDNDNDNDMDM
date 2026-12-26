"""APK -> temporary download link: send an .apk, get /apk-descarga/<token>.

Owner-only: Pedro sending an APK document to the bot stores it on
the server (see spdecode/apk_download.py) and the bot replies with the
exclusive https://spdecode.xyz/apk-descarga/<token> link, valid at most
12 hours (the stored APK is deleted automatically after that so it cannot
fill the server disk), so the link can be passed to whoever needs to
download the APK directly.

/link regenerates the link: reply to an APK message with /link to store that
APK again under a fresh token, or send /link alone to re-issue the last link
created in this chat (the previous token stops working immediately).

Non-admin APK documents keep the previous behaviour (ignored), and this
handler is registered before the generic document decoder; .apk is not a
decoder format, so no decoding flow is affected. The /fileicon flow is
registered earlier and still intercepts its own documents first.
"""
from __future__ import annotations

import html
import logging
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from spdecode.apk_download import (
    DEFAULT_TTL_SECONDS,
    MAX_APK_BYTES,
    MAX_TTL_SECONDS,
    ApkDownloadError,
    capped_ttl_seconds,
    download_url,
    regenerate,
    resolve_local_bot_api_path,
    store_apk,
    store_apk_file,
)
from spdecode.runtime import bot, settings
from spdecode.utils import clean_filename, thread_options

logger = logging.getLogger("sp-decode")

_DEFAULT_BASE_URL = "https://spdecode.xyz"
# Telegram's standard Bot API only lets a bot download files up to 20 MB;
# larger APKs need a local Bot API server. The stored-file cap stays the
# existing 150 MB either way.
_BOT_API_DOWNLOAD_HINT_BYTES = 20 * 1024 * 1024

_last_token: dict[tuple[int, int], str] = {}
_lock = Lock()


def _root() -> Path:
    configured = getattr(settings, "apk_download_dir", None)
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parent.parent.parent / "ApkDescargas"


def _base_url() -> str:
    return str(getattr(settings, "apk_download_base_url", "") or _DEFAULT_BASE_URL)


def _ttl_seconds() -> int:
    """Configured TTL, hard-capped at 12 hours whatever the config says.

    New configs set apk_download_ttl_hours; a legacy apk_download_ttl_days
    (e.g. 7) is capped to 12 hours instead of being honoured as days.
    """
    hours = getattr(settings, "apk_download_ttl_hours", None)
    if hours is not None:
        try:
            return capped_ttl_seconds(int(hours) * 3600)
        except (TypeError, ValueError):
            return DEFAULT_TTL_SECONDS
    days = getattr(settings, "apk_download_ttl_days", None)
    try:
        days = int(days)
    except (TypeError, ValueError):
        return DEFAULT_TTL_SECONDS
    if days < 1:
        return DEFAULT_TTL_SECONDS
    return min(days * 24 * 3600, MAX_TTL_SECONDS)


def _reply(message, text: str):
    return bot.reply_to(message, text, parse_mode="HTML",
                        **thread_options(message))


def _is_apk_document(message) -> bool:
    document = getattr(message, "document", None)
    if document is None:
        return False
    name = clean_filename(getattr(document, "file_name", "") or "")
    return name.lower().endswith(".apk") and len(name) > len(".apk")


def _sender_is_owner(message) -> bool:
    """APK links are owner-only: Pedro's Telegram ID, private chat only.

    Other admins do not get this flow; a group message never triggers it,
    so a large APK in a group cannot be stored or linked by anyone else.
    """
    user_id = getattr(getattr(message, "from_user", None), "id", None)
    chat_type = str(getattr(getattr(message, "chat", None), "type", "") or "")
    owner_id = getattr(settings, "owner_telegram_id", None)
    return (type(user_id) is int and type(owner_id) is int
            and user_id == owner_id and chat_type == "private")


def _remember(message, token: str) -> None:
    chat_id = getattr(getattr(message, "chat", None), "id", None)
    user_id = getattr(getattr(message, "from_user", None), "id", None)
    if isinstance(chat_id, int) and isinstance(user_id, int):
        with _lock:
            _last_token[(chat_id, user_id)] = token


def _send_link(message, entry: dict) -> None:
    url = download_url(_base_url(), entry["token"])
    expires = datetime.fromtimestamp(
        int(entry["expiresAt"]), timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    size_mb = int(entry["size"]) / (1000 * 1000)
    _remember(message, entry["token"])
    _reply(
        message,
        "<b>APK lista para descargar</b>\n"
        f"{html.escape(str(entry['fileName']))} · {size_mb:.1f} MB\n"
        f"{html.escape(url)}\n"
        f"El link expira el {expires} (máximo 12 horas; después la APK "
        "se borra sola del servidor). Con /link generas uno nuevo "
        "(el anterior deja de funcionar).",
    )


def _store_document(message, document) -> None:
    declared = getattr(document, "file_size", 0) or 0
    if declared > MAX_APK_BYTES:
        _reply(message, "Ese APK supera el límite de 150 MB.")
        return
    try:
        file_info = bot.get_file(document.file_id)
        file_path = str(getattr(file_info, "file_path", "") or "")
        if file_path.startswith("/"):
            # Local Bot API server (--local): getFile already downloaded it,
            # but the returned path is inside the Docker container
            # (/var/lib/telegram-bot-api/...); map it to the host bind mount
            # before opening, then stream from disk (no 20 MB cloud cap,
            # no RAM copy). Never log file_path: it contains the bot token.
            local_path = resolve_local_bot_api_path(
                file_path,
                host_dir=getattr(settings, "telegram_bot_api_dir", None))
            if local_path is None:
                raise ApkDownloadError("SOURCE_NOT_FOUND")
            entry = store_apk_file(_root(), local_path,
                                   getattr(document, "file_name", None),
                                   ttl_seconds=_ttl_seconds())
            logger.info("APK download link created (%d bytes)", entry["size"])
            _send_link(message, entry)
            return
        payload = bot.download_file(file_path)
    except ApkDownloadError as error:
        if error.code == "TOO_LARGE":
            _reply(message, "Ese APK supera el límite de 150 MB.")
        elif error.code in {"NOT_APK", "EMPTY"}:
            _reply(message, "Ese archivo no es un APK válido.")
        elif error.code == "SOURCE_NOT_FOUND":
            # Local Bot API path not visible on the host: deployment/path
            # problem, not an invalid APK. Do not log the path (bot token).
            logger.warning("Local Bot API APK file not found on host mount")
            _reply(message, "No pude leer ese APK desde el servidor local "
                            "de Telegram. Revisa el montaje de "
                            "/opt/spdecode/telegram-bot-api.")
        else:
            _reply(message, "No pude guardar ese APK en el servidor.")
        return
    except Exception as error:
        logger.warning("Could not download the Telegram APK (%s)",
                       type(error).__name__)
        if declared > _BOT_API_DOWNLOAD_HINT_BYTES:
            _reply(
                message,
                "Telegram no dejó descargar ese APK (más de 20 MB): falta "
                "activar el servidor local de Bot API en el VPS.",
            )
        else:
            _reply(message, "No pude descargar ese APK de Telegram. "
                            "Inténtalo de nuevo.")
        return
    try:
        entry = store_apk(_root(), payload,
                          getattr(document, "file_name", None),
                          ttl_seconds=_ttl_seconds())
    except ApkDownloadError as error:
        if error.code == "TOO_LARGE":
            _reply(message, "Ese APK supera el límite de 150 MB.")
        elif error.code in {"NOT_APK", "EMPTY"}:
            _reply(message, "Ese archivo no es un APK válido.")
        else:
            logger.warning("APK download store failed (%s)", error.code)
            _reply(message, "No pude guardar ese APK en el servidor.")
        return
    except Exception:
        logger.exception("APK download store failed")
        _reply(message, "No pude guardar ese APK en el servidor.")
        return
    logger.info("APK download link created (%d bytes)", entry["size"])
    _send_link(message, entry)


@bot.message_handler(content_types=["document"], func=_is_apk_document)
def handle_apk_document(message) -> None:
    if not _sender_is_owner(message):
        return  # previous behaviour for everyone else: APKs are ignored
    _store_document(message, message.document)


@bot.message_handler(commands=["link"])
def handle_link_command(message) -> None:
    if not _sender_is_owner(message):
        _reply(message, "Este comando es solo para el propietario.")
        return
    replied = getattr(message, "reply_to_message", None)
    if replied is not None and _is_apk_document(replied):
        _store_document(message, replied.document)
        return
    chat_id = getattr(getattr(message, "chat", None), "id", None)
    user_id = getattr(getattr(message, "from_user", None), "id", None)
    with _lock:
        token = _last_token.get((chat_id, user_id))
    if not token:
        _reply(message, "Envía un APK al bot o responde /link a un mensaje "
                        "con un APK para generar su link de descarga.")
        return
    try:
        entry = regenerate(_root(), token, ttl_seconds=_ttl_seconds())
    except ApkDownloadError:
        with _lock:
            _last_token.pop((chat_id, user_id), None)
        _reply(message, "Ese link ya expiró. Envía el APK de nuevo o "
                        "responde /link a su mensaje.")
        return
    except Exception:
        logger.exception("APK download regeneration failed")
        _reply(message, "No pude regenerar el link.")
        return
    _send_link(message, entry)
