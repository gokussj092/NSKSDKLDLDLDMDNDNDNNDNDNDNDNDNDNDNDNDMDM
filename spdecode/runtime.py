from __future__ import annotations

import logging
from dataclasses import replace
from threading import Lock

import telebot

from .config import load_config, save_chat_permissions

logger = logging.getLogger("sp-decode")

try:
    settings = load_config()
except Exception as exc:
    raise SystemExit(f"Configuration error: {exc}") from exc

settings.downloads_dir.mkdir(parents=True, exist_ok=True)
settings.results_dir.mkdir(parents=True, exist_ok=True)
try:
    settings.apk_download_dir.mkdir(parents=True, exist_ok=True)
except OSError:
    # A shared host directory the operator has not created yet must not
    # stop the bot; APK links fail with a clear reply until it exists.
    logger.warning("APK download directory is not writable yet.")
try:
    # Stored APKs live at most 12 hours and must delete themselves even
    # when nobody uploads anything new: sweep now (also removes old
    # 7-day entries past the 12-hour maximum) and every ~15 minutes.
    # Best-effort: a missing/unwritable directory never stops the bot.
    from .apk_download import start_periodic_cleanup

    start_periodic_cleanup(settings.apk_download_dir)
except Exception:
    logger.warning("APK download cleanup thread could not start.")

if settings.telegram_api_base_url != "https://api.telegram.org":
    # Local Bot API server (--local): downloads have no 20 MB cloud cap and
    # getFile returns an absolute path on this host. Loopback only, enforced
    # in config, so the bot token in request URLs never leaves the VPS.
    telebot.apihelper.API_URL = settings.telegram_api_base_url + "/bot{0}/{1}"
    telebot.apihelper.FILE_URL = settings.telegram_api_base_url + "/file/bot{0}/{1}"
    logger.info("Using local Telegram Bot API server.")
bot = telebot.TeleBot(settings.token)

group_mode = "all" if settings.allow_all_groups else str(len(settings.allowed_groups))
logger.info(
    "Configuration loaded: %d admin(s), groups=%s.",
    len(settings.admins),
    group_mode,
)



_access_lock = Lock()


def set_chat_permission(identifier: int, allowed: bool) -> bool:
    """Write one permission and publish the new snapshot for the next message."""
    global settings
    if type(identifier) is not int or identifier == 0 or abs(identifier) >= 2**52:
        raise ValueError("Invalid Telegram ID.")

    field = "allowed_groups" if identifier < 0 else "allowed_private_users"
    with _access_lock:
        previous = getattr(settings, field)
        updated = previous | {identifier} if allowed else previous - {identifier}
        if updated == previous:
            return False
        current = replace(settings, **{field: updated})
        save_chat_permissions(current)
        settings = current
        return True


def restrict_groups() -> bool:
    """Enable the group allowlist and persist it before publishing the new policy."""
    global settings
    with _access_lock:
        if not settings.allow_all_groups:
            return False
        current = replace(settings, allow_all_groups=False)
        save_chat_permissions(current)
        settings = current
        return True


def allow_all_groups() -> bool:
    """Disable the group allowlist and persist it before publishing the new policy."""
    global settings
    with _access_lock:
        if settings.allow_all_groups:
            return False
        current = replace(settings, allow_all_groups=True)
        save_chat_permissions(current)
        settings = current
        return True


def record_known_group(chat_id: int, title: str | None) -> bool:
    """Remember a group the bot is in; persist only when it is new or renamed."""
    global settings
    if type(chat_id) is not int or chat_id >= 0 or abs(chat_id) >= 2**52:
        return False
    clean_title = " ".join(str(title or "").split())
    with _access_lock:
        if settings.known_groups.get(chat_id) == clean_title:
            return False
        updated = dict(settings.known_groups)
        updated[chat_id] = clean_title
        current = replace(settings, known_groups=updated)
        save_chat_permissions(current)
        settings = current
        return True
