from __future__ import annotations

from functools import wraps
from typing import Any

from .config import AppConfig


def is_bot_message(message: Any) -> bool:
    """True when the sender is a bot (``from.is_bot``).

    Bot messages are never answered or processed at all: no commands, no
    decoding, no credential prompts or answers, no group recording. This
    also covers anonymous group admins, whose ``from_user`` is Telegram's
    GroupAnonymousBot. Callback queries carry the same ``from_user``
    shape, so the same check applies to them.
    """
    return bool(getattr(getattr(message, "from_user", None), "is_bot", False))


def is_admin(user_id: Any, config: AppConfig) -> bool:
    if user_id is None or isinstance(user_id, bool):
        return False
    try:
        return int(user_id) in config.admins
    except (TypeError, ValueError):
        return False


def can_use_private_chat(user_id: Any, config: AppConfig) -> bool:
    return is_admin(user_id, config) or (
        type(user_id) is int and user_id in config.allowed_private_users
    )


def is_authorized(message: Any, config: AppConfig) -> bool:
    """Apply independent permissions for group and private decoding."""
    if is_bot_message(message):
        return False
    user_id = getattr(getattr(message, "from_user", None), "id", None)
    chat = getattr(message, "chat", None)
    chat_id = getattr(chat, "id", None)
    chat_type = str(getattr(chat, "type", "") or "").lower()

    if chat_type == "private":
        return can_use_private_chat(user_id, config)
    if chat_type in {"group", "supergroup"}:
        return config.allow_all_groups or chat_id in config.allowed_groups
    return False


def require_authorized(handler):
    """Silently gate decoder handlers with the shared chat access policy."""
    @wraps(handler)
    def wrapped(message, *args, **kwargs):
        from .runtime import settings

        if is_authorized(message, settings):
            return handler(message, *args, **kwargs)
        return None

    wrapped.__spdecode_requires_authorization__ = True
    return wrapped
