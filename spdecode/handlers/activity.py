"""Bot-sender gate and group activity recording; registered first.

main.py imports this module before every other handler module, and
telebot stops at the first matching handler unless it returns
ContinueHandling. So the first handler below swallows every message
sent by a bot (``from.is_bot``) — commands, files, texts, credential
answers, anything — before any other handler can see it, and the
callback gate does the same for bot callback queries. Only then does
the activity handler record the group and let dispatch continue to the
real handler.
"""
from __future__ import annotations

import logging

from telebot.handler_backends import ContinueHandling
from telebot.util import content_type_media, content_type_service

from spdecode.access import is_bot_message
from spdecode.runtime import bot, record_known_group

logger = logging.getLogger("sp-decode")

# Every content type telebot can dispatch as a message, so a bot
# message is swallowed whatever it carries (text, document, photo,
# service message, ...), in private chats, groups and channels alike.
_ALL_CONTENT_TYPES = list(content_type_media) + list(content_type_service)

_GROUP_CONTENT_TYPES = [
    "text", "audio", "document", "photo", "sticker", "video", "video_note",
    "voice", "location", "contact", "poll", "dice", "game", "invoice",
    "new_chat_members", "left_chat_member", "new_chat_title", "new_chat_photo",
    "delete_chat_photo", "pinned_message", "video_chat_started",
    "video_chat_ended", "successful_payment", "web_app_data", "connected_website",
]


@bot.message_handler(func=is_bot_message, content_types=_ALL_CONTENT_TYPES)
def ignore_bot_message(message):
    """Swallow a bot's message: never answered, never processed."""
    return None


@bot.callback_query_handler(func=is_bot_message)
def ignore_bot_callback(call):
    """Swallow a bot's callback query: never answered, never processed."""
    return None


@bot.message_handler(chat_types=["group", "supergroup"], content_types=_GROUP_CONTENT_TYPES)
def record_group_activity(message):
    try:
        chat = getattr(message, "chat", None)
        chat_id = getattr(chat, "id", None)
        title = getattr(chat, "title", None)
        if type(chat_id) is int:
            record_known_group(chat_id, title)
    except Exception:
        logger.debug("Could not record the group", exc_info=True)
    return ContinueHandling()
