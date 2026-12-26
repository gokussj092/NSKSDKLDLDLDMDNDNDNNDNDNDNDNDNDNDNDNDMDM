"""Short-lived Telegram credential prompts, one per file or link.

The prompt quotes the original file or link message
(``reply_to_message_id``) so it is clear which file it asks about; it is
never a forced reply. Pending state is keyed by
``(chat_id, user_id, original_message_id)``: each protected file or link
keeps its own request, so the same user can have several pending in one
chat. While a request is pending (until it expires), its owner can answer
by replying to that request's prompt or to the original file or link, or
with a plain message in the same chat (which resolves that user's most
recent pending request there) or by replying to any other message there.
The thread/topic is not part of the pending key, so answering from
another topic (or with no thread id, as some clients send) still counts.
Only the user who sent the original file or link can answer: messages
from any other user — plain, or replying to the prompt or the file — are
ignored silently; they resolve and consume nothing, clear nothing, and
decode nothing. Messages from bots (``from.is_bot``) are not processed
at all: they create no request and answer none.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from threading import RLock, Timer
from typing import Callable

from cloud.workers.python.engine import DecodeFailure
from spdecode.access import is_authorized, is_bot_message, require_authorized
from spdecode.decoder_runtime import DecodeResult, decode
from spdecode.runtime import bot, settings
from spdecode.utils import thread_options


_REQUIRED = {
    "PASSWORD_REQUIRED": ("password",),
    "HWID_REQUIRED": ("hwid",),
    "HWID_PASSWORD_REQUIRED": ("hwid", "password"),
}
_LABELS = {"password": "the password for the file or link", "hwid": "the file's HWID"}
_PROMPT = "SP-DECODE · Credential required"
_TTL_SECONDS = 180
_MAX_ATTEMPTS = 3
_MAX_PENDING = 16
_MAX_PENDING_BYTES = 32 * 1024 * 1024
# A password keyword in any of the forms people actually write it in a
# caption or reply: "Password: x", "Password :x", "password=x",
# "password - x", "clave: x", "pass x", "🔑 Password: x", "**Password:** x",
# "password is x", or the keyword alone on one line with the value on the
# next. Leading decorations (bullets, emoji, markdown) are allowed.
_KEYWORD_RE = re.compile(
    r"(?i)^[\W_]*\**\s*"
    r"(?:password|passwd|contraseña|contrasena|clave|senha|pass|pwd)"
    r"\b\s*\**\s*"
    r"([:=|>\-–—]\s*|\s+(?:is|es)\s+|\s+|$)"
    r"(?:\*\*\s+)?(.*)$"
)
_AUTH_FAILED_CODES = {"AUTH_FAILED", "INVALID_CREDENTIALS"}


@dataclass(slots=True)
class _Pending:
    payload: bytes
    suffix: str | None
    deliver: Callable[[DecodeResult], None]
    required: tuple[str, ...]
    original: object
    owner_id: int
    expires_at: float
    marker: object = field(default_factory=object)
    credentials: dict[str, str] = field(default_factory=dict)
    attempts: int = 0
    prompt_id: int | None = None
    busy: bool = False
    timer: Timer | None = None


# Pending state is keyed by (chat_id, user_id, original_message_id): one
# request per protected file or link, owned by the user who sent it. A
# different user in the same chat has different keys, so their messages
# can never resolve or consume someone else's request.
_Actor = tuple[int, int]
_SessionKey = tuple[int, int, int]
_pending: dict[_SessionKey, _Pending] = {}
_lock = RLock()


def _actor(message) -> _Actor | None:
    chat = getattr(message, "chat", None)
    user_id = getattr(getattr(message, "from_user", None), "id", None)
    if (is_bot_message(message) or
            getattr(chat, "type", None) not in {"private", "group", "supergroup"} or
            user_id is None or getattr(message, "sender_chat", None) is not None):
        return None
    return chat.id, user_id


def _session_key(message) -> _SessionKey | None:
    """(chat, user, original message) key for a file/link message."""
    actor = _actor(message)
    if actor is None:
        return None
    message_id = getattr(message, "message_id", None)
    # Real Telegram messages always carry an int id; 0 keeps a synthetic
    # caller working (one shared slot) instead of dropping its prompt.
    return actor[0], actor[1], message_id if type(message_id) is int else 0


def _remove(key: _SessionKey, marker: object | None = None) -> bool:
    with _lock:
        pending = _pending.get(key)
        if pending is None or (marker is not None and pending.marker != marker):
            return False
        del _pending[key]
        if pending.timer is not None:
            pending.timer.cancel()
        pending.credentials.clear()
        return True


def _live_pending(key: _SessionKey) -> _Pending | None:
    """Pending request for one key, lazily dropping it once expired.

    Called under _lock (an RLock, so _remove can re-acquire it). The TTL
    Timer is the primary expiry; this check covers a delayed timer and
    guarantees an expired request never captures a later message.
    """
    pending = _pending.get(key)
    if pending is not None and time.monotonic() >= pending.expires_at:
        _remove(key, pending.marker)
        return None
    return pending


def _live_requests() -> list[tuple[_SessionKey, _Pending]]:
    """Every live pending request, oldest first. Called under _lock."""
    live = []
    for key in list(_pending):
        pending = _live_pending(key)
        if pending is not None:
            live.append((key, pending))
    return live


def _resolve_request(message) -> tuple[_SessionKey, _Pending] | None:
    """The pending request this message answers, or None.

    Only the owner can resolve a request: the key carries the chat and
    the user who sent the file or link, so another user's message —
    plain, or replying to the prompt or to the file itself — matches no
    key of theirs and resolves nothing. A reply to a specific prompt or
    original file/link selects that request; replying to someone else's
    prompt or file selects nothing (it must not fall back to the
    sender's own request). A plain message, or a reply to any other
    message, resolves the sender's most recent request in this chat.
    Called under _lock.
    """
    actor = _actor(message)
    if actor is None:
        return None
    live = _live_requests()
    reply_id = getattr(getattr(message, "reply_to_message", None), "message_id", None)
    if type(reply_id) is int:
        for key, pending in live:
            if key[0] != actor[0]:
                continue
            if reply_id in (pending.prompt_id, key[2]):
                return (key, pending) if key[1] == actor[1] else None
    own = [(key, pending) for key, pending in live if key[:2] == actor]
    return own[-1] if own else None


def _clean_password_value(value: str) -> str:
    """Strip one pair of wrapping markdown/quotes people paste around it."""
    value = value.strip()
    for opener, closer in (("**", "**"), ("`", "`"), ('"', '"'), ("'", "'")):
        if len(value) > 2 * len(opener) and value.startswith(opener) and value.endswith(closer):
            return value[len(opener):-len(closer)].strip()
    return value


def _extract_credential(text: str, field: str) -> str:
    """Value the user meant to send for one credential field.

    Only the password field strips a password keyword (``password``,
    ``contraseña``, ``clave``, ``pass``, ...) plus its separator, in any
    of the forms people write in captions and replies — ``Password: x``,
    ``Password :x``, ``password=x``, ``password - x``, ``🔑 clave: x``,
    ``**Password:** x``, ``password is x``, a keyword line inside a
    longer caption, or the keyword alone with the value on the next
    line. Any other field — and a password with no keyword — is just
    the trimmed message. The value is never normalized: internal spaces
    and colons survive intact, a password that merely starts with
    "password" (``password123``) is kept whole because there is no
    separator after the keyword, and the bare word ``password`` sent on
    its own is kept as the password itself.
    """
    value = (text or "").strip()
    if field != "password":
        return value
    if len(value) > 2 and value[0] == value[-1] and value[0] in "`\"'":
        value = value[1:-1].strip()
    lines = value.splitlines()
    for index, line in enumerate(lines):
        match = _KEYWORD_RE.match(line.strip())
        if not match:
            continue
        separator, rest = match.group(1), match.group(2).strip()
        if rest:
            return _clean_password_value(rest)
        if not separator.strip():
            # The bare keyword on its own line: the value is the next
            # non-empty line, or — with nothing after it — the keyword
            # itself is the password the user meant to send.
            for following in lines[index + 1:]:
                if following.strip():
                    return _clean_password_value(following)
            return value if len(lines) == 1 else ""
        # "password:" with nothing after it on the line: same next-line
        # rule, otherwise no value was sent.
        for following in lines[index + 1:]:
            if following.strip():
                return _clean_password_value(following)
        return ""
    return value


def _notify(message, text: str) -> None:
    """Best-effort standalone notice; never breaks the credential state machine."""
    try:
        bot.send_message(chat_id=message.chat.id, text=text, **thread_options(message))
    except Exception:
        pass


def _wrong_password_text(remaining: int) -> str:
    word = "attempt" if remaining == 1 else "attempts"
    return f"Incorrect password. Try again — you have {remaining} {word} left."


def cancel_pending_credentials(message) -> bool:
    """Discard the sender's own pending requests in this chat, no one else's."""
    actor = _actor(message)
    if actor is None:
        return False
    with _lock:
        own = [(key, pending) for key, pending in _live_requests() if key[:2] == actor]
        return bool(own) and all(_remove(key, pending.marker) for key, pending in own)


def _prompt(key: _SessionKey, pending: _Pending) -> None:
    with _lock:
        if _live_pending(key) is not pending:
            return
        missing = next(field for field in pending.required if field not in pending.credentials)
        pending.prompt_id = None
        # Accept answers from now on, even while the prompt is being sent:
        # a plain message (or a reply to anything) must not be dropped just
        # because prompt_id is not stored yet.
        pending.busy = False
    # The prompt quotes the original file/link message so it is clear
    # which file it asks about. Still no ForceReply: the owner answers
    # however they like — plain message in this chat, or a reply to this
    # prompt, to the file/link, or to any other message in the chat.
    options = thread_options(pending.original)
    if key[2]:
        options["reply_to_message_id"] = key[2]
    text = (
        f"{_PROMPT}\nThis file or link requires {_LABELS[missing]}. "
        f"Send it as a normal message in this chat, or reply to this message "
        f"or to the file. The request expires in {_TTL_SECONDS // 60} minutes "
        f"and allows up to {_MAX_ATTEMPTS} attempts. Use /cancel to discard it."
    )
    try:
        sent = bot.send_message(chat_id=pending.original.chat.id, text=text, **options)
    except Exception:
        if "reply_to_message_id" not in options:
            _remove(key, pending.marker)
            raise
        # The original may have been deleted before the prompt was sent;
        # a standalone prompt still lets the owner answer.
        del options["reply_to_message_id"]
        try:
            sent = bot.send_message(chat_id=pending.original.chat.id, text=text, **options)
        except Exception:
            _remove(key, pending.marker)
            raise
    with _lock:
        if _pending.get(key) is pending:
            pending.prompt_id = getattr(sent, "message_id", None)


def _register_pending(
    message, payload: bytes, suffix: str | None, deliver: Callable[[DecodeResult], None], code: str,
) -> tuple[_SessionKey, _Pending] | None:
    """Create the pending request and start its TTL timer; None if refused."""
    key = _session_key(message)
    if key is None:
        return None

    pending = _Pending(
        payload, suffix, deliver, _REQUIRED[code], message, key[1],
        expires_at=time.monotonic() + _TTL_SECONDS,
    )
    with _lock:
        for other in list(_pending):
            _live_pending(other)
        old = _pending.get(key)
        count = len(_pending) - (old is not None)
        size = len(payload) + sum(len(item.payload) for item in _pending.values() if item is not old)
        accepted = count < _MAX_PENDING and size <= _MAX_PENDING_BYTES
        if accepted:
            if old is not None:
                if old.timer is not None:
                    old.timer.cancel()
                old.credentials.clear()
            pending.timer = Timer(_TTL_SECONDS, _remove, args=(key, pending.marker))
            pending.timer.daemon = True
            _pending[key] = pending
            pending.timer.start()

    return (key, pending) if accepted else None


def _begin_prompt(
    message, payload: bytes, suffix: str | None, deliver: Callable[[DecodeResult], None], code: str,
) -> None:
    registered = _register_pending(message, payload, suffix, deliver, code)
    if registered is not None:
        _prompt(*registered)


def _try_caption(message, payload: bytes, suffix: str | None, deliver: Callable[[DecodeResult], None]) -> bool:
    """Try the document caption as the password before prompting.

    Returns True when the caption was tried (delivered, or the user was
    prompted afterwards); False when there is no usable caption, so the
    caller prompts as usual. Only runs on PASSWORD_REQUIRED: a caption is
    a password, never a HWID, and a file that decodes without one never
    reaches this code. The caption value is never logged.
    """
    caption = getattr(message, "caption", None)
    if not isinstance(caption, str):
        return False
    value = _extract_credential(caption, "password")
    if not value or len(value.encode("utf-8")) > 4096:
        return False
    registered = _register_pending(message, payload, suffix, deliver, "PASSWORD_REQUIRED")
    if registered is None:
        return False
    key, pending = registered
    with _lock:
        pending.busy = True
    try:
        result = decode(payload, suffix=suffix, timeout_seconds=settings.decoder_timeout_seconds,
                        credentials={"password": value})
    except DecodeFailure as error:
        required = _REQUIRED.get(error.code)
        if error.code in _AUTH_FAILED_CODES:
            # The caption password was wrong: it counts as one attempt.
            with _lock:
                pending.attempts = 1
            _prompt(key, pending)
            _notify(message, _wrong_password_text(_MAX_ATTEMPTS - pending.attempts))
        elif required is not None and any(field not in {"password"} for field in required):
            # The caption password was accepted; a new field is required.
            with _lock:
                pending.credentials["password"] = value
                pending.required = tuple(dict.fromkeys((*pending.required, *required)))
            _prompt(key, pending)
        else:
            # DECODE_FAILED or PASSWORD_REQUIRED again: the failure cannot
            # be blamed on the caption, so prompt as usual without
            # counting an attempt — and stay silent (only a wrong
            # password ever gets a message).
            _prompt(key, pending)
    else:
        if _remove(key, pending.marker):
            pending.deliver(result)
    return True


def decode_and_reply(
    message, payload: bytes, *, suffix: str | None, deliver: Callable[[DecodeResult], None],
    legacy_text_fallback: bool = False,
) -> bool:
    """Return false only when an existing Telegram text handler can continue."""
    if is_bot_message(message):
        return True  # bot messages are never processed at all
    try:
        result = decode(payload, suffix=suffix, timeout_seconds=settings.decoder_timeout_seconds)
    except DecodeFailure as error:
        if error.code in _REQUIRED:
            if error.code != "PASSWORD_REQUIRED" or not _try_caption(message, payload, suffix, deliver):
                _begin_prompt(message, payload, suffix, deliver, error.code)
        elif legacy_text_fallback and error.code == "DECODE_FAILED":
            return False
    else:
        deliver(result)
    return True


def _is_credential_reply(message) -> bool:
    actor = _actor(message)
    text = getattr(message, "text", None)
    if actor is None or not isinstance(text, str) or not text.strip():
        return False
    if text.strip().startswith("/"):
        return False  # commands (/cancel, /start, ...) are never credentials
    with _lock:
        if _resolve_request(message) is not None:
            # Owner answering one of their pending requests in this
            # chat: plain message, or a reply to its prompt, to the
            # original file/link, or to any other message — all count.
            return True
        reply_id = getattr(getattr(message, "reply_to_message", None), "message_id", None)
        if type(reply_id) is int and any(
            key[0] == actor[0] and reply_id in (pending.prompt_id, key[2])
            for key, pending in _live_requests()
        ):
            # A reply to someone else's prompt or file: route it here so
            # the handler can ignore it silently instead of letting a
            # generic text handler treat the password as content.
            return True
    reply = getattr(message, "reply_to_message", None)
    if reply is not None:
        # Late or foreign replies to a bot prompt must bypass generic text handlers.
        return ((getattr(reply, "text", "") or "").startswith((_PROMPT + "\n", "SP-DECODE · Credencial pendiente\n")) and
                getattr(getattr(reply, "from_user", None), "is_bot", False))
    return False


@bot.message_handler(func=_is_credential_reply)
@require_authorized
def handle_credential_reply(message) -> None:
    actor = _actor(message)
    value = getattr(message, "text", None) or ""
    valid = False
    with _lock:
        # The key is (chat, owner, original message): only the user who
        # sent that file or link resolves its request. Anyone else's
        # message — plain, or replying to the prompt or the file —
        # resolves nothing here.
        target = _resolve_request(message)
        if target is not None:
            key, pending = target
            if pending.busy or pending.owner_id != actor[1] or key[1] != actor[1]:
                # Being processed (or, defensively, not the owner's):
                # must not consume an attempt, clear the request, or
                # decode anything.
                target = None
            else:
                missing = next(field for field in pending.required if field not in pending.credentials)
                value = _extract_credential(value, missing)
                valid = bool(value) and len(value.encode("utf-8")) <= (128 if missing == "hwid" else 4096)
                if valid:
                    pending.credentials[missing] = value
                    pending.busy = True
                    more = any(field not in pending.credentials for field in pending.required)
                    if not more:
                        pending.attempts += 1
                        credentials = pending.credentials.copy()

    if target is None or not valid:
        # Silent, as today: an empty value consumes no attempt and the
        # request stays pending, so the user can send the real password.
        return
    if more:
        _prompt(key, pending)
        return

    try:
        result = decode(pending.payload, suffix=pending.suffix,
                        timeout_seconds=settings.decoder_timeout_seconds, credentials=credentials)
    except DecodeFailure as error:
        required = _REQUIRED.get(error.code)
        needs_prompt = False
        with _lock:
            active = _pending.get(key) is pending
            retry = active and pending.attempts < _MAX_ATTEMPTS and (
                required is not None or error.code in _AUTH_FAILED_CODES
            )
            if retry:
                if required and any(field not in pending.credentials for field in required):
                    pending.required = tuple(dict.fromkeys((*pending.required, *required)))
                    pending.attempts -= 1
                    needs_prompt = True
                else:
                    pending.credentials.pop(missing)
                    pending.busy = False
        if needs_prompt:
            _prompt(key, pending)
        elif retry and error.code in _AUTH_FAILED_CODES:
            # Wrong password, attempts left: say so. The only failure
            # that ever gets a message.
            _notify(message, _wrong_password_text(_MAX_ATTEMPTS - pending.attempts))
        elif active and not retry:
            if error.code in _AUTH_FAILED_CODES:
                # Wrong password on the last attempt.
                _remove(key, pending.marker)
                _notify(message, "Incorrect password. No attempts left. Send the file or link again to try again.")
            else:
                # Any other failure (e.g. DECODE_FAILED): silent, as today.
                _remove(key, pending.marker)
    else:
        from spdecode.runtime import settings as current_settings

        if _remove(key, pending.marker) and is_authorized(message, current_settings):
            pending.deliver(result)
