"""Short-lived Telegram credential prompts tied to the original message.

Only the user who sent the original file or link (the pending request's
owner) can answer the prompt: replies and plain messages from any other
user are ignored silently — they consume no attempt, clear nothing, and
decode nothing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from threading import Lock, Timer
from typing import Callable

from telebot.types import ForceReply

from cloud.workers.python.engine import DecodeFailure
from spdecode.access import is_authorized, require_authorized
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
# A leading "password"/"contraseña" keyword plus its space/colon separator.
_KEYWORD_RE = re.compile(r"(?i)^(password|contraseña|contrasena)(?:\s+:\s*|:\s*|\s+)")
_AUTH_FAILED_CODES = {"AUTH_FAILED", "INVALID_CREDENTIALS"}


@dataclass(slots=True)
class _Pending:
    payload: bytes
    suffix: str | None
    deliver: Callable[[DecodeResult], None]
    required: tuple[str, ...]
    original: object
    owner_id: int
    marker: object = field(default_factory=object)
    credentials: dict[str, str] = field(default_factory=dict)
    attempts: int = 0
    prompt_id: int | None = None
    busy: bool = False
    timer: Timer | None = None


_Actor = tuple[int, int | None, int]
_SessionKey = tuple[_Actor, int]
_pending: dict[_SessionKey, _Pending] = {}
_lock = Lock()


def _actor(message) -> _Actor | None:
    chat = getattr(message, "chat", None)
    user_id = getattr(getattr(message, "from_user", None), "id", None)
    if (getattr(chat, "type", None) not in {"private", "group", "supergroup"} or
            user_id is None or getattr(message, "sender_chat", None) is not None):
        return None
    return chat.id, getattr(message, "message_thread_id", None), user_id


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


def _extract_credential(text: str, field: str) -> str:
    """Value the user meant to send for one credential field.

    Only the password field strips a leading ``password``/``contraseña``
    keyword (plus its space or colon separator); any other field — and a
    password with no keyword — is just the trimmed message. The value is
    never normalized: internal spaces and colons survive intact, and a
    password that merely starts with "password" (``password123``) is kept
    whole because there is no separator after the keyword.
    """
    value = (text or "").strip()
    if field != "password":
        return value
    match = _KEYWORD_RE.match(value)
    return value[match.end():] if match else value


def _notify(message, text: str) -> None:
    """Best-effort standalone notice; never breaks the credential state machine."""
    try:
        bot.send_message(chat_id=message.chat.id, text=text, **thread_options(message))
    except Exception:
        pass


def _wrong_password_text(remaining: int) -> str:
    word = "attempt" if remaining == 1 else "attempts"
    return f"Incorrect password. Try again — you have {remaining} {word} left."


def _find_reply(actor: _Actor, reply_id: int) -> tuple[_SessionKey, _Pending] | None:
    # Called under _lock. Telegram message IDs are local to each chat.
    return next(
        ((key, pending) for key, pending in _pending.items()
         if key[0] == actor and reply_id in (key[1], pending.prompt_id)),
        None,
    )


def _pending_for_actor(actor: _Actor) -> tuple[_SessionKey, _Pending] | None:
    """Most recent pending request of an actor (the one the user just saw)."""
    # Called under _lock.
    found = [(key, pending) for key, pending in _pending.items() if key[0] == actor]
    return found[-1] if found else None


def cancel_pending_credentials(message) -> bool:
    actor = _actor(message)
    if actor is None:
        return False
    reply = getattr(message, "reply_to_message", None)
    with _lock:
        if reply is None:
            targets = [(key, pending.marker) for key, pending in _pending.items() if key[0] == actor]
        else:
            target = _find_reply(actor, reply.message_id)
            targets = [(target[0], target[1].marker)] if target is not None else []
    removed = [_remove(key, marker) for key, marker in targets]
    return any(removed)


def _reply(message, text: str, **kwargs):
    return bot.reply_to(message, text, **thread_options(message), **kwargs)


def _prompt(key: _SessionKey, pending: _Pending) -> None:
    with _lock:
        if _pending.get(key) is not pending:
            return
        missing = next(field for field in pending.required if field not in pending.credentials)
        pending.prompt_id = None
    try:
        reply = _reply(
            pending.original,
            f"{_PROMPT}\nReply here with {_LABELS[missing]}. "
            "The request expires in 3 minutes and allows up to 3 attempts. Use /cancel to discard it.",
            reply_markup=ForceReply(selective=True),
        )
    except Exception:
        _remove(key, pending.marker)
        raise
    with _lock:
        if _pending.get(key) is pending:
            pending.prompt_id = reply.message_id
            pending.busy = False


def _register_pending(
    message, payload: bytes, suffix: str | None, deliver: Callable[[DecodeResult], None], code: str,
) -> tuple[_SessionKey, _Pending] | None:
    """Create the pending request and start its TTL timer; None if refused."""
    actor = _actor(message)
    if actor is None:
        return None

    key = (actor, message.message_id)
    pending = _Pending(payload, suffix, deliver, _REQUIRED[code], message, actor[2], busy=True)
    with _lock:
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
    reply = getattr(message, "reply_to_message", None)
    text = getattr(message, "text", None)
    if actor is None or not isinstance(text, str):
        return False
    command = text.split(None, 1)[0].split("@", 1)[0].lower() if text.strip() else ""
    if command in {"/cancel", "/cancelar", "/restrictgroups"}:
        return False
    if reply is not None:
        with _lock:
            if _find_reply(actor, reply.message_id) is not None:
                return True
        # Late or foreign replies to a bot prompt must bypass generic text handlers.
        return ((getattr(reply, "text", "") or "").startswith((_PROMPT + "\n", "SP-DECODE · Credencial pendiente\n")) and
                getattr(getattr(reply, "from_user", None), "is_bot", False))
    # No reply: in groups users type the password as a plain message instead
    # of replying to the prompt, and the old code dropped those messages
    # silently. Accept a plain message only while this same chat/thread/user
    # already has a credential request pending.
    if not text.strip() or text.startswith("/"):
        return False
    with _lock:
        return _pending_for_actor(actor) is not None


@bot.message_handler(func=_is_credential_reply)
@require_authorized
def handle_credential_reply(message) -> None:
    actor = _actor(message)
    value = getattr(message, "text", None) or ""
    reply = getattr(message, "reply_to_message", None)
    valid = False
    with _lock:
        if actor is None:
            target = None
        elif reply is not None:
            target = _find_reply(actor, reply.message_id)
        else:
            # Plain message in a group: the pending request of this actor.
            target = _pending_for_actor(actor)
        if target is not None:
            key, pending = target
            if pending.busy or pending.owner_id != actor[2]:
                # The request belongs to another user (or is being
                # processed): a foreign message must not consume an
                # attempt, clear the request, or decode anything.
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
