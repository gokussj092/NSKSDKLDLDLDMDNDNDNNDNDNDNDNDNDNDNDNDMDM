from __future__ import annotations

import logging

from cloud.workers.python.engine import MAX_INPUT_BYTES
from spdecode.access import require_authorized
from spdecode.apk_download import download_telegram_file
from spdecode.decoder_runtime import file_suffix
from spdecode.format_names import file_application_name
from spdecode.handlers.decoder_credentials import decode_and_reply
from spdecode.handlers.results import send_markdown_result
from spdecode.runtime import bot, settings
from spdecode.utils import clean_filename

logger = logging.getLogger("sp-decode")


@bot.message_handler(content_types=["document"])
@require_authorized
def process_received_file(message):
    document = message.document
    if document is None:
        return

    size_limit = min(settings.max_file_size_bytes, MAX_INPUT_BYTES)
    if (getattr(document, "file_size", 0) or 0) > size_limit:
        return

    file_name = clean_filename(document.file_name or "file")
    suffix = file_suffix(file_name)
    if suffix is None:
        return

    try:
        payload = download_telegram_file(
            bot, document.file_id,
            host_dir=getattr(settings, "telegram_bot_api_dir", None))
    except Exception as error:
        logger.warning("Could not download the Telegram document (%s)", type(error).__name__)
        return
    if len(payload) > size_limit:
        return

    decode_and_reply(
        message,
        payload,
        suffix=suffix,
        deliver=lambda result: send_markdown_result(
            message, file_application_name(suffix) or f".{suffix.upper()}", result.text,
            source_file=file_name, partial=result.partial,
        ),
    )
