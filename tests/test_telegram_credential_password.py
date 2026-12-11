"""Keyword extraction, wrong-password replies, plain messages, captions.

Covers the bot password fix: the password keyword is stripped before the
value is tried, the bot answers ONLY when the password is incorrect (every
other failure stays silent), plain messages work in private and group, and
a file caption is tried as the password before prompting.
"""
from __future__ import annotations

import importlib
import json
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cloud.workers.python.engine import DecodeFailure
from decoders.Python.apps.XVEON_Tunnel_Pro.xveon import encrypt_envelope
from spdecode.decoder_runtime import DecodeResult


class CredentialPasswordTests(unittest.TestCase):
    def setUp(self):
        self.bot = Mock()
        self.bot.message_handler.side_effect = lambda **kwargs: lambda fn: fn
        self.bot.reply_to.side_effect = self._reply_to
        self.prompts = []
        self.bot.get_file.return_value = types.SimpleNamespace(file_path="synthetic-input.xveon")
        self.sent = []
        self.bot.send_document.side_effect = lambda **kwargs: self.sent.append(
            (kwargs["document"].name, kwargs["document"].read().decode("utf-8"))
        )
        settings = types.SimpleNamespace(
            admins={20, 21}, allowed_groups={-40}, allow_all_groups=False, allowed_private_users=set(),
            decoder_timeout_seconds=20, max_file_size_bytes=16 * 1024 * 1024,
            text_session_timeout_seconds=600, text_session_max_chars=250000,
        )
        runtime = types.SimpleNamespace(bot=self.bot, settings=settings)
        self.runtime_patch = patch.dict(sys.modules, {"spdecode.runtime": runtime})
        self.runtime_patch.start()
        self.addCleanup(self.runtime_patch.stop)
        self.credentials = importlib.import_module("spdecode.handlers.decoder_credentials")
        self.documents = importlib.import_module("spdecode.handlers.documents")
        bot_patch = patch.multiple(self.credentials, bot=self.bot, settings=settings)
        documents_patch = patch.multiple(self.documents, bot=self.bot, settings=settings)
        bot_patch.start()
        documents_patch.start()
        self.addCleanup(bot_patch.stop)
        self.addCleanup(documents_patch.stop)
        self.addCleanup(lambda: [self.credentials._remove(key) for key in list(self.credentials._pending)])

    def _reply_to(self, original, text, **kwargs):
        reply = types.SimpleNamespace(
            message_id=100 + len(self.prompts), text=text,
            chat=original.chat, message_thread_id=kwargs.get("message_thread_id"),
            from_user=types.SimpleNamespace(id=99, is_bot=True),
        )
        if text.startswith(self.credentials._PROMPT):
            self.prompts.append(reply)
            self.assertEqual(original.chat.id, reply.chat.id)
            self.assertEqual(getattr(original, "message_thread_id", None), reply.message_thread_id)
        return reply

    def _message(self, *, user=20, group=False, password="", reply=None, thread=None, message_id=1, caption=None):
        return types.SimpleNamespace(
            chat=types.SimpleNamespace(id=-40 if group else user, type="supergroup" if group else "private"),
            from_user=types.SimpleNamespace(id=user),
            message_thread_id=thread, message_id=message_id, text=password, reply_to_message=reply,
            date=1763897400, caption=caption,
            document=types.SimpleNamespace(file_name="synthetic.HC", file_id="test", file_size=200),
        )

    def _xveon_payload(self, password=None):
        fixture = Path(__file__).with_name("golden") / "xveon_vectors.json"
        expected = json.loads(fixture.read_text())
        payload = encrypt_envelope(expected, password=password or "").encode()
        return payload, expected

    def _pending_password_required(self, message):
        """Create a pending PASSWORD_REQUIRED request; returns (prompt, delivered)."""
        delivered = []
        before = len(self.prompts)
        with patch.object(self.credentials, "decode", side_effect=DecodeFailure("PASSWORD_REQUIRED")):
            self.credentials.decode_and_reply(message, b"fixture-payload", suffix=None, deliver=delivered.append)
        self.assertEqual(len(self.prompts), before + 1)
        return self.prompts[-1], delivered

    def _notice_texts(self):
        return [call.kwargs["text"] for call in self.bot.send_message.call_args_list]

    # -- extractor ------------------------------------------------------

    def test_extract_keyword_cases(self):
        extract = self.credentials._extract_credential
        cases = [
            ("password abc123", "abc123"),
            ("password: abc123", "abc123"),
            ("Password: abc123", "abc123"),
            ("PASSWORD abc123", "abc123"),
            ("contraseña abc123", "abc123"),
            ("contraseña: abc123", "abc123"),
            ("Contrasena: mi clave con espacios", "mi clave con espacios"),
            ("password  abc123", "abc123"),
            ("password:abc123", "abc123"),
            ("password mi clave 123", "mi clave 123"),
            ("password mi:clave:123", "mi:clave:123"),
            ("  password abc123  ", "abc123"),
            ("PaSsWoRd abc123", "abc123"),
            ("CONTRASEÑA: abc123", "abc123"),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(extract(text, "password"), expected)

    def test_extract_no_keyword_kept_whole(self):
        extract = self.credentials._extract_credential
        for text, expected in (
            ("password123", "password123"),
            ("password", "password"),
            ("abc123", "abc123"),
            ("mi:clave:123", "mi:clave:123"),
            ("  abc123  ", "abc123"),
        ):
            with self.subTest(text=text):
                self.assertEqual(extract(text, "password"), expected)

    def test_extract_empty_after_keyword(self):
        extract = self.credentials._extract_credential
        for text in ("password:", "password:   ", "contraseña:", ""):
            with self.subTest(text=text):
                self.assertEqual(extract(text, "password"), "")

    def test_extract_hwid_never_strips_keyword(self):
        self.assertEqual(self.credentials._extract_credential("password abc123", "hwid"), "password abc123")
        self.assertEqual(self.credentials._extract_credential("  hwid-value  ", "hwid"), "hwid-value")

    # -- plain messages (no reply to the prompt) ------------------------

    def test_plain_message_password_private_and_group(self):
        for group, text in (
            (False, "password secret-pw"),
            (False, "secret-pw"),
            (True, "contraseña: secret-pw"),
            (True, "secret-pw"),
        ):
            with self.subTest(group=group, text=text):
                original = self._message(group=group, thread=50 if group else None)
                prompt, delivered = self._pending_password_required(original)
                plain = self._message(
                    group=group, thread=50 if group else None,
                    password=text, message_id=2,
                )
                self.assertTrue(self.credentials._is_credential_reply(plain))
                with patch.object(
                    self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
                ) as mock_decode:
                    self.credentials.handle_credential_reply(plain)
                self.assertEqual(mock_decode.call_args.kwargs["credentials"], {"password": "secret-pw"})
                self.assertEqual(len(delivered), 1)
                self.assertFalse(self.credentials._pending)

    def test_reply_to_prompt_with_keyword(self):
        original = self._message()
        prompt, delivered = self._pending_password_required(original)
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ) as mock_decode:
            self.credentials.handle_credential_reply(
                self._message(password="password secret-pw", reply=prompt, message_id=2))
        self.assertEqual(mock_decode.call_args.kwargs["credentials"], {"password": "secret-pw"})
        self.assertEqual(len(delivered), 1)

    # -- only the user who sent the file/link can answer ---------------

    def test_other_user_plain_message_cannot_consume_group_request(self):
        original = self._message(user=20, group=True, thread=50)
        prompt, delivered = self._pending_password_required(original)
        stranger = self._message(user=21, group=True, thread=50, password="secret-pw", message_id=2)
        self.assertFalse(self.credentials._is_credential_reply(stranger))
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ) as mock_decode:
            self.credentials.handle_credential_reply(stranger)
        self.assertFalse(mock_decode.called)
        self.assertFalse(delivered)
        self.assertTrue(self.credentials._pending)
        pending = next(iter(self.credentials._pending.values()))
        self.assertEqual(pending.attempts, 0)
        # The owner can still answer afterwards.
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ) as mock_decode:
            self.credentials.handle_credential_reply(
                self._message(user=20, group=True, thread=50, password="secret-pw", reply=prompt, message_id=3))
        self.assertEqual(mock_decode.call_args.kwargs["credentials"], {"password": "secret-pw"})
        self.assertEqual(len(delivered), 1)
        self.assertFalse(self.credentials._pending)

    def test_other_user_reply_to_prompt_cannot_consume_group_request(self):
        original = self._message(user=20, group=True, thread=50)
        prompt, delivered = self._pending_password_required(original)
        stranger = self._message(user=21, group=True, thread=50, password="secret-pw", reply=prompt, message_id=2)
        # The filter still routes a reply to a bot prompt to the handler
        # (late/foreign replies must bypass generic text handlers); the
        # handler itself must ignore it.
        self.assertTrue(self.credentials._is_credential_reply(stranger))
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ) as mock_decode:
            self.credentials.handle_credential_reply(stranger)
        self.assertFalse(mock_decode.called)
        self.assertFalse(delivered)
        self.assertTrue(self.credentials._pending)
        # Even a wrong password from the stranger burns no attempt and
        # produces no notice.
        with patch.object(
            self.credentials, "decode", side_effect=DecodeFailure("AUTH_FAILED"),
        ) as mock_decode:
            self.credentials.handle_credential_reply(
                self._message(user=21, group=True, thread=50, password="wrong-pw", reply=prompt, message_id=3))
        self.assertFalse(mock_decode.called)
        self.assertEqual(next(iter(self.credentials._pending.values())).attempts, 0)
        self.bot.send_message.assert_not_called()
        # The owner can still answer afterwards.
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ):
            self.credentials.handle_credential_reply(
                self._message(user=20, group=True, thread=50, password="secret-pw", reply=prompt, message_id=4))
        self.assertEqual(len(delivered), 1)
        self.assertFalse(self.credentials._pending)

    def test_other_user_cannot_answer_hwid_request(self):
        original = self._message(user=20, group=True, thread=50)
        delivered = []
        with patch.object(self.credentials, "decode", side_effect=DecodeFailure("HWID_REQUIRED")):
            self.credentials.decode_and_reply(original, b"fixture-payload", suffix=None, deliver=delivered.append)
        prompt = self.prompts[-1]
        stranger = self._message(user=21, group=True, thread=50, password="some-hwid", reply=prompt, message_id=2)
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ) as mock_decode:
            self.credentials.handle_credential_reply(stranger)
        self.assertFalse(mock_decode.called)
        self.assertFalse(delivered)
        self.assertTrue(self.credentials._pending)
        with patch.object(
            self.credentials, "decode", return_value=DecodeResult('{"test": true}'),
        ) as mock_decode:
            self.credentials.handle_credential_reply(
                self._message(user=20, group=True, thread=50, password="owner-hwid", reply=prompt, message_id=3))
        self.assertEqual(mock_decode.call_args.kwargs["credentials"], {"hwid": "owner-hwid"})
        self.assertEqual(len(delivered), 1)
        self.assertFalse(self.credentials._pending)

    # -- wrong password: the ONLY failure that gets a message -----------

    def test_wrong_password_replies_with_attempts_left(self):
        original = self._message()
        results = [
            DecodeFailure("PASSWORD_REQUIRED"), DecodeFailure("AUTH_FAILED"), DecodeResult('{"test": true}'),
        ]
        delivered = []
        with patch.object(self.credentials, "decode", side_effect=results):
            self.credentials.decode_and_reply(original, b"payload", suffix=None, deliver=delivered.append)
            prompt = self.prompts[-1]
            self.credentials.handle_credential_reply(
                self._message(password="password wrong-pw", reply=prompt, message_id=2))
            self.assertFalse(delivered)
            self.bot.reply_to.assert_called_once()
            self.assertEqual(
                self._notice_texts(), ["Incorrect password. Try again — you have 2 attempts left."])
            self.assertTrue(self.credentials._pending)
            self.credentials.handle_credential_reply(
                self._message(password="secret-pw", reply=prompt, message_id=3))
        self.assertEqual(len(delivered), 1)
        self.assertFalse(self.credentials._pending)

    def test_wrong_password_last_attempt_notes_no_attempts_left(self):
        original = self._message()
        results = [DecodeFailure("PASSWORD_REQUIRED")] + [DecodeFailure("AUTH_FAILED")] * 3
        with patch.object(self.credentials, "decode", side_effect=results):
            self.credentials.decode_and_reply(original, b"payload", suffix=None, deliver=lambda result: None)
            prompt = self.prompts[-1]
            for index in (2, 3, 4):
                self.credentials.handle_credential_reply(
                    self._message(password="wrong-pw", reply=prompt, message_id=index))
        self.assertEqual(self._notice_texts(), [
            "Incorrect password. Try again — you have 2 attempts left.",
            "Incorrect password. Try again — you have 1 attempt left.",
            "Incorrect password. No attempts left. Send the file or link again to try again.",
        ])
        self.assertFalse(self.credentials._pending)

    def test_decode_failed_in_retry_stays_silent(self):
        original = self._message()
        results = [DecodeFailure("PASSWORD_REQUIRED"), DecodeFailure("DECODE_FAILED")]
        delivered = []
        with patch.object(self.credentials, "decode", side_effect=results):
            self.credentials.decode_and_reply(original, b"payload", suffix=None, deliver=delivered.append)
            prompt = self.prompts[-1]
            self.credentials.handle_credential_reply(
                self._message(password="secret-pw", reply=prompt, message_id=2))
        self.assertFalse(delivered)
        self.assertFalse(self.credentials._pending)
        self.bot.send_message.assert_not_called()

    def test_expiry_and_late_reply_stay_silent(self):
        original = self._message()
        prompt, delivered = self._pending_password_required(original)
        key, pending = next(iter(self.credentials._pending.items()))
        timer = pending.timer
        timer.function(*timer.args)  # simulate the 180 s Timer firing
        self.assertFalse(self.credentials._pending)
        self.bot.send_message.assert_not_called()
        self.credentials.handle_credential_reply(
            self._message(password="secret-pw", reply=prompt, message_id=2))
        self.bot.send_message.assert_not_called()
        self.assertFalse(delivered)

    def test_empty_value_after_keyword_stays_silent_and_keeps_pending(self):
        original = self._message()
        results = [DecodeFailure("PASSWORD_REQUIRED"), DecodeResult('{"test": true}')]
        delivered = []
        with patch.object(self.credentials, "decode", side_effect=results) as mock_decode:
            self.credentials.decode_and_reply(original, b"payload", suffix=None, deliver=delivered.append)
            prompt = self.prompts[-1]
            self.credentials.handle_credential_reply(
                self._message(password="password:", reply=prompt, message_id=2))
            self.assertEqual(mock_decode.call_count, 1)  # no decode attempted
            self.bot.send_message.assert_not_called()
            self.assertTrue(self.credentials._pending)
            self.credentials.handle_credential_reply(
                self._message(password="secret-pw", reply=prompt, message_id=3))
        self.assertEqual(len(delivered), 1)
        self.assertFalse(self.credentials._pending)

    # -- caption as password (files) ------------------------------------

    def test_caption_with_keyword_decodes_without_prompt(self):
        payload, expected = self._xveon_payload(password="caption-pw-1")
        self.bot.download_file.return_value = payload
        original = self._message(message_id=1, caption="password caption-pw-1")
        original.document.file_name = "profile.xveon"
        self.documents.process_received_file(original)
        self.assertEqual(len(self.prompts), 0)
        self.assertEqual(len(self.sent), 1)
        _, _, out = self.sent[0][1].partition("\n```json\n")
        self.assertEqual(json.loads(out.removesuffix("```\n"))["config"], expected)
        self.bot.send_message.assert_not_called()

    def test_caption_bare_value_and_spanish_keyword_decode(self):
        for caption in ("caption-pw-1", "contraseña: caption-pw-1"):
            with self.subTest(caption=caption):
                payload, expected = self._xveon_payload(password="caption-pw-1")
                self.bot.download_file.return_value = payload
                original = self._message(message_id=1, caption=caption)
                original.document.file_name = "profile.xveon"
                self.documents.process_received_file(original)
                self.assertEqual(len(self.prompts), 0)
                _, _, out = self.sent[-1][1].partition("\n```json\n")
                self.assertEqual(json.loads(out.removesuffix("```\n"))["config"], expected)
        self.bot.send_message.assert_not_called()

    def test_caption_wrong_password_prompts_with_two_attempts_left(self):
        payload, _ = self._xveon_payload(password="caption-pw-1")
        self.bot.download_file.return_value = payload
        original = self._message(message_id=1, caption="password wrong-caption")
        original.document.file_name = "profile.xveon"
        self.documents.process_received_file(original)
        self.assertEqual(len(self.prompts), 1)
        self.assertEqual(len(self.sent), 0)
        self.assertEqual(
            self._notice_texts(), ["Incorrect password. Try again — you have 2 attempts left."])
        prompt = self.prompts[-1]
        self.credentials.handle_credential_reply(
            self._message(password="caption-pw-1", reply=prompt, message_id=2))
        self.assertEqual(len(self.sent), 1)
        self.assertFalse(self.credentials._pending)

    def test_no_caption_prompts_as_usual(self):
        payload, _ = self._xveon_payload(password="caption-pw-1")
        self.bot.download_file.return_value = payload
        original = self._message(message_id=1)
        original.document.file_name = "profile.xveon"
        self.documents.process_received_file(original)
        self.assertEqual(len(self.prompts), 1)
        self.assertEqual(len(self.sent), 0)
        self.bot.send_message.assert_not_called()

    def test_file_without_password_never_tries_caption(self):
        payload, expected = self._xveon_payload()
        self.bot.download_file.return_value = payload
        original = self._message(message_id=1, caption="password something")
        original.document.file_name = "profile.xveon"
        calls = []
        real_decode = self.credentials.decode

        def spy(*args, **kwargs):
            calls.append(kwargs)
            return real_decode(*args, **kwargs)

        with patch.object(self.credentials, "decode", side_effect=spy):
            self.documents.process_received_file(original)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("credentials", calls[0])
        self.assertEqual(len(self.prompts), 0)
        self.assertEqual(len(self.sent), 1)
        _, _, out = self.sent[0][1].partition("\n```json\n")
        self.assertEqual(json.loads(out.removesuffix("```\n"))["config"], expected)


if __name__ == "__main__":
    unittest.main()
