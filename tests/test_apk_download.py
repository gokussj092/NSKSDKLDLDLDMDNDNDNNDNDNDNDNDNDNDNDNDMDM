"""Tests for the bot APK -> /apk-descarga/<token> temporary download link."""
from __future__ import annotations

import hashlib
import importlib
import io
import json
import sys
import types
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from spdecode.apk_download import (
    DEFAULT_TTL_SECONDS,
    MAX_APK_BYTES,
    TOKEN_RE,
    ApkDownloadError,
    cleanup_expired,
    download_url,
    read_entry,
    regenerate,
    download_telegram_file,
    resolve_local_bot_api_path,
    store_apk,
    store_apk_file,
    validate_apk,
)

NOW = 1_800_000_000


def apk_bytes(marker: bytes = b"payload") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
        archive.writestr("classes.dex", marker)
    return buffer.getvalue()


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_store_creates_token_pair_with_metadata(self):
        payload = apk_bytes()
        entry = store_apk(self.root, payload, "Mi App.apk", now=NOW)
        self.assertRegex(entry["token"], TOKEN_RE)
        self.assertEqual(entry["fileName"], "Mi App.apk")
        self.assertEqual(entry["size"], len(payload))
        self.assertEqual(entry["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(entry["createdAt"], NOW)
        self.assertEqual(entry["expiresAt"], NOW + DEFAULT_TTL_SECONDS)
        self.assertEqual((self.root / f"{entry['token']}.apk").read_bytes(), payload)
        stored = json.loads((self.root / f"{entry['token']}.json").read_text())
        self.assertNotIn("token", stored)
        self.assertEqual(
            download_url("https://spdecode.xyz/", entry["token"]),
            f"https://spdecode.xyz/apk-descarga/{entry['token']}",
        )

    def test_tokens_are_unique_and_long(self):
        tokens = {store_apk(self.root, apk_bytes(bytes([i])), "a.apk", now=NOW)["token"]
                  for i in range(5)}
        self.assertEqual(len(tokens), 5)
        self.assertTrue(all(len(token) == 43 for token in tokens))

    def test_rejects_non_apk(self):
        for payload, name in [
            (apk_bytes(), "app.zip"),
            (apk_bytes(), "app"),
            (b"not a zip", "app.apk"),
            (b"", "app.apk"),
        ]:
            with self.assertRaises(ApkDownloadError):
                validate_apk(payload, name)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("readme.txt", "no manifest")
        with self.assertRaises(ApkDownloadError) as ctx:
            validate_apk(buffer.getvalue(), "renamed.apk")
        self.assertEqual(ctx.exception.code, "NOT_APK")

    def test_size_cap_is_the_existing_150mb(self):
        self.assertEqual(MAX_APK_BYTES, 150 * 1000 * 1000)
        with self.assertRaises(ApkDownloadError) as ctx:
            validate_apk(apk_bytes(), "a.apk", max_bytes=10)
        self.assertEqual(ctx.exception.code, "TOO_LARGE")

    def test_filename_is_basename_only(self):
        entry = store_apk(self.root, apk_bytes(), "../../etc/evil.apk", now=NOW)
        self.assertEqual(entry["fileName"], "evil.apk")

    def test_cleanup_removes_only_expired(self):
        old = store_apk(self.root, apk_bytes(b"old"), "old.apk",
                        now=NOW - DEFAULT_TTL_SECONDS - 1)
        fresh = store_apk(self.root, apk_bytes(b"new"), "new.apk", now=NOW)
        # store_apk already cleaned the expired one before writing fresh.
        self.assertFalse((self.root / f"{old['token']}.apk").exists())
        self.assertTrue((self.root / f"{fresh['token']}.apk").exists())
        self.assertEqual(cleanup_expired(self.root, now=NOW), 0)
        self.assertEqual(
            cleanup_expired(self.root, now=NOW + DEFAULT_TTL_SECONDS + 1), 1)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_regenerate_invalidates_old_token_and_restarts_expiry(self):
        entry = store_apk(self.root, apk_bytes(), "a.apk", now=NOW)
        later = NOW + 3600
        renewed = regenerate(self.root, entry["token"], now=later)
        self.assertNotEqual(renewed["token"], entry["token"])
        self.assertEqual(renewed["expiresAt"], later + DEFAULT_TTL_SECONDS)
        self.assertIsNone(read_entry(self.root, entry["token"]))
        self.assertFalse((self.root / f"{entry['token']}.apk").exists())
        self.assertTrue((self.root / f"{renewed['token']}.apk").exists())

    def test_regenerate_rejects_unknown_expired_and_traversal(self):
        entry = store_apk(self.root, apk_bytes(), "a.apk", now=NOW)
        with self.assertRaises(ApkDownloadError):
            regenerate(self.root, "A" * 43, now=NOW)
        with self.assertRaises(ApkDownloadError):
            regenerate(self.root, entry["token"],
                       now=NOW + DEFAULT_TTL_SECONDS + 1)
        with self.assertRaises(ApkDownloadError):
            regenerate(self.root, "../" + "A" * 40, now=NOW)
        self.assertIsNone(read_entry(self.root, "../../etc/passwd"))


class HandlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bot = Mock()
        self.bot.message_handler.side_effect = lambda **kwargs: (lambda fn: fn)
        self.settings = SimpleNamespace(
            admins={20, 21}, owner_telegram_id=20, apk_download_dir=self.root,
            apk_download_base_url="https://spdecode.xyz",
            apk_download_ttl_days=7,
            telegram_bot_api_dir=self.root / "telegram-bot-api",
        )
        runtime = types.SimpleNamespace(bot=self.bot, settings=self.settings)
        patcher = patch.dict(sys.modules, {"spdecode.runtime": runtime})
        patcher.start()
        self.addCleanup(patcher.stop)
        sys.modules.pop("spdecode.handlers.apk_download", None)
        self.handler = importlib.import_module("spdecode.handlers.apk_download")
        self.payload = apk_bytes()
        self.bot.get_file.return_value = SimpleNamespace(file_path="documents/a.apk")
        self.bot.download_file.return_value = self.payload

    def message(self, user_id=20, name="app.apk", size=None, reply_to=None):
        return SimpleNamespace(
            chat=SimpleNamespace(id=99, type="private"),
            from_user=SimpleNamespace(id=user_id),
            message_thread_id=None,
            document=SimpleNamespace(
                file_id="file-1", file_name=name,
                file_size=len(self.payload) if size is None else size),
            reply_to_message=reply_to,
        )

    def replies(self):
        return [call.args[1] for call in self.bot.reply_to.call_args_list]

    def test_owner_apk_gets_exclusive_link(self):
        self.handler.handle_apk_document(self.message())
        (reply,) = self.replies()
        self.assertIn("https://spdecode.xyz/apk-descarga/", reply)
        token = reply.split("/apk-descarga/")[1].split()[0].strip()
        self.assertRegex(token, TOKEN_RE)
        self.assertEqual((self.root / f"{token}.apk").read_bytes(), self.payload)

    def test_other_admin_and_group_apk_are_ignored(self):
        self.handler.handle_apk_document(self.message(user_id=21))
        group = self.message(); group.chat.type = "supergroup"
        self.handler.handle_apk_document(group)
        self.bot.reply_to.assert_not_called()
        self.bot.download_file.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_oversized_declared_apk_is_rejected_before_download(self):
        self.handler.handle_apk_document(
            self.message(size=MAX_APK_BYTES + 1))
        self.bot.download_file.assert_not_called()
        self.assertIn("150 MB", self.replies()[0])

    def test_invalid_apk_is_rejected(self):
        self.bot.download_file.return_value = b"not a zip"
        self.handler.handle_apk_document(self.message())
        self.assertIn("no es un APK válido", self.replies()[0])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_link_command_regenerates_and_kills_old_token(self):
        self.handler.handle_apk_document(self.message())
        first = self.replies()[0].split("/apk-descarga/")[1].split()[0]
        command = self.message()
        command.document = None
        self.handler.handle_link_command(command)
        second = self.replies()[1].split("/apk-descarga/")[1].split()[0]
        self.assertNotEqual(first, second)
        self.assertFalse((self.root / f"{first}.apk").exists())
        self.assertTrue((self.root / f"{second}.apk").exists())

    def test_link_command_replying_to_apk_stores_it(self):
        command = self.message(reply_to=self.message())
        command.document = None
        self.handler.handle_link_command(command)
        self.assertIn("/apk-descarga/", self.replies()[0])

    def test_link_command_non_owner_and_without_apk(self):
        command = self.message(user_id=7)
        command.document = None
        self.handler.handle_link_command(command)
        self.assertIn("propietario", self.replies()[0])
        command = self.message()
        command.document = None
        self.handler.handle_link_command(command)
        self.assertIn("Envía un APK", self.replies()[1])


    def test_local_bot_api_absolute_path_streams_from_disk(self):
        source = self.root.parent / "telegram-local.apk"
        source.write_bytes(self.payload)
        self.bot.get_file.return_value = SimpleNamespace(file_path=str(source))
        self.handler.handle_apk_document(self.message(size=60 * 1000 * 1000))
        self.bot.download_file.assert_not_called()
        self.assertIn("/apk-descarga/", self.replies()[0])

    def test_local_bot_api_container_path_maps_to_host_mount(self):
        # Regression (2026-12-15): forwarded 38/71 MB APKs were rejected as
        # "no es un APK válido" because getFile returned the in-container
        # path /var/lib/telegram-bot-api/<token>/documents/... and the bot,
        # running on the host, opened it verbatim and found nothing.
        host_file = (self.settings.telegram_bot_api_dir
                     / "123456:fake-token" / "documents" / "file_7.apk")
        host_file.parent.mkdir(parents=True)
        host_file.write_bytes(self.payload)
        self.bot.get_file.return_value = SimpleNamespace(
            file_path="/var/lib/telegram-bot-api/123456:fake-token"
                      "/documents/file_7.apk")
        self.handler.handle_apk_document(
            self.message(name="com.swiftunnel.apk", size=71_900_000))
        self.bot.download_file.assert_not_called()
        reply = self.replies()[0]
        self.assertIn("/apk-descarga/", reply)
        token = reply.split("/apk-descarga/")[1].split()[0].strip()
        self.assertEqual((self.root / f"{token}.apk").read_bytes(), self.payload)

    def test_local_bot_api_missing_file_is_not_called_invalid_apk(self):
        self.bot.get_file.return_value = SimpleNamespace(
            file_path="/var/lib/telegram-bot-api/123456:fake-token"
                      "/documents/missing.apk")
        self.handler.handle_apk_document(self.message(size=38_100_000))
        reply = self.replies()[0]
        self.assertNotIn("no es un APK válido", reply)
        self.assertIn("servidor local", reply)


class LocalBotApiPathTests(unittest.TestCase):
    def test_resolver_maps_container_prefix_and_rejects_traversal(self):
        with TemporaryDirectory() as tmp:
            host = Path(tmp)
            self.assertEqual(
                resolve_local_bot_api_path(
                    "/var/lib/telegram-bot-api/tok/documents/a.apk",
                    host_dir=host),
                host / "tok" / "documents" / "a.apk")
            self.assertIsNone(resolve_local_bot_api_path(
                "/var/lib/telegram-bot-api/../etc/passwd", host_dir=host))
            self.assertIsNone(resolve_local_bot_api_path(
                "documents/a.apk", host_dir=host))
            # Non-container absolute paths pass through unchanged.
            self.assertEqual(
                resolve_local_bot_api_path("/tmp/a.apk", host_dir=host),
                Path("/tmp/a.apk"))

    def test_store_apk_file_missing_source_has_distinct_code(self):
        with TemporaryDirectory() as tmp:
            with self.assertRaises(ApkDownloadError) as ctx:
                store_apk_file(Path(tmp), Path(tmp) / "missing.apk", "a.apk")
            self.assertEqual(ctx.exception.code, "SOURCE_NOT_FOUND")



class DownloadTelegramFileTests(unittest.TestCase):
    def test_local_container_path_reads_host_mount(self):
        with TemporaryDirectory() as tmp:
            host = Path(tmp)
            target = host / "tok" / "photos" / "file_1.jpg"
            target.parent.mkdir(parents=True)
            target.write_bytes(b"IMG")
            bot = Mock()
            bot.get_file.return_value = SimpleNamespace(
                file_path="/var/lib/telegram-bot-api/tok/photos/file_1.jpg")
            bot.download_file.side_effect = AssertionError(
                "local paths must not go through download_file")
            self.assertEqual(
                download_telegram_file(bot, "fid", host_dir=host), b"IMG")

    def test_cloud_relative_path_uses_download_file(self):
        bot = Mock()
        bot.get_file.return_value = SimpleNamespace(
            file_path="photos/file_2.jpg")
        bot.download_file.return_value = b"CLOUD"
        self.assertEqual(download_telegram_file(bot, "fid"), b"CLOUD")
        bot.download_file.assert_called_once_with("photos/file_2.jpg")


if __name__ == "__main__":
    unittest.main()
