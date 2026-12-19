"""Cloud client classification and backend-only Server VPN handoff contracts."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
JAVA=ROOT/"android/app/src/main/java/com/ghostdeveloper/spdecode"
GRADLE=ROOT/"android/app/build.gradle.kts"
LOCALES=("values","values-es","values-fr","values-de","values-in",
         "values-pt-rBR","values-ru","values-fa","values-ar",
         "values-tr","values-vi","values-hi","values-ja","values-it")

class CloudUserErrorsContracts(unittest.TestCase):
    def test_qa_build_requires_play_only_when_server_policy_demands_it(self):
        source=(JAVA/"cloud/CloudDecodeClient.kt").read_text("utf-8")
        self.assertIn('val playRequired = challenge.optBoolean("integrityRequired", true)',source)
        self.assertIn('if (playRequired && BuildConfig.SPDECODE_QA_BUILD)',source)
        self.assertIn('CloudRequestProof.attest(',source)
        self.assertNotIn('CloudQaMemory.get()',source)
        self.assertIn('cloudClient.inspectHcRequirements(preview,',(JAVA/"MainActivity.kt").read_text("utf-8"))
        self.assertIn('"HWID_PASSWORD_REQUIRED"->true to true',source)

    def test_bounded_status_and_no_transport_details_in_dialogs(self):
        source=(JAVA/"cloud/CloudUserErrors.kt").read_text("utf-8")
        for code in ("UNAUTHORIZED","INTEGRITY_REJECTED","QA_ACCESS_DENIED","ENGINE_TIMEOUT",
                     "RATE_LIMITED","PASSWORD_REQUIRED","HWID_REQUIRED","HWID_PASSWORD_REQUIRED",
                     "AUTH_FAILED","UNSUPPORTED_FORMAT","SERVICE_MAINTENANCE","CLOUD_QA_CODE_REQUIRED",
                     "CLOUD_NATIVE_NETWORK_UNAVAILABLE"):
            self.assertIn(code,source)
        for status in (401,403,404,408,409,413,422,429,500,502,503,504):
            self.assertRegex(source,r"\b"+str(status)+r"\b")
        self.assertIn('R.string.cloud_failure_offline',source)
        self.assertNotIn('cause.toString()',source)
        self.assertNotIn('cause.stackTrace',source)

    def test_all_supported_locales_define_exact_same_error_keys(self):
        reference=None
        for locale in LOCALES:
            location=ROOT/"android/app/src/main/res"/locale/"cloud_error_strings.xml"
            root=ET.parse(location).getroot()
            strings={child.attrib["name"]:child.text or "" for child in root}
            self.assertTrue(all(strings.values()),locale)
            self.assertTrue(all(k.startswith(("cloud_failure_","cloud_password_")) for k in strings),locale)
            if reference is None:reference=set(strings)
            self.assertEqual(reference,set(strings),locale)
        self.assertGreaterEqual(len(reference),27)
        self.assertIn('cloud_failure_maintenance',reference)

    def test_generic_password_and_npvs_notices_do_not_become_client_errors(self):
        source=(JAVA/"MainActivity.kt").read_text("utf-8")
        policy=(JAVA/"cloud/CloudCredentialPolicy.kt").read_text("utf-8")
        mapped=(JAVA/"cloud/CloudUserErrors.kt").read_text("utf-8")
        screen=(JAVA/"SpDecodeApp.kt").read_text("utf-8")
        queue=(JAVA/"BatchImportQueue.kt").read_text("utf-8")
        client=(JAVA/"cloud/CloudDecodeClient.kt").read_text("utf-8")
        self.assertIn('code=="AUTH_FAILED" && submittedPassword && !submittedHwid',policy)
        self.assertIn('npvsProtectionNotice(code,format)',mapped)
        self.assertIn('CloudCredentialPolicy.expectedCredentialResponse(failure.code)',client)
        self.assertIn('messageIsCredentialNotice=true',source)
        self.assertIn('singleCredentialNotice!=null->singleCredentialNotice',source)
        self.assertIn('passwordSubmitted=password!=null',source)
        self.assertIn('isExpectedFailure:(Exception)->Boolean={false}',queue)
        self.assertIn('if(!isExpectedFailure(failure))',queue)
        # C0 SpDecodeApp remains frozen. Cloud-only generated sources receive
        # noticeOnly through Gradle rather than changing protected UI files.
        generated=GRADLE.read_text("utf-8")
        self.assertIn('if(!noticeOnly) TextButton',generated)
        self.assertIn('R.string.cloud_failure_notice_title',generated)
        self.assertIn('noticeOnly=messageIsCredentialNotice',generated)
        for locale in LOCALES:
            location=ROOT/"android/app/src/main/res"/locale/"cloud_error_strings.xml"
            resources={node.attrib["name"]:(node.text or "") for node in ET.parse(location).getroot()}
            self.assertTrue(resources["cloud_failure_notice_title"])
            self.assertTrue(resources["cloud_failure_password_incorrect"])
            self.assertTrue(resources["cloud_failure_private_key"])
            self.assertTrue(resources["cloud_failure_npvs_unsupported"])
            self.assertNotIn("modified",resources["cloud_failure_password_incorrect"].lower())

    def test_cloud_messages_are_used_without_touching_legacy_app_ui(self):
        source=(JAVA/"MainActivity.kt").read_text("utf-8")
        self.assertGreaterEqual(source.count("CloudUserErrors.message"),4)
        generated=GRADLE.read_text("utf-8")
        self.assertIn("cloudFailureMessages",generated)
        self.assertIn("cloud_failure_notice_title",generated)
        self.assertIn("CloudUserErrors.message",generated)
        manifest=ET.parse(ROOT/"android/app/src/main/AndroidManifest.xml").getroot()
        android_name="{http://schemas.android.com/apk/res/android}name"
        declared={item.attrib.get(android_name) for item in manifest.findall("uses-permission")}
        # Permission inventory grew when secure native Cloud + biometric
        # unlock were introduced; neither permission is a decoder route.
        self.assertEqual(declared,{
            "android.permission.USE_BIOMETRIC",
            "android.permission.INTERNET",
            # AD_ID: declared so Play does not zero the advertising ID
            # (ads monetization); matches the Play Console declaration.
            "com.google.android.gms.permission.AD_ID",
        })
        # The Cloud build replaces src/main with src/cloud manifest, so
        # AD_ID must be explicit there too or Play warns it is missing
        # and zeroes the advertising ID on Android 13+.
        cloud_manifest=ET.parse(ROOT/"android/app/src/cloud/AndroidManifest.xml").getroot()
        cloud_declared={item.attrib.get(android_name) for item in cloud_manifest.findall("uses-permission")}
        self.assertIn("com.google.android.gms.permission.AD_ID",cloud_declared)

    def test_server_vpn_handoff_has_no_client_decoder_work(self):
        guide=(ROOT/"docs/cloud/SERVER_VPN_NEXT_CHAT_GUIDE.md").read_text("utf-8")
        self.assertIn("decoders/Python/apps/",guide)
        self.assertIn("catalog_vpn_bridge.py",guide)
        self.assertIn("backend Cloud",guide)
        self.assertIn("No modifiques el diseño Android",guide)
        self.assertIn("No incluir en el APK métodos de descifrado",guide)
        self.assertIn("ajustar exclusivamente carga",guide)

if __name__=="__main__":
    unittest.main()
