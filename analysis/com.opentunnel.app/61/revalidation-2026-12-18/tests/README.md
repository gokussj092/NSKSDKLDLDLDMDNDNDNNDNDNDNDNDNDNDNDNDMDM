# Tests

Staging synthetic tests live in
`decoders/Python/apps/OpenTunnel/test_opentunnel.py` (legacy
round-trip, public shape, merge created vs internal_error mirror).
Repo suites to run at integration: `tests/test_opentunnel.py`,
`cloud/web/tests/opentunnel-credentials.test.mjs` (+ new
internal_error case), `tests/test_android_ssh_accounts_ui.py`.
