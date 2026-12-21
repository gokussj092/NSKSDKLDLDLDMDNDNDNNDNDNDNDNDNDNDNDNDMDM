# Reproduce

Broker: downloadBoostVpn in cloud/web/lib/server-vpn-provider.mjs with
SPDECODE_BOOST_ANDROID_ID set (private tokens.env). Worker validation:
decoders/Python/apps/BOOST/boost.py decode_catalog/stats.
Synthetic tests: tests/test_cat164_boost.py and the BOOST cases in
cloud/web/tests/cat164-tanda.test.mjs.
