# Reproduce
python3 decoders/Python/apps/MehafVPN/MehafVPN.py --url --fields
python3 decoders/Python/apps/MehafVPN/MehafVPN_archivos.py --self-test
python3 -m pytest tests/test_mehaf_vpn.py -q
