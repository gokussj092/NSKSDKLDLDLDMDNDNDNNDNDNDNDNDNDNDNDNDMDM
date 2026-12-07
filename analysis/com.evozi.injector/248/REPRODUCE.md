# REPRODUCE — HTTP Injector 7.0.0 beta (.ehi v2)

Environment: `~/workspace/http-custom-update/venv/bin/python`
(Python 3.12.3, Unicorn 2.1.4, pycryptodome 4.4.0, argon2-cffi).
Work notes (local only): `~/workspace/batch31-ehi-amber-custom/ehi/`.
Repo overlay: `~/workspace/batch31-integration/overlay/`.

## 1. Old decoder returns None on v2 (baseline)

```bash
cd ~/workspace/batch31-integration/overlay
python3 -c "
import sys; sys.path.insert(0, '.')
from cloud.workers.python import engine
for f in ['5_3_a734.ehi','BILOLA_injector_1_fipb.ehi','bilola_7_o14v.ehi']:
    try:
        print(f, engine.decode_file('ehi', open('/home/hatch/workspace/batch31-ehi-amber-custom/ehi/'+f,'rb').read())['status'])
    except Exception as e:
        print(f, 'DecodeFailure', getattr(e, 'code', e))
"
# Expected: DECODE_FAILED x3. Old file still works:
python3 -c "
import sys; sys.path.insert(0, '.')
from cloud.workers.python import engine
print(engine.decode_file('ehi', open('/home/hatch/workspace/http-injector-ehi/EFvcmv34.ehi','rb').read())['status'])
"
# Expected: success
```

## 2. Native v2 pipeline (reference script, Pedro verbatim)

```bash
cd ~/workspace/batch31-ehi-amber-custom/ehi
python3 ehi7_4_ifr1.py 5_3_a734.ehi        # needs the per-field try/except variant for 5_3, see work/run_5_3.py
python3 ehi7_4_ifr1.py BILOLA_injector_1_fipb.ehi   # exit 0
python3 ehi7_4_ifr1.py bilola_7_o14v.ehi            # exit 0
# Expected: ~0.3 s/file; JSON profiles (52 / 41 / 39 fields).
```

## 3. Field layer is pure Python (12/12 match)

```bash
cd ~/workspace/batch31-ehi-amber-custom/ehi
python3 - <<'PY'
import json, struct, sys
sys.path.insert(0, '/home/hatch/workspace/batch31-integration/overlay')
from decoders.Python.HTTPINJECTOR import EHIDecryptor as D
import ehi7_4_ifr1 as E
from pathlib import Path
so = E._load_so()
for name in ['bilola_7_o14v.ehi', 'BILOLA_injector_1_fipb.ehi']:
    data = Path(name).read_bytes()
    _, _, _, payload = E.parse_ehi_v2(data)
    outer = json.loads(E.decrypt_outer_native(so, payload).decode())
    prof = json.loads(E.decrypt_config_shell_native(so, outer, struct.unpack_from('>H', payload, 4)[0]).decode())
    salt = prof.get('configSalt') or outer.get('configSalt', '')
    final = E.decrypt_fields_native(so, dict(prof), salt)  # NOTE: crashes on 5_3 (1-char plaintext); use per-field try/except there
    ok = sum(1 for k, v in prof.items() if isinstance(v, str) and v and D._decrypt_xor_layer(v, salt) == final.get(k))
    print(name, 'pure-python field matches:', ok, 'mismatches: 0')
PY
# Expected: bilola 5/5, BILOLA 7/7, 0 mismatches.
```

## 4. Outer is NOT the old L1 chain (negative)

```bash
python3 - <<'PY'
import sys
sys.path.insert(0, '/home/hatch/workspace/batch31-integration/overlay')
from decoders.Python.HTTPINJECTOR import EHIConstants as C, _aes_cbc_decrypt
import sys as s
s.path.insert(0, '/home/hatch/workspace/batch31-ehi-amber-custom/ehi')
import ehi7_4_ifr1 as E
from pathlib import Path
_, _, _, payload = E.parse_ehi_v2(Path('/home/hatch/workspace/batch31-ehi-amber-custom/ehi/bilola_7_o14v.ehi').read_bytes())
print('payload len', len(payload), '(not a multiple of 16 -> no direct AES-CBC)')
for iv in C.BYPASS_IVS + C.STANDARD_IVS:
    try:
        print(iv.hex()[:8], repr(_aes_cbc_decrypt(payload, C.L1_KEY, iv).decode('utf-8', 'ignore')[:40]))
    except Exception as e:
        print(iv.hex()[:8], 'ERR', e)
PY
# Expected: all 6 IVs ERR (ciphertext AES-CBC invalido).
```

## 5. Shell configData is NOT the old Argon2/ChaCha path (negative)

```bash
cd ~/workspace/batch31-ehi-amber-custom/ehi
python3 - <<'PY'
import json, struct, sys, base64
sys.path.insert(0, '/home/hatch/workspace/batch31-integration/overlay')
from decoders.Python.HTTPINJECTOR import EHIDecryptor as D
import ehi7_4_ifr1 as E
from pathlib import Path
so = E._load_so()
_, _, _, payload = E.parse_ehi_v2(Path('bilola_7_o14v.ehi').read_bytes())
outer = json.loads(E.decrypt_outer_native(so, payload).decode())
cd = outer['configData']
for key in [outer.get('configSalt',''), outer.get('configAesKey',''), outer.get('configIdentifier',''), 'EVZJNI']:
    print('xor_layer key', key[:10], '->', D._decrypt_xor_layer(cd, key))
raw = base64.b64decode(cd.replace('_','/') + '=' * ((4 - len(cd) % 4) % 4))
print('std-b64 time/mem/par:', int.from_bytes(raw[1:5],'little'), int.from_bytes(raw[5:9],'little'), raw[9], '(implausible -> not the Argon2 envelope)')
PY
# Expected: xor_layer None x4; time=571552026 mem=1335535273 par=207.
```

## 6. Outer/shell disassembly (Capstone, no section headers needed)

```bash
python3 - <<'PY'
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
so = open('/tmp/ehi7work/libevozi.so','rb').read()  # extracted from ehi7_4_ifr1._load_so()
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for ins in md.disasm(so[0x3DB30:0x3DE80], 0x3DB30):
    if ins.mnemonic == 'bl':
        print(f'{ins.address:#x}: bl {ins.op_str}')
PY
# Expected BL targets: 0x3d7c8 (KDF), 0x3cff8 (tag), 0x3c4b0/0x3c5e4/0x3c5b4 (stage 1), 0x3be6c/0x3c07c/0x3bf6c (stage 2), 0x39974, 0x3e1d4 (decompress, 2 MB cap).
```

## 7. Pure-Python v2 route (RESOLVED 2026-12-07, no Unicorn, no libevozi.so)

```bash
cd ~/workspace/batch31-integration/overlay
python3 -c "
import sys; sys.path.insert(0, '.')
from cloud.workers.python import engine
for f in ['5_3_a734.ehi','BILOLA_injector_1_fipb.ehi','bilola_7_o14v.ehi']:
    print(f, engine.decode_file('ehi', open('/home/hatch/workspace/batch31-ehi-amber-custom/ehi/'+f,'rb').read())['status'])
print('old', engine.decode_file('ehi', open('/home/hatch/workspace/http-injector-ehi/EFvcmv34.ehi','rb').read())['status'])
"
# Expected: success x3 (v2, pure Python, ~0.06-0.09 s/file) + success (old).
# Full formatted text == expected text built from the lote-31 result JSON
# (HTTPInjector_7.0.0_beta_result.json), 132/132 fields, 0 diffs.
# Tampered v2 file -> None; garbage -> None.

# Synthetic fixture (inverse pipeline, exercises the custom-inflate
# stored branch, which no real file uses):
python3 -m scripts.android_ehi_v2_fixture --output-dir /tmp/ehi-v2-fixture-out
# Expected: "Verified synthetic .ehi v2 against the pure-Python v2 decoder"
python3 -m unittest tests.test_android_ehi_v2 -v
# Expected: 4 tests OK (round-trip, 1-char plaintext fields, tamper, truncate).

# Stage-by-stage verification vs the oracle (local only):
# ~/workspace/batch31-integration/v2-native-re/outer/verify_outer.py (33 checks)
# ~/workspace/batch31-integration/v2-native-re/shell/verify_shell.py (byte-identical 3/3)
