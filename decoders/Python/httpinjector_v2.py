"""HTTP Injector 7.0.0 beta (.ehi v2) — pure-Python reimplementation.

Native route RE (libevozi.so 0x3DB30 outer envelope + 0x378B8 config
shell), verified byte-identical against the native decoder on 3 real
.ehi files (see analysis/com.evozi.injector/248/). Pure Python
standard library only: no Unicorn, no native library embedded.

Pipeline:
    .ehi file -> parse header (magic "ehi", version 2, code 248)
             -> outer envelope 0x3DB30 (KDF + HMAC tag + custom AES-like
                stage 1 + custom ARX stage 2 + XXTEA + custom deflate)
                -> outer JSON (configAesKey, configIdentifier,
                   configSalt, configData, ...)
             -> shell 0x378B8 (lockModes gate + custom-b64 alphabet
                derived per key_id+salt + keys96 + ctx MAC + the same
                0x3DB30 envelope with the derived key)
                -> inner profile JSON
             -> field layer (reverse + custom b64 + hex + XOR with
                configSalt; see decoders/Python/HTTPINJECTOR.py)
                -> profile fields

Public entry points (used by decoders/Python/HTTPINJECTOR.py):
    decrypt_outer(payload, key) -> bytes
        payload: bytes after the .ehi file header.
        key: publisher certificate in Base64, as bytes
             (PUBLISHER_CERT_B64 below; public certificate material,
             passed as a constant like the other static keys of the
             old decoder, never a user credential).
    decrypt_config_shell(outer, key_id) -> bytes
        outer: dict (or JSON str/bytes) of the outer JSON.
        key_id: int 0..15 (0 in all verified files).
    Both raise EHIv2DecryptError (ValueError) on malformed input or
    a tag mismatch. Unverified branches (lockModes "expiry" time
    check, "anti_root", chunk_count != 0, stored/fixed inflate
    blocks) fail closed, never silently.

Constants below are algorithm constants captured from the library
(labels, base secret, S-box tables), the same kind of constant as
an AES S-box table or the old decoder's L1/L2 keys.
"""

import base64
import hashlib
import hmac as _hmac
import json
import struct
import time

PUBLISHER_CERT_B64 = b"HQtE++2zpVC/+pTUo0REitSmsGM="

import base64
import hashlib
import hmac as _hmac
import struct

# ---------------------------------------------------------------------------
# Constants (addresses are VAs in libevozi.so)
# ---------------------------------------------------------------------------

# 16-byte label used as the HMAC key that derives the base secret's PRK.
# .so bytes at VA 0x6145.
_LABEL_SEED = bytes.fromhex("ffd569f498287614f74cc157b868b779")

# 32-byte base secret. It is stored obfuscated in the library (32 bytes at
# VA 0x6124 + 1 byte 0x7c, decoded by 0x3df18); the value below is the
# deobfuscated constant, verified byte-for-byte against the native decoder.
_BASESECRET = bytes.fromhex(
    "f0f3791d4f12230e103d756f2030c2ac9291ab95ec55d73a52041f57e68428fa")

# HKDF-Expand info labels (16 bytes each, VA 0x60b4..0x6114), one per KDF field.
_LABELS = [
    bytes.fromhex("fcdb8a14b1e3b3e26ff9dd01c4261cad"),  # [0x00:0x10] XXTEA key
    bytes.fromhex("9b2f2b30d038797605a61c53480aa2e6"),  # [0x10:0x20] stage-2 key
    bytes.fromhex("ca0f41a72180e669a04ad4a16601531e"),  # [0x20:0x30] stage-2 IV
    bytes.fromhex("18d068d610fbd9ff63841a647513e480"),  # [0x30:0x50] stage-1 key
    bytes.fromhex("4c8051dbf90d6c260fdecc114a6d6736"),  # [0x50:0x60] stage-1 IV
    bytes.fromhex("0860edb11e632c37326c1b65697caab8"),  # [0x60:0x80] tag HMAC key
    bytes.fromhex("3e44a1c79f5208bbd76d2085f13c7e94"),  # delta + key permutation
]

# XOR constant applied to the XXTEA delta word (0x3d7c8).
_DELTA_XOR = 0x8BD92B88

# Stage-1 S-box tables: 16 entries x 275 bytes (256-byte S-box + 19 bytes of
# per-key_id round constants at +0x100). Captured from the library
# (0x3c8c0 output); identical across all verified files.
_S1_TABLES = base64.b64decode(
    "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"
    "H5nQcIFimIhDKM8=")
assert len(_S1_TABLES) == 16 * 0x113

# Stage-2 S-box tables: 16 entries x 400 bytes (256-byte S-box + 4 u32 at
# +0x100 + 128-byte second table at +0x110). Captured from the library
# (0x3c178 output); identical across all verified files.
_S2_TABLES = base64.b64decode(
    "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"
    "0/DWoTYf2sQSkqrVU35GkQ==")
assert len(_S2_TABLES) == 16 * 0x190

# Decompression cap (0x3e1d4 uses 2 MiB).
_DECOMP_CAP = 2 * 1024 * 1024


class EHIv2DecryptError(ValueError):
    """Raised when the payload is malformed or the tag does not match."""


# ---------------------------------------------------------------------------
# Primitives: HMAC-SHA256 (0x3cff8) and HKDF-Expand-SHA256 (0x3d1bc)
# ---------------------------------------------------------------------------

def _hmac_sha256(key, msg):
    """Standard HMAC-SHA256 (key > 64 bytes is hashed first, else padded)."""
    return _hmac.new(key, msg, hashlib.sha256).digest()


def _hkdf_expand(prk, info, length):
    """Standard RFC 5869 HKDF-Expand with HMAC-SHA256.

    The native implementation zero-pads the 32-byte PRK to 64 bytes and
    uses it as the HMAC key, which is exactly what HMAC does with a
    sub-64-byte key.
    """
    out = bytearray()
    t = b""
    i = 1
    while len(out) < length:
        t = _hmac_sha256(prk, t + info + bytes([i]))
        out += t
        i += 1
    return bytes(out[:length])


def _seed32(key_id):
    """0x3dfd4: 32-byte per-key_id seed.

    PRK = HMAC(key=_LABEL_SEED, msg=_BASESECRET); then HKDF-Expand with
    info = key_id as a big-endian u16.
    """
    prk = _hmac_sha256(_LABEL_SEED, _BASESECRET)
    return _hkdf_expand(prk, struct.pack(">H", key_id), 32)


def _kdf(header16, cert_b64, key_id):
    """0x3d7c8: derive the 0x88-byte key struct.

    header16 = payload[8:24]; cert_b64 = publisher certificate (Base64,
    used as-is, NOT decoded). Layout of the returned struct:
        [0x00:0x10] XXTEA key      [0x50:0x60] stage-1 IV / counter
        [0x10:0x20] stage-2 key    [0x60:0x80] tag HMAC key (32 B)
        [0x20:0x30] stage-2 IV     [0x80:0x84] XXTEA delta (LE u32)
        [0x30:0x50] stage-1 key    [0x84:0x88] XXTEA key-index permutation
    """
    seed = _seed32(key_id)
    prk = _hmac_sha256(header16, cert_b64 + seed)
    st = bytearray(0x88)
    lens = (16, 16, 16, 32, 16, 32)
    off = 0
    for i, ln in enumerate(lens):
        st[off:off + ln] = _hkdf_expand(prk, _LABELS[i], ln)
        off += ln
    tmp = _hkdf_expand(prk, _LABELS[6], 8)
    # delta: BE32(tmp[0:4]) with its last byte masked with 0xfe, XORed.
    d = struct.unpack(">I", tmp[0:4])[0] & 0xFFFFFFFE
    struct.pack_into("<I", st, 0x80, d ^ _DELTA_XOR)
    # permutation: Fisher-Yates shuffle of [0, 1, 2, 3].
    perm = [0, 1, 2, 3]
    for i in (3, 2, 1):
        j = tmp[4 + (3 - i)] % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    if struct.unpack("<I", bytes(perm))[0] == 0x03020100:
        perm[0:2] = list(struct.pack("<H", 1))
    st[0x84:0x88] = bytes(perm)
    return bytes(st)


# ---------------------------------------------------------------------------
# Stage 1: custom AES-like cipher in CTR mode (0x3c4b0 / 0x3c5e4 / 0x3c5b4)
# ---------------------------------------------------------------------------

def _s1_expand(key32, entry):
    """AES-256-style key expansion to 76 words (19 round keys), with the
    per-key_id S-box and the per-key_id round constants at entry[0x100:]."""
    sbox = entry[:256]
    words = [key32[4 * i:4 * i + 4] for i in range(8)]
    for i in range(8, 76):
        t = words[i - 1]
        b0, b1, b2, b3 = t[0], t[1], t[2], t[3]
        if i % 8 == 0:
            t2 = bytes([sbox[b1] ^ entry[0x100 + i // 8],
                        sbox[b2], sbox[b3], sbox[b0]])
        elif i % 8 == 4:
            t2 = bytes([sbox[b0], sbox[b1], sbox[b2], sbox[b3]])
        else:
            t2 = t
        w = words[i - 8]
        words.append(bytes(a ^ b for a, b in zip(w, t2)))
    return b"".join(words)


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF


def _s1_mix_columns(s):
    out = bytearray(16)
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
        out[4 * c + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
    return bytes(out)


def _s1_shift_rows(s):
    # Standard AES ShiftRows (column-major state layout).
    return bytes([s[0], s[5], s[10], s[15],
                  s[4], s[9], s[14], s[3],
                  s[8], s[13], s[2], s[7],
                  s[12], s[1], s[6], s[11]])


def _s1_block(block16, rk, sbox):
    """One 18-round encryption of a 16-byte block (the CTR keystream block)."""
    st = bytes(a ^ b for a, b in zip(block16, rk[0:16]))
    for r in range(1, 18):
        st = bytes(sbox[b] for b in st)
        st = _s1_shift_rows(st)
        st = _s1_mix_columns(st)
        st = bytes(a ^ b for a, b in zip(st, rk[16 * r:16 * r + 16]))
    st = bytes(sbox[b] for b in st)
    st = _s1_shift_rows(st)
    return bytes(a ^ b for a, b in zip(st, rk[16 * 18:16 * 18 + 16]))


def _stage1(key32, iv16, data, entry):
    """0x3c5e4: CTR mode with a big-endian 128-bit counter starting at IV."""
    rk = _s1_expand(key32, entry)
    sbox = entry[:256]
    out = bytearray()
    ctr = int.from_bytes(iv16, "big")
    for off in range(0, len(data), 16):
        ks = _s1_block(ctr.to_bytes(16, "big"), rk, sbox)
        ctr = (ctr + 1) & ((1 << 128) - 1)
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


# ---------------------------------------------------------------------------
# Stage 2: custom 32-round ARX/S-box cipher in CTR mode (0x3be6c / 0x3c07c)
# ---------------------------------------------------------------------------

_MASK32 = 0xFFFFFFFF


def _ror32(x, r):
    return ((x >> r) | (x << (32 - r))) & _MASK32


def _subword(v, sbox):
    return (sbox[v & 0xFF] | (sbox[(v >> 8) & 0xFF] << 8) |
            (sbox[(v >> 16) & 0xFF] << 16) | (sbox[(v >> 24) & 0xFF] << 24))


def _s2_init(key16, entry):
    """0x3be6c: build the 32 round-key words.

    State words are big-endian u32s of the key, XORed with the 4 constants
    at entry[0x100:0x110]; each round mixes in one word of the second
    table at entry[0x110:0x190] through the S-box.
    """
    sbox = entry[:256]
    c = [struct.unpack_from("<I", entry, 0x100 + 4 * i)[0] for i in range(4)]
    t2 = [struct.unpack_from("<I", entry, 0x110 + 4 * i)[0] for i in range(32)]
    k = [struct.unpack_from(">I", key16, 4 * i)[0] for i in range(4)]
    a, b, cc, d = k[0] ^ c[0], k[1] ^ c[1], k[2] ^ c[2], k[3] ^ c[3]
    rk = []
    for i in range(32):
        s = _subword((b ^ cc ^ d) ^ t2[i], sbox)
        a = (a ^ _ror32(s, 9) ^ _ror32(s, 19)) & _MASK32
        out = (a ^ s) & _MASK32
        rk.append(out)
        a, b, cc, d = b, cc, d, out
    return rk


def _s2_block(block16, rk, sbox):
    """0x3bf8c: one 16-byte block. The 4-word state is big-endian; the
    output is the last four round outputs, in reverse order, as big-endian
    words."""
    a, b, c, d = (struct.unpack_from(">I", block16, 4 * i)[0]
                  for i in range(4))
    outs = []
    for i in range(32):
        s = _subword((b ^ c ^ d) ^ rk[i], sbox)
        a = (a ^ _ror32(s, 22) ^ _ror32(s, 30) ^
             _ror32(s, 14) ^ _ror32(s, 8)) & _MASK32
        out = (a ^ s) & _MASK32
        outs.append(out)
        a, b, c, d = b, c, d, out
    return b"".join(outs[i].to_bytes(4, "big") for i in (31, 30, 29, 28))


def _stage2(key16, iv16, data, entry):
    """0x3c07c: CTR mode with a big-endian 128-bit counter starting at IV."""
    rk = _s2_init(key16, entry)
    sbox = entry[:256]
    out = bytearray()
    ctr = int.from_bytes(iv16, "big")
    for off in range(0, len(data), 16):
        ks = _s2_block(ctr.to_bytes(16, "big"), rk, sbox)
        ctr = (ctr + 1) & ((1 << 128) - 1)
        chunk = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


# ---------------------------------------------------------------------------
# XXTEA-decrypt (0x39974)
# ---------------------------------------------------------------------------

def _xxtea_decrypt(data, key16, delta, perm):
    """Standard XXTEA decryption with a custom delta and a permuted key
    index: k[perm[(p ^ (sum >> 2)) & 3]]. The input is framed as
    n = ceil(len/4) little-endian words; the last word holds the output
    length, which must lie in [n*4-7, n*4-4]."""
    n = len(data) // 4 + (1 if len(data) % 4 else 0)
    buf = bytearray(data + b"\x00" * ((-len(data)) % 4))
    v = [struct.unpack_from("<I", buf, 4 * i)[0] for i in range(n)]
    k = [struct.unpack_from("<I", key16, 4 * i)[0] for i in range(4)]
    if n > 1:
        rounds = 52 // n + 6
        s = (rounds * delta) & _MASK32
        while s != 0:
            e = (s >> 2) & 3
            y = v[0]
            for p in range(n - 1, 0, -1):
                z = v[p - 1]
                mx = (((((z >> 5) ^ ((y << 2) & _MASK32)) +
                        (((z << 4) & _MASK32) ^ (y >> 3))) & _MASK32) ^
                      ((((y ^ s) & _MASK32) +
                        ((k[perm[(p ^ e) & 3]] ^ z) & _MASK32)) & _MASK32)) & _MASK32
                v[p] = (v[p] - mx) & _MASK32
                y = v[p]
            z = v[n - 1]
            mx = (((((z >> 5) ^ ((y << 2) & _MASK32)) +
                    (((z << 4) & _MASK32) ^ (y >> 3))) & _MASK32) ^
                  ((((y ^ s) & _MASK32) +
                    ((k[perm[e]] ^ z) & _MASK32)) & _MASK32)) & _MASK32
            v[0] = (v[0] - mx) & _MASK32
            s = (s - delta) & _MASK32
    outlen = v[n - 1]
    if not (n * 4 - 7 <= outlen <= n * 4 - 4):
        raise EHIv2DecryptError(
            "XXTEA framing: bad output length %d for %d words" % (outlen, n))
    raw = b"".join(w.to_bytes(4, "little") for w in v)
    return raw[:outlen]


# ---------------------------------------------------------------------------
# Custom deflate decompression (0x3e1d4 -> 0x42d84 -> 0x41638)
#
# A zlib-family inflate with four deliberate deviations from RFC 1951
# (all established by RE + tracing; see NOTAS.md):
#   * the 3-bit block header on the wire is (BFINAL | BTYPE<<1) XOR 5;
#   * the code-length-code order table is a custom permutation (VA 0x682c);
#   * a stored block checks LEN ^ NLEN == 0xa53c (not 0xffff);
#   * length symbols 257..285 and distance symbols 0..29 use custom
#     base/extra tables (VA 0x6308/0x6346 and 0x6366/0x52c8): the standard
#     (base, extra) pairs, permuted across symbol indices.
# Bit order is LSB-first and the Huffman codes are canonical, as in
# standard deflate.
# ---------------------------------------------------------------------------

_INFLATE_ORDER = [17, 16, 18, 9, 7, 5, 11, 0, 8, 6, 10, 4, 12, 14, 13, 2,
                  3, 15, 1]
_INFLATE_LEN_BASE = [131, 9, 31, 4, 17, 59, 13, 83, 7, 23, 115, 5, 43, 227,
                     10, 163, 35, 3, 258, 15, 67, 8, 195, 19, 99, 6, 27,
                     51, 11]
_INFLATE_LEN_EXTRA = [5, 0, 2, 0, 1, 3, 1, 4, 0, 2, 4, 0, 3, 5, 0, 5, 3, 0,
                      0, 1, 4, 0, 5, 2, 4, 0, 2, 3, 1]
_INFLATE_DIST_BASE = [1537, 13, 129, 3, 513, 49, 3073, 5, 257, 25, 6145, 1,
                      24577, 1025, 9, 12289, 97, 16385, 4, 2049, 33, 385,
                      2, 8193, 193, 17, 4097, 7, 769, 65]
_INFLATE_DIST_EXTRA = [9, 2, 6, 0, 8, 4, 10, 1, 7, 3, 11, 0, 13, 9, 2, 12,
                       5, 13, 0, 10, 4, 7, 0, 12, 6, 3, 11, 1, 8, 5]


class _BitReader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.hold = 0
        self.bits = 0

    def need(self, n):
        while self.bits < n:
            if self.pos >= len(self.data):
                raise EHIv2DecryptError("deflate stream truncated")
            self.hold |= self.data[self.pos] << self.bits
            self.pos += 1
            self.bits += 8

    def get(self, n):
        self.need(n)
        v = self.hold & ((1 << n) - 1)
        self.hold >>= n
        self.bits -= n
        return v

    def align_byte(self):
        drop = self.bits & 7
        self.hold >>= drop
        self.bits -= drop


class _Huffman:
    def __init__(self, lengths):
        max_len = max(lengths) if lengths else 0
        bl_count = [0] * (max_len + 1)
        for ln in lengths:
            if ln:
                bl_count[ln] += 1
        bl_count[0] = 0
        code = 0
        next_code = [0] * (max_len + 2)
        for bits in range(1, max_len + 1):
            code = (code + bl_count[bits - 1]) << 1
            next_code[bits] = code
        self.map = {}
        for sym, ln in enumerate(lengths):
            if ln:
                self.map[(ln, next_code[ln])] = sym
                next_code[ln] += 1
        self.max_len = max_len

    def decode(self, br):
        code = 0
        for length in range(1, self.max_len + 1):
            code = (code << 1) | br.get(1)
            sym = self.map.get((length, code))
            if sym is not None:
                return sym
        raise EHIv2DecryptError("invalid deflate Huffman code")


def _inflate_fixed_tables():
    lit_lengths = [8] * 144 + [9] * 112 + [7] * 24 + [8] * 8
    return _Huffman(lit_lengths), _Huffman([5] * 30)


def _inflate_dynamic_tables(br):
    hlit = br.get(5) + 257
    hdist = br.get(5) + 1
    hclen = br.get(4) + 4
    cl_lengths = [0] * 19
    for i in range(hclen):
        cl_lengths[_INFLATE_ORDER[i]] = br.get(3)
    cl_huff = _Huffman(cl_lengths)
    lengths = []
    while len(lengths) < hlit + hdist:
        sym = cl_huff.decode(br)
        if sym < 16:
            lengths.append(sym)
        elif sym == 16:
            if not lengths:
                raise EHIv2DecryptError("repeat with no previous length")
            lengths.extend([lengths[-1]] * (br.get(2) + 3))
        elif sym == 17:
            lengths.extend([0] * (br.get(3) + 3))
        elif sym == 18:
            lengths.extend([0] * (br.get(7) + 11))
        else:
            raise EHIv2DecryptError("bad code-length symbol %d" % sym)
    if len(lengths) > hlit + hdist:
        raise EHIv2DecryptError("too many code lengths")
    return _Huffman(lengths[:hlit]), _Huffman(lengths[hlit:])


def _inflate_block(br, out, lit_huff, dist_huff):
    while True:
        sym = lit_huff.decode(br)
        if sym < 256:
            out.append(sym)
        elif sym == 256:
            return
        else:
            idx = sym - 257
            if idx >= len(_INFLATE_LEN_BASE):
                raise EHIv2DecryptError("bad length symbol %d" % sym)
            length = (_INFLATE_LEN_BASE[idx] +
                      br.get(_INFLATE_LEN_EXTRA[idx]))
            dsym = dist_huff.decode(br)
            if dsym >= len(_INFLATE_DIST_BASE):
                raise EHIv2DecryptError("bad distance symbol %d" % dsym)
            dist = (_INFLATE_DIST_BASE[dsym] +
                    br.get(_INFLATE_DIST_EXTRA[dsym]))
            if dist > len(out):
                raise EHIv2DecryptError("deflate distance too far back")
            start = len(out) - dist
            for _ in range(length):
                out.append(out[start])
                start += 1


def _inflate(data):
    br = _BitReader(data)
    out = bytearray()
    while True:
        v = br.get(3)
        last = ((v & 1) ^ 1) == 1
        btype = ((v >> 1) & 3) ^ 2
        if btype == 0:  # stored
            br.align_byte()
            if br.pos + 4 > len(data):
                raise EHIv2DecryptError("stored block truncated")
            length = data[br.pos] | (data[br.pos + 1] << 8)
            nlen = data[br.pos + 2] | (data[br.pos + 3] << 8)
            br.pos += 4
            if (length ^ nlen) != 0xA53C:
                raise EHIv2DecryptError(
                    "invalid stored block lengths: %#x ^ %#x != 0xa53c"
                    % (length, nlen))
            if br.pos + length > len(data):
                raise EHIv2DecryptError("stored block overruns input")
            out += data[br.pos:br.pos + length]
            br.pos += length
        elif btype == 1:  # fixed
            lit_huff, dist_huff = _inflate_fixed_tables()
            _inflate_block(br, out, lit_huff, dist_huff)
        elif btype == 2:  # dynamic
            lit_huff, dist_huff = _inflate_dynamic_tables(br)
            _inflate_block(br, out, lit_huff, dist_huff)
        else:
            raise EHIv2DecryptError(
                "invalid deflate block type (wire %d)" % ((v >> 1) & 3))
        if len(out) > _DECOMP_CAP:
            raise EHIv2DecryptError("decompressed output exceeds 2 MiB cap")
        if last:
            break
    return bytes(out)


# ---------------------------------------------------------------------------
# Top level
# ---------------------------------------------------------------------------

def decrypt_outer(payload, key):
    """Decrypt an .ehi v2 outer payload to the outer JSON (bytes).

    payload: bytes after the .ehi file header (what parse_ehi_v2 returns).
    key:     publisher certificate in Base64, as bytes.
    """
    if len(payload) < 0x38:
        raise EHIv2DecryptError("payload too short: %d bytes" % len(payload))
    key_id = struct.unpack_from(">H", payload, 4)[0]
    if key_id > 15:
        raise EHIv2DecryptError("key_id out of range: %d" % key_id)
    kdf = _kdf(payload[8:24], key, key_id)
    # Tag: HMAC-SHA256(key=kdf[0x60:0x80], msg=payload[:-32]).
    tag = _hmac_sha256(kdf[0x60:0x80], payload[:-32])
    if not _hmac.compare_digest(tag, payload[-32:]):
        raise EHIv2DecryptError("tag mismatch")
    ct = payload[24:len(payload) - 32]
    s1_entry = _S1_TABLES[key_id * 0x113:(key_id + 1) * 0x113]
    s2_entry = _S2_TABLES[key_id * 0x190:(key_id + 1) * 0x190]
    s1 = _stage1(kdf[0x30:0x50], kdf[0x50:0x60], ct, s1_entry)
    s2 = _stage2(kdf[0x10:0x20], kdf[0x20:0x30], s1, s2_entry)
    delta = struct.unpack_from("<I", kdf, 0x80)[0]
    xx = _xxtea_decrypt(s2, kdf[0x00:0x10], delta, list(kdf[0x84:0x88]))
    if payload[7] & 1:
        return _inflate(xx)
    return xx


# ---------------------------------------------------------------------------
# Shell layer (0x378B8)
# ---------------------------------------------------------------------------

_ALPHABET_HMAC_KEY = bytes.fromhex("8a2fd6419c07e35b14a86ec037f159bd")
_PAD_CHARS = b";_~!"
_PAD_CHARS = b";_~!"
_KEY_LABELS = [
    bytes.fromhex("c692ab4be20ffc1a68614131498b16a1"),
    bytes.fromhex("bb55982c57bd7c807f774dbf56ce1222"),
    bytes.fromhex("b11af916f44296fb229db0b53527a053"),
]
_STD_B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_ARR2_PKG = "com.evozi.injector"

def _kdf_3e08c(seed, key_id, label16):
    """0x3e08c: HKDF-Expand(PRK=HMAC(label16, seed), info=BE16(key_id), 32)."""
    prk = _hmac_sha256(label16, seed)
    return _hkdf_expand(prk, struct.pack(">H", key_id), 32)

def _alphabet(key_id, salt):
    """0x3fc70: alfabeto b64 propio de 64 caracteres + caracter de relleno.

    PRK = HMAC-SHA256(key=C16 @VA 0x6255, msg=seed32(key_id));
    derived64 = HKDF-Expand(PRK, info=00 || key_id(1B) || BE16(len(salt))
                            || salt, 64);
    Fisher-Yates del alfabeto estandar con derived64 (i=63..1);
    pad = b';_~!'[derived64[0] & 3].
    """
    if isinstance(salt, str):
        salt = salt.encode()
    kdf = _seed32(key_id)
    prk = _hmac_sha256(_ALPHABET_HMAC_KEY, kdf)
    info = b"\x00" + bytes([key_id]) + struct.pack(">H", len(salt)) + salt
    derived = _hkdf_expand(prk, info, 64)
    alpha = bytearray(_STD_B64)
    for i in range(63, 0, -1):
        j = derived[i] % (i + 1)
        alpha[i], alpha[j] = alpha[j], alpha[i]
    pidx = derived[0] & 3
    return bytes(alpha), _PAD_CHARS[pidx:pidx + 1]

def _b64_decode_custom(data, alphabet, pad):
    """Decodifica con el alfabeto propio. pad = caracter de relleno
    (1 byte); el numero de rellenos al final es 0, 1 o 2."""
    if isinstance(data, str):
        data = data.encode()
    table = {c: i for i, c in enumerate(alphabet)}
    pad_count = 0
    while pad_count < len(data) and data[len(data) - 1 - pad_count:len(data) - pad_count] == pad:
        pad_count += 1
    if pad_count > 2:
        raise EHIv2DecryptError("relleno b64 invalido: %d" % pad_count)
    if len(data) % 4 != 0:
        raise EHIv2DecryptError("longitud b64 no multiplo de 4: %d" % len(data))
    body = data[:len(data) - pad_count] if pad_count else data
    vals = []
    for c in body:
        if c not in table:
            raise EHIv2DecryptError("caracter b64 fuera del alfabeto: %#x" % c)
        vals.append(table[c])
    out = bytearray()
    for i in range(0, len(vals) - len(vals) % 4, 4):
        v0, v1, v2, v3 = vals[i:i + 4]
        out += bytes([(v0 << 2 | v1 >> 4) & 0xFF,
                      (v1 << 4 | v2 >> 2) & 0xFF,
                      (v2 << 6 | v3) & 0xFF])
    rem = len(vals) % 4
    if rem == 2:
        out += bytes([(vals[-2] << 2 | vals[-1] >> 4) & 0xFF])
    elif rem == 3:
        out += bytes([(vals[-3] << 2 | vals[-2] >> 4) & 0xFF,
                      (vals[-2] << 4 | vals[-1] >> 2) & 0xFF])
    elif rem == 1:
        raise EHIv2DecryptError("b64 propio: resto 1 invalido")
    return bytes(out)

def _keys96(key_id):
    """0x3f358: K0 || K1 || K2 (96 B) via 0x3e08c con tres etiquetas."""
    seed = _seed32(key_id)
    return b"".join(_kdf_3e08c(seed, key_id, lab) for lab in _KEY_LABELS)

def _ctx_mac(keys96, chunk_count, arr1):
    """0x3f430: HMAC-SHA256(K0, ctx) con
    ctx = chunk_count(1B) || BE16(len(arr1)) || sum(BE16(len_i) || s_i)."""
    ctx = bytes([chunk_count]) + struct.pack(">H", len(arr1))
    for s in arr1:
        b = s.encode() if isinstance(s, str) else bytes(s)
        if len(b) > 0xFFFF:
            raise EHIv2DecryptError("campo arr1 demasiado largo: %d" % len(b))
        ctx += struct.pack(">H", len(b)) + b
    return _hmac_sha256(keys96[:32], ctx)

def _arr1(outer):
    """Construye arr1 (9 cadenas) como el oraculo / el JNI del shell.

    configTimestamp: str(int); configExpiryTimestamp ausente o falso -> "0";
    el resto ausente -> "".
    """
    def s(v, default=""):
        return default if v is None else (v if isinstance(v, str) else str(v))

    return [
        s(outer.get("configAesKey")),
        s(outer.get("configIdentifier")),
        s(outer.get("configSalt")),
        s(outer.get("configTimestamp", 0)),
        s(outer.get("configExpiryTimestamp", 0) or 0),
        s(outer.get("lockModes")),
        s(outer.get("lockModesHash")),
        s(outer.get("configHwid")),
        s(outer.get("configLockMobileOperatorId")),
    ]

def _check_lockmodes(lock_modes, outer):
    """Puerta lockModes (shell_f 0x1b790 + flujo 0x37b08-0x37d54).

    shell_f es una busqueda de subcadena case-sensitive (verificado
    conduciendo el oraculo: "expiry" dispara dentro de "expiry2",
    "myexpiry" o '["expiry"]'; "EXPIRY" no dispara):
      * "expiry" en lockModes -> chequeo de tiempo: el nativo exige
        configTimestamp - 86400 <= ahora <= configExpiryTimestamp
        (x6 = tiempo actual que pasa Java). SIN VERIFICAR: ningun
        archivo real ejercita esta ruta (el oraculo pasa x6=0, asi que
        tampoco se puede validar contra el). Se usa time.time().
      * "anti_root" en lockModes -> el nativo consulta un global de
        deteccion de root (w23 == -1 -> fallo). En Python puro no hay
        equivalente, asi que se falla cerrado. SIN VERIFICAR.
      * En otro caso -> se sigue (ruta verificada en los 3 archivos).
    """
    if not lock_modes:
        return
    if "expiry" in lock_modes:
        try:
            ts = int(outer.get("configTimestamp", 0) or 0)
            exp = int(outer.get("configExpiryTimestamp", 0) or 0)
        except (TypeError, ValueError):
            raise EHIv2DecryptError("lockModes 'expiry' con timestamps invalidos")
        now = int(time.time())
        if not (ts - 86400 <= now <= exp):
            raise EHIv2DecryptError(
                "config bloqueada por expiracion (lockModes 'expiry'): "
                "ahora=%d fuera de [%d, %d]" % (now, ts - 86400, exp))
    if "anti_root" in lock_modes:
        raise EHIv2DecryptError(
            "lockModes contiene 'anti_root': el bloqueo anti-root requiere "
            "la comprobacion nativa de root, no evaluable en Python puro")

def _decrypt_chunked(raw, keys96, ctx_mac, arr2, key_id):
    """Ruta chunk_count != 0 (core 0x3f7e8, rama con chunks).

    SIN VERIFICAR: ningun archivo real tiene chunk_count != 0.
    Implementada segun el desensamblado: por cada arr2[i] y cada chunk j,
    chunk_key = HMAC-SHA256(K1, ctx_mac || arr2[i]); se hace XOR del
    chunk de 32 B con chunk_key; clave = HMAC-SHA256(K2, xor || ctx_mac);
    se intenta el sobre 0x3DB30 con esa clave (su propio tag rechaza
    claves incorrectas). Devuelve el primer exito.
    """
    chunk_count = raw[0]
    payload = raw[1 + 32 * chunk_count:]
    k1, k2 = keys96[32:64], keys96[64:]
    for a2 in arr2:
        a2b = a2.encode() if isinstance(a2, str) else bytes(a2)
        chunk_key = _hmac_sha256(k1, ctx_mac + a2b)
        for j in range(chunk_count):
            chunk = raw[1 + 32 * j:1 + 32 * (j + 1)]
            xored = bytes(a ^ b for a, b in zip(chunk, chunk_key))
            key = _hmac_sha256(k2, xored + ctx_mac)
            try:
                return decrypt_outer(payload, key)
            except EHIv2DecryptError:
                continue
    raise EHIv2DecryptError(
        "chunk_count=%d: ningun chunk/arr2 abrio el sobre" % chunk_count)

def decrypt_config_shell(outer, key_id):
    """Descifra el shell 0x378B8: outer dict + key_id -> JSON interior (bytes).

    outer puede ser un dict o un JSON (str/bytes) con el JSON exterior.
    Lanza EHIv2DecryptError si la entrada no valida o el descifrado falla.
    """
    if isinstance(outer, (str, bytes)):
        outer = json.loads(outer)
    if not isinstance(outer, dict):
        raise EHIv2DecryptError("outer debe ser un dict (o JSON)")
    if not isinstance(key_id, int) or not 0 <= key_id <= 15:
        raise EHIv2DecryptError("key_id fuera de rango: %r" % (key_id,))

    config_data = outer.get("configData")
    if not isinstance(config_data, str) or not config_data:
        raise EHIv2DecryptError("configData ausente o vacio")
    salt = outer.get("configSalt")
    if not isinstance(salt, str) or not salt:
        raise EHIv2DecryptError("configSalt ausente o vacio")

    arr1 = _arr1(outer)
    _check_lockmodes(arr1[5], outer)

    # Alfabeto propio + b64 de configData.
    alphabet, pad = _alphabet(key_id, salt)
    raw = _b64_decode_custom(config_data, alphabet, pad)

    # Parse del sobre: raw[0] = chunk_count.
    if len(raw) < 1:
        raise EHIv2DecryptError("configData decodificado vacio")
    chunk_count = raw[0]
    header_len = 1 + 32 * chunk_count
    if len(raw) < header_len + 0x38:
        raise EHIv2DecryptError(
            "configData decodificado demasiado corto: %d bytes, "
            "chunk_count=%d" % (len(raw), chunk_count))
    payload = raw[header_len:]
    if struct.unpack_from(">H", payload, 4)[0] != key_id:
        raise EHIv2DecryptError("key_id del payload (%d) != key_id (%d)"
                                % (struct.unpack_from(">H", payload, 4)[0],
                                   key_id))

    keys = _keys96(key_id)
    ctx_mac = _ctx_mac(keys, chunk_count, arr1)

    if chunk_count == 0:
        envelope_key = _hmac_sha256(keys[64:], ctx_mac)
        return decrypt_outer(payload, envelope_key)

    # chunk_count != 0: ruta con chunks (sin verificar, ver arriba).
    arr2 = [_ARR2_PKG, outer.get("_publisher_cert_b64", ""), ""]
    return _decrypt_chunked(raw, keys, ctx_mac, arr2, key_id)


V2_PROFILE_FIELDS = frozenset({
    'bhprelayAutoSizes',
    'bhprelayDecoy',
    'bhprelayDownloadChunk',
    'bhprelayDownloadConns',
    'bhprelayIdleSeconds',
    'bhprelayUploadChunk',
    'bhprelayUploadConns',
    'bhprelayVersion',
    'configExpiryTimestamp',
    'configHwid',
    'configIdentifier',
    'configLockMobileOperatorId',
    'configMessage',
    'configSalt',
    'configTimestamp',
    'configVersionCode',
    'customDistributionId',
    'customDns1',
    'customDns2',
    'customDohUrl',
    'customRoutes',
    'customSelectedNetworkId',
    'customServersJson',
    'dnsType',
    'dnsttDnsResolverAddr',
    'dnsttNameserver',
    'dnsttPublicKey',
    'dnsttResolverMode',
    'dnsttResolverProfile',
    'excludedRoutes',
    'h2relayHostHeader',
    'h2relayHosts',
    'h2relayInsecure',
    'host',
    'htrAlpn',
    'htrAuthPassword',
    'htrCustomCA',
    'htrDisableMtuDiscovery',
    'htrMaxDownloadSpeed',
    'htrMaxUploadSpeed',
    'htrObfsPassword',
    'htrPortHoppingInterval',
    'htrProtocol',
    'htrQuicRecvWindowSize',
    'htrServerHost',
    'htrServerPort',
    'htrSni',
    'htrTc',
    'htrTlsAllowInsecure',
    'htrVersion',
    'httpObfsSettings',
    'isConfigLock',
    'isDefaultRoute',
    'isPublicKey',
    'isSshPrivateKey',
    'lockModes',
    'lockModesHash',
    'overwriteServerData',
    'overwriteServerProxyPort',
    'overwriteServerType',
    'password',
    'payload',
    'port',
    'publicKey',
    'remoteProxy',
    'remoteProxyAuth',
    'remoteProxyPassword',
    'remoteProxyUsername',
    'serverMessage',
    'shadowsocksEncryptionMethod',
    'shadowsocksHost',
    'shadowsocksPassword',
    'shadowsocksPort',
    'sniHostname',
    'soarCountry',
    'soarDiscovery',
    'soarNetworkDns',
    'soarPublicKey',
    'soarResolvers',
    'soarTcpMode',
    'soarTuning',
    'soarZone',
    'sshPrivateKey',
    'tlsVersion',
    'tunnelType',
    'user',
    'v2rAlterId',
    'v2rFinalMask',
    'v2rFlowType',
    'v2rFragmentEnabled',
    'v2rFragmentInterval',
    'v2rFragmentLength',
    'v2rFragmentMaxSplit',
    'v2rFragmentPackets',
    'v2rGrpcAuthority',
    'v2rGrpcMode',
    'v2rGrpcServiceName',
    'v2rH2Host',
    'v2rH2Path',
    'v2rHost',
    'v2rHtrBandwidthDown',
    'v2rHtrBandwidthUp',
    'v2rHtrMaxPacketSize',
    'v2rHtrMinPacketSize',
    'v2rHtrObfs',
    'v2rHtrObfsPassword',
    'v2rHtrPinSha256',
    'v2rHtrPortHopInterval',
    'v2rHtrPortHopping',
    'v2rHttpHost',
    'v2rHttpPath',
    'v2rIsGuiMode',
    'v2rKcpHeaderType',
    'v2rKcpMtu',
    'v2rKcpSeed',
    'v2rKcpTti',
    'v2rLocalAddrIp',
    'v2rMasqueHeaders',
    'v2rMasqueHost',
    'v2rMasquePath',
    'v2rMtu',
    'v2rMuxConcurrency',
    'v2rMuxEnabled',
    'v2rNetwork',
    'v2rPassword',
    'v2rPort',
    'v2rPrivateKey',
    'v2rProtocol',
    'v2rProxyChainBundle',
    'v2rPublicKey',
    'v2rQuicHeaderType',
    'v2rQuicKey',
    'v2rQuicSecurity',
    'v2rRawJson',
    'v2rRoutingRules',
    'v2rRoutingStrategy',
    'v2rSsSecurity',
    'v2rTcpHeaderType',
    'v2rTleAlpn',
    'v2rTleEchConfigList',
    'v2rTleFingerprintType',
    'v2rTlePinnedCA256',
    'v2rTleRealityMldsa65Verify',
    'v2rTleRealityPublicKey',
    'v2rTleRealityShortID',
    'v2rTleRealitySpiderX',
    'v2rTleSecurityType',
    'v2rTleVerifyPeerCertByName',
    'v2rTlsAllowInsecure',
    'v2rTlsAlpn',
    'v2rTlsSni',
    'v2rUserId',
    'v2rVlessEncryption',
    'v2rVlessSecurity',
    'v2rVmessSecurity',
    'v2rWgPreSharedKey',
    'v2rWgRemoteDns',
    'v2rWgReserved',
    'v2rWsHeader',
    'v2rWsPath',
    'v2rXdriveExtra',
    'v2rXdriveSecrets',
    'v2rXdriveService',
    'v2rXhttpExtra',
    'v2rXhttpMode',
    'xrayStreamSettings',
})
