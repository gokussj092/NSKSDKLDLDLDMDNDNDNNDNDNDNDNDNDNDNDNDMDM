#!/usr/bin/env python3
"""Extract obfuscated strings from libnative-security.so (build1442).

Each string has its own decryptor stub: seed in mov/movk, xor start/step
in the loop counter, rol8 by 3 or 5. This tool parses a stub with
llvm-objdump and decrypts the blob at a given .rodata offset. Values
are printed only to the operator terminal; never commit them.
Usage: native_string_extract.py <lib.so> <stub_addr_hex>:<blob_addr_hex> [...]
"""
import re
import subprocess
import sys

def parse_stub(lib, fn):
    out = subprocess.check_output(
        ['llvm-objdump-23', '-d', f'--start-address={fn:#x}',
         f'--stop-address={fn + 0xa8:#x}', lib], text=True)
    regs, start, step, rol, length = {}, None, None, None, None
    for line in out.splitlines():
        m = re.search(r'\tmov\t(w\d+), #(0x[0-9a-f]+)', line)
        if m:
            regs[m.group(1)] = int(m.group(2), 16)
            if int(m.group(2), 16) not in (0x50, 0x40, 0x80):
                start = int(m.group(2), 16)
        m = re.search(r'\tmovk\t(w\d+), #(0x[0-9a-f]+), lsl #16', line)
        if m and m.group(1) in regs:
            regs[m.group(1)] |= int(m.group(2), 16) << 16
        m = re.search(r'\tadd\tx9, x9, #(0x[0-9a-f]+)', line)
        if m:
            step = int(m.group(1), 16)
        m = re.search(r'\tubfx\tw\d+, w\d+, #(0x[0-9a-f]+), #(0x[0-9a-f]+)', line)
        if m:
            rol = 8 - int(m.group(1), 16)
        m = re.search(r'\tcmp\tx9, #(0x[0-9a-f]+)', line)
        if m:
            length = int(m.group(1), 16)
    seed = [v for v in regs.values()
            if v not in (0x5bd1e995, 0x9e3779b1) and v > 0xffff][0]
    n = length if length < 0x200 else (length - start) // step
    return seed, start, step, rol, n

def decrypt(data, off, n, seed, start, step, rol):
    w8, mask, out = 0, 0xffffffff, bytearray()
    for i in range(n):
        w13 = (w8 ^ seed) & mask
        w13 ^= w13 >> 13
        w8 = (w8 + 0x9e3779b1) & mask
        w14 = data[off + i] ^ ((start + step * i) & mask)
        w13 = (w13 * 0x5bd1e995) & mask
        w13 ^= w13 >> 15
        w13 = (w14 ^ w13) & mask
        out.append((((w13 << rol) & mask) |
                    ((w13 >> (8 - rol)) & ((1 << rol) - 1))) & 255)
    return bytes(out)

if __name__ == '__main__':
    lib = sys.argv[1]
    data = open(lib, 'rb').read()
    for arg in sys.argv[2:]:
        fn, off = (int(x, 16) for x in arg.split(':'))
        seed, start, step, rol, n = parse_stub(lib, fn)
        print(hex(fn), hex(off), decrypt(data, off, n, seed, start, step, rol))
