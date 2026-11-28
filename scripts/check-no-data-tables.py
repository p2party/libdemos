#!/usr/bin/env python3
"""Check that compiled object files hold no data.

The ring_has_no_tables test runs this on src/shamir/ring.c compiled on its
own (__tests__/ring_object.c). Its field arithmetic must not read a lookup
table, because the operands are secret and a table read at a secret index
shows the secret in the cache. A compiled table is data: read-only data for
a const table, writable or zero-filled data otherwise. This script reads the
section headers itself, without external tools:

- ELF: every allocated, non-executable PROGBITS or NOBITS section of non-zero
  size (.rodata*, .data*, .bss*, .tdata*, small-data and large-data
  sections) is data, except the unwind tables in .eh_frame.
- Mach-O (64-bit): every section of non-zero size is data unless it holds
  instructions, is debugging information, or is unwind information
  (__TEXT,__eh_frame and __LD,__compact_unwind).
- WebAssembly: a data section with any segment is data.

It fails if any object has data and prints each data section and its size.
"""

import argparse
from pathlib import Path
import struct
import sys

ELF_ALLOC = 0x2
ELF_EXECINSTR = 0x4
ELF_PROGBITS = 1
ELF_NOBITS = 8
ELF_UNWIND = {".eh_frame"}

MACHO_SEGMENT_64 = 0x19
MACHO_ATTR_PURE_INSTRUCTIONS = 0x80000000
MACHO_ATTR_SOME_INSTRUCTIONS = 0x00000400
MACHO_ATTR_DEBUG = 0x02000000
MACHO_UNWIND = {("__TEXT", "__eh_frame"), ("__LD", "__compact_unwind")}

WASM_DATA = 11


def elf_data_sections(blob):
    order = {1: "<", 2: ">"}[blob[5]]
    if blob[4] == 2:
        header = struct.unpack_from(order + "16xHHIQQQIHHHHHH", blob)
        entry = order + "IIQQQQIIQQ"
    else:
        header = struct.unpack_from(order + "16xHHIIIIIHHHHHH", blob)
        entry = order + "IIIIIIIIII"
    shoff, shentsize, shnum, shstrndx = header[5], header[10], header[11], header[12]
    sections = [struct.unpack_from(entry, blob, shoff + i * shentsize)
                for i in range(shnum or struct.unpack_from(entry, blob, shoff)[5])]
    if shstrndx == 0xFFFF:
        shstrndx = sections[0][6]
    names = sections[shstrndx]
    strings = blob[names[4]:names[4] + names[5]]

    data = []
    for name, kind, flags, _, _, size, *_ in sections:
        label = strings[name:strings.index(b"\0", name)].decode()
        if (flags & ELF_ALLOC and not flags & ELF_EXECINSTR and kind in (ELF_PROGBITS, ELF_NOBITS)
                and size > 0 and label not in ELF_UNWIND):
            data.append((label, size))
    return data


def macho_data_sections(blob):
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    offset = 32
    data = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, offset)
        if cmd == MACHO_SEGMENT_64:
            nsects = struct.unpack_from("<I", blob, offset + 64)[0]
            for k in range(nsects):
                section = offset + 72 + 80 * k
                sectname, segname = (blob[section + i:section + i + 16].rstrip(b"\0").decode()
                                     for i in (0, 16))
                size = struct.unpack_from("<Q", blob, section + 40)[0]
                flags = struct.unpack_from("<I", blob, section + 64)[0]
                code = flags & (MACHO_ATTR_PURE_INSTRUCTIONS | MACHO_ATTR_SOME_INSTRUCTIONS)
                debug = flags & MACHO_ATTR_DEBUG or segname == "__DWARF"
                if size > 0 and not code and not debug and (segname, sectname) not in MACHO_UNWIND:
                    data.append((f"{segname},{sectname}", size))
        offset += cmdsize
    return data


def leb128(blob, offset):
    value = shift = 0
    while True:
        byte = blob[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, offset


def wasm_data_sections(blob):
    offset = 8
    data = []
    while offset < len(blob):
        section = blob[offset]
        size, offset = leb128(blob, offset + 1)
        if section == WASM_DATA and leb128(blob, offset)[0] > 0:
            data.append(("data", size))
        offset += size
    return data


def data_sections(path):
    blob = path.read_bytes()
    if blob[:4] == b"\x7fELF":
        return elf_data_sections(blob)
    if blob[:4] == b"\xcf\xfa\xed\xfe":
        return macho_data_sections(blob)
    if blob[:4] == b"\0asm":
        return wasm_data_sections(blob)
    sys.exit(f"{path}: not an ELF, 64-bit little-endian Mach-O or WebAssembly object")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path, nargs="+")
    args = parser.parse_args()

    failed = False
    for path in args.objects:
        data = data_sections(path)
        for label, size in data:
            print(f"FAIL: {path.name} holds {size} bytes of data in {label}")
        if data:
            failed = True
        else:
            print(f"PASS: {path.name} holds no data")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
