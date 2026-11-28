#!/usr/bin/env python3
"""Check that a built libdemos shared library exports exactly its API.

The API is the list in scripts/exported-symbols.txt, which must equal the
DEMOS_PUBLIC declarations of include/demos.h. The library's dynamic symbols
are read with nm: `nm -D --defined-only` for ELF, `nm -gU` for Mach-O. Any
defined dynamic symbol outside the list, including a libsodium symbol, fails
the check, and so does an API function the library does not export.
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Symbols some ELF linkers define in every shared object.
ELF_LINKER_SYMBOLS = {"_init", "_fini", "_edata", "_end", "__bss_start"}


def documented():
    names = set()
    for line in (ROOT / "scripts/exported-symbols.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.add(line)
    return names


def declared():
    header = (ROOT / "include/demos.h").read_text()
    # A declaration is DEMOS_PUBLIC, the return type, then name(.
    return set(re.findall(r"DEMOS_PUBLIC\s+(?:int|void)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                          header, re.S))


def exported(library, nm):
    magic = library.read_bytes()[:4]
    if magic == b"\x7fELF":
        output = subprocess.check_output([nm, "-D", "--defined-only", str(library)], text=True)
        names = {line.split()[-1].split("@")[0] for line in output.splitlines() if line.strip()}
        return names - ELF_LINKER_SYMBOLS
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        output = subprocess.check_output([nm, "-gU", str(library)], text=True)
        names = set()
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[-1].startswith("_"):
                names.add(parts[-1][1:])
        return names
    sys.exit(f"{library}: not an ELF or Mach-O shared library")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--nm", default="nm")
    args = parser.parse_args()

    api, header = documented(), declared()
    failures = []
    if api != header:
        failures.append("scripts/exported-symbols.txt and include/demos.h differ: "
                        f"only listed {sorted(api - header)}, only declared {sorted(header - api)}")
    symbols = exported(args.library.resolve(), args.nm)
    if symbols - api:
        failures.append(f"exported but not in the API: {sorted(symbols - api)}")
    if api - symbols:
        failures.append(f"API functions not exported: {sorted(api - symbols)}")
    if failures:
        sys.exit("\n".join(failures))
    print(f"{args.library.name} exports exactly the {len(api)} API functions")


if __name__ == "__main__":
    main()
