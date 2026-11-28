#!/usr/bin/env python3
"""Check that a built shared library exports exactly its API.

The API is a list (scripts/exported-symbols.txt for libdemos), which must
equal the declarations its header marks with the export macro (DEMOS_PUBLIC
in include/demos.h). The library's dynamic symbols are read with nm:
`nm -D --defined-only` for ELF, `nm -gU` for Mach-O. Any defined dynamic
symbol outside the list, including a libsodium symbol, fails the check, and
so does an API function the library does not export.

--forbid-imports REGEX also fails the check if the library imports
(references without defining) a symbol that matches: the ledger's verifier
must not reach any OpenSSL signing or key-generation function.
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Symbols some ELF linkers define in every shared object.
ELF_LINKER_SYMBOLS = {"_init", "_fini", "_edata", "_end", "__bss_start"}


def documented(path):
    names = set()
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.add(line)
    return names


def declared(header, macro):
    text = header.read_text()
    # A declaration is the macro, the return type, then name(.
    return set(re.findall(re.escape(macro) + r"\s+(?:int|void)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                          text, re.S))


def library_format(library):
    magic = library.read_bytes()[:4]
    if magic == b"\x7fELF":
        return "elf"
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    sys.exit(f"{library}: not an ELF or Mach-O shared library")


def exported(library, nm):
    if library_format(library) == "elf":
        output = subprocess.check_output([nm, "-D", "--defined-only", str(library)], text=True)
        names = {line.split()[-1].split("@")[0] for line in output.splitlines() if line.strip()}
        return names - ELF_LINKER_SYMBOLS
    output = subprocess.check_output([nm, "-gU", str(library)], text=True)
    names = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-1].startswith("_"):
            names.add(parts[-1][1:])
    return names


def imported(library, nm):
    if library_format(library) == "elf":
        output = subprocess.check_output([nm, "-D", "--undefined-only", str(library)], text=True)
        return {line.split()[-1].split("@")[0] for line in output.splitlines() if line.strip()}
    output = subprocess.check_output([nm, "-gu", str(library)], text=True)
    return {line.strip()[1:] for line in output.splitlines() if line.strip().startswith("_")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--nm", default="nm")
    parser.add_argument("--list", type=Path, default=ROOT / "scripts/exported-symbols.txt")
    parser.add_argument("--header", type=Path, default=ROOT / "include/demos.h")
    parser.add_argument("--macro", default="DEMOS_PUBLIC")
    parser.add_argument("--forbid-imports", help="a regular expression of symbols it must not import")
    args = parser.parse_args()

    api, header = documented(args.list), declared(args.header, args.macro)
    failures = []
    if not api:
        failures.append(f"{args.list.name} lists no function")
    if api != header:
        failures.append(f"{args.list.name} and {args.header.name} differ: "
                        f"only listed {sorted(api - header)}, only declared {sorted(header - api)}")
    library = args.library.resolve()
    symbols = exported(library, args.nm)
    if symbols - api:
        failures.append(f"exported but not in the API: {sorted(symbols - api)}")
    if api - symbols:
        failures.append(f"API functions not exported: {sorted(api - symbols)}")
    if args.forbid_imports:
        imports = imported(library, args.nm)
        forbidden = sorted(name for name in imports if re.search(args.forbid_imports, name))
        if forbidden:
            failures.append(f"imports forbidden symbols: {forbidden}")
        if not imports:
            failures.append("imports nothing, so the import check would prove nothing")
    if failures:
        sys.exit("\n".join(failures))
    print(f"{args.library.name} exports exactly the {len(api)} API functions"
          + (f" and imports none of the forbidden symbols ({args.forbid_imports})"
             if args.forbid_imports else ""))


if __name__ == "__main__":
    main()
