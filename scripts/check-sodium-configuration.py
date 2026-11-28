#!/usr/bin/env python3
"""Check that cmake/SodiumConfigure.cmake accounts for every HAVE_* macro that
the compiled libsodium sources consult.

libsodium's feature macros (HAVE_MMAP, HAVE_GCC_MEMORY_FENCES, ...) come from
its configure script, which libdemos does not run. A macro nobody defines is
silently false, so a submodule update that adds a check would turn a
mitigation off unseen. This script reads each compiled source and every
libsodium header it includes, collects the HAVE_* macros named in #if,
#ifdef, #ifndef and #elif lines, and fails unless each one is probed by the
module (--probed) or listed with a reason as left undefined (--unset
"HAVE_NAME: reason").
"""

import argparse
from pathlib import Path
import re
import sys

DIRECTIVE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|elifdef|elifndef)\b(.*)$")
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]')
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
MACRO = re.compile(r"\bHAVE_\w+")
UNSET = re.compile(r"^(HAVE_\w+): (\S.*)$")


def consulted(root, sources):
    include_dirs = [root / "libsodium/src/libsodium/include/sodium",
                    root / "libsodium/src/libsodium/include/sodium/private"]
    macros = {}
    pending = [root / source for source in sources]
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        seen.add(path)
        text = COMMENT.sub(" ", path.read_text(errors="replace").replace("\\\n", " "))
        for number, line in enumerate(text.splitlines(), 1):
            include = INCLUDE.match(line)
            if include:
                for directory in [path.parent, *include_dirs]:
                    candidate = directory / include[1]
                    if candidate.is_file():
                        pending.append(candidate)
                        break
            directive = DIRECTIVE.match(line)
            if directive:
                for macro in MACRO.findall(directive[1]):
                    macros.setdefault(macro, f"{path.relative_to(root.resolve())}:{number}")
    return macros


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--sources", nargs="+", required=True)
    parser.add_argument("--probed", nargs="+", required=True)
    parser.add_argument("--unset", nargs="+", required=True)
    args = parser.parse_args()

    failures = []
    unset = {}
    for entry in args.unset:
        match = UNSET.match(entry)
        if not match:
            failures.append(f"DEMOS_SODIUM_UNSET entry {entry!r} is not 'HAVE_NAME: reason'")
            continue
        unset[match[1]] = match[2]
    probed = set(args.probed)
    for macro in sorted(probed & set(unset)):
        failures.append(f"{macro} is both probed and listed as unset")

    macros = consulted(args.root.resolve(), args.sources)
    for macro, where in sorted(macros.items()):
        if macro not in probed and macro not in unset:
            failures.append(f"{where} consults {macro}, which cmake/SodiumConfigure.cmake "
                            "neither probes nor lists in DEMOS_SODIUM_UNSET")
    for macro in sorted((probed | set(unset)) - set(macros)):
        print(f"note: no compiled source consults {macro}")
    if failures:
        sys.exit("\n".join(f"FAIL: {failure}" for failure in failures))
    print(f"PASS: the {len(macros)} HAVE_* macros the compiled libsodium sources consult are "
          f"probed ({len(probed & set(macros))}) or listed as unset with a reason "
          f"({len(set(unset) & set(macros))})")


if __name__ == "__main__":
    main()
