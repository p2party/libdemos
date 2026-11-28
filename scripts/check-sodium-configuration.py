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

An include it cannot find under libsodium is not followed. A quoted include
names a libsodium header, so one that is missing fails the check unless it is
listed with a reason (--unresolved "name: reason"); the system headers of
angle-bracket includes are listed in the output.

Probing a macro is not defining it: --required names macros that the probes
must have defined for this compiler (the memory fences with GCC and Clang),
checked against the definitions in --defined.
"""

import argparse
from pathlib import Path
import re
import sys

DIRECTIVE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|elifdef|elifndef)\b(.*)$")
INCLUDE = re.compile(r'^\s*#\s*include\s*([<"])([^">]+)[">]')
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
MACRO = re.compile(r"\bHAVE_\w+")
REASON = re.compile(r"^(\S+): (\S.*)$")


def consulted(root, sources):
    include_dirs = [root / "libsodium/src/libsodium/include/sodium",
                    root / "libsodium/src/libsodium/include/sodium/private"]
    macros = {}
    unresolved = {}
    pending = [root / source for source in sources]
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        seen.add(path)
        text = COMMENT.sub(" ", path.read_text(errors="replace").replace("\\\n", " "))
        where = path.relative_to(root.resolve())
        for number, line in enumerate(text.splitlines(), 1):
            include = INCLUDE.match(line)
            if include:
                for directory in [path.parent, *include_dirs]:
                    candidate = directory / include[2]
                    if candidate.is_file():
                        pending.append(candidate)
                        break
                else:
                    unresolved.setdefault((include[1], include[2]), f"{where}:{number}")
            directive = DIRECTIVE.match(line)
            if directive:
                for macro in MACRO.findall(directive[1]):
                    macros.setdefault(macro, f"{where}:{number}")
    return macros, unresolved


def reasons(entries, option, failures):
    named = {}
    for entry in entries:
        match = REASON.match(entry)
        if not match:
            failures.append(f"{option} entry {entry!r} is not 'NAME: reason'")
            continue
        named[match[1]] = match[2]
    return named


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--sources", nargs="+", required=True)
    parser.add_argument("--probed", nargs="+", required=True)
    parser.add_argument("--unset", nargs="+", required=True)
    parser.add_argument("--unresolved", nargs="*", default=[])
    parser.add_argument("--defined", nargs="*", default=[])
    parser.add_argument("--required", nargs="*", default=[])
    args = parser.parse_args()

    failures = []
    unset = reasons(args.unset, "DEMOS_SODIUM_UNSET", failures)
    allowed = reasons(args.unresolved, "--unresolved", failures)
    probed = set(args.probed)
    for macro in sorted(probed & set(unset)):
        failures.append(f"{macro} is both probed and listed as unset")

    macros, unresolved = consulted(args.root.resolve(), args.sources)
    for macro, where in sorted(macros.items()):
        if macro not in probed and macro not in unset:
            failures.append(f"{where} consults {macro}, which cmake/SodiumConfigure.cmake "
                            "neither probes nor lists in DEMOS_SODIUM_UNSET")
    for macro in sorted((probed | set(unset)) - set(macros)):
        print(f"note: no compiled source consults {macro}")

    system = []
    for (delimiter, name), where in sorted(unresolved.items()):
        if delimiter == "<":
            system.append(name)
        elif name in allowed:
            print(f"note: {where} includes \"{name}\", which does not exist: {allowed[name]}")
        else:
            failures.append(f"{where} includes \"{name}\", which is not under libsodium "
                            "and is not listed with a reason")
    for name in sorted(set(allowed) - {name for (_, name) in unresolved}):
        failures.append(f"\"{name}\" is listed as unresolved, but every include of it resolves "
                        "or none exists")
    print(f"note: {len(system)} system headers are not followed: {', '.join(system)}")

    defined = {definition.split("=", 1)[0] for definition in args.defined}
    for macro in args.required:
        if macro not in defined:
            failures.append(f"{macro} must be defined with this compiler, but its probe failed")

    if failures:
        sys.exit("\n".join(f"FAIL: {failure}" for failure in failures))
    print(f"PASS: the {len(macros)} HAVE_* macros the compiled libsodium sources consult are "
          f"probed ({len(probed & set(macros))}) or listed as unset with a reason "
          f"({len(set(unset) & set(macros))})" +
          (f", and {', '.join(args.required)} are defined" if args.required else ""))


if __name__ == "__main__":
    main()
