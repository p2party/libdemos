#!/usr/bin/env python3
"""Link __tests__/interposition.test.c against a built libdemos shared library
and run it.

The program exports its own accept-all verify and
crypto_sign_ed25519_verify_detached. On ELF platforms, where a shared
library's calls through default-visibility symbols can be preempted by the
executable, it shows whether verify_proof still rejects a broken signature.
Mach-O's two-level namespace never preempts these calls, so there the check
only confirms that the program runs.
"""

import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, help="libdemos.so or libdemos.dylib")
    args = parser.parse_args()
    library = args.library.resolve()
    compiler = os.environ.get("CC", "cc")
    with tempfile.TemporaryDirectory() as scratch:
        program = Path(scratch) / "interposition"
        # No -Werror: the program's own verify takes pointers where the header
        # declares arrays, which GCC's -Wvla-parameter reports.
        flags = ["-std=c11"]
        if platform.system() == "Linux":
            flags.append("-rdynamic")
        subprocess.run([compiler, *flags, str(ROOT / "__tests__/interposition.test.c"),
                        str(library), f"-Wl,-rpath,{library.parent}", "-o", str(program)],
                       check=True)
        result = subprocess.run([str(program)])
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
