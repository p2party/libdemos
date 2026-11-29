# @ondemos/libdemos

This repository provides cryptographic tools for digital democracies.

This repository builds the native C voting library as a shared or static library. The TypeScript binding maintains the browser and Node WebAssembly build. [WebAssembly bindings](https://github.com/p2party/libdemos-ts)

The code has not undergone any external security audits yet. Use at your own risk.

## The P2PARTY ledger's move verifier

The optional ledger library (`ledger/`, `include/demos_ledger.h`) is the stateless verifier of the P2PARTY ledger's moves, format version 2, for Testnet 2: transfers, reclaims of bonded positions, validator registrations, key rotations, endpoint changes and retirements, and evidence of equivocation. It checks a move's encoding, its network, suites, amounts, conservation and expiry. It also checks that each authorizer's key opens the commitment or the validator ID the caller's record gives, and verifies each ML-DSA or SLH-DSA signature over libdemos's ownership-proof statement, and each evidence header's over its block message. Whether the inputs are unspent, and everything else that needs ledger state, stays with the node. This development library targets v2. The public Testnet 1 service still uses its released v1 verifier. The voting, encryption and Merkle APIs also changed their formats in 0.3.0. [Changes](CHANGELOG.md)

Build it with `-DDEMOS_BUILD_LEDGER=ON` and OpenSSL 3.5 or newer; of the vendored libsodium it compiles only SHA-512. `demos-ledger --rules` prints the digest of the rules it checks, which a network's genesis pins. [Format, interface, error codes and build instructions](ledger/README.md)

The native worker gives a validator a framed interface to the v2 rules. It checks moves across requests and supports purpose-limited signing when started with a private key directory. [Build the worker and inspect its replies](ledger/worker.md)

## Introduction

This library relies heavily on Ed25519 public-secret key pairs and their related operations, which are provided by [libsodium](https://github.com/jedisct1/libsodium), which is a battle-tested project.

In the  [src](src) folder, there are the functions that enable private liquid democracy according to [this paper](https://arxiv.org/pdf/2302.14421). There is an example in the __tests__ folder.

It also has [Shamir secret sharing](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing) functionality, where a user can split and restore a secret through the Shamir threshold sharing scheme. 

The library also has mnemonic generation, validation and Ed25519 key pair from mnemonic functionality that was inspired by [bip39](https://github.com/bitcoinjs/bip39) but instead of Blake2b we use Argon2 and instead of SHA256 we use SHA512, both of which can be found in libsodium.

Finally, you can calculate [Merkle roots](https://en.wikipedia.org/wiki/Merkle_tree), proofs and validate proofs from trees. 

## Ownership proofs

A receiver generates n identities, each a 32-byte nonce and an Ed25519 key pair. `generate_commit_details` chains them with HMAC-SHA512 in ladder order. `commit` combines the result with the previous commit as `TH("demos/commit/v2", details ‖ previous)`, where `TH(tag, m) = SHA-512(len(tag) ‖ tag ‖ m)`. The tag keeps a commitment apart from every Merkle tree node.

Identity r proves ownership with `generate_proof`. The proof reveals identities r to n−1, and identity r signs it. The signature covers a format version, a 32-byte domain chosen by the caller (a chain, election or deployment ID), the signature suite, the current and previous commits, the number of identities in the proof, a 64-byte hash of the action the proof authorises, and an expiry. A copied proof therefore cannot be presented for another action, in another deployment or after its expiry. Every proof expires: an expiry of 0 is rejected.

`verify_proof` takes the expected domain and action and the caller's current time or block height. It returns the number of identities in the proof, n − r, and a higher number takes precedence. The protocol that consumes proofs must still order the actions it accepts and reject a second use of a commit. Ed25519 is the only suite for now. The suite byte is part of the proof, so post-quantum suites can be added. [Proof layout and error codes](include/demos.h) · [Paper](https://arxiv.org/pdf/2302.14421)

## Files

The [chacha20poly1305](src/chacha20poly1305) directory contains symmetric and asymmetric authenticated encryption with XChaCha20-Poly1305 (IETF). Every output is a random 24-byte nonce, the ciphertext and a 16-byte tag. The asymmetric functions convert the Ed25519 keys to X25519 and derive the key with libsodium's key exchange, so the key depends on both public keys and on the direction of the message.

The [merkle](src/merkle) directory contains RFC 9162 Merkle trees over 64-byte leaves with SHA-512: a root, an inclusion proof for a leaf index, a root from a proof and a proof verification. The verifiers take the tree size and the leaf index, and the caller must authenticate the size together with the root.

The [shamir](src/shamir) directory contains Shamir secret splitting and restoration over GF(2^8), one polynomial per secret byte. `split_secret` draws the coefficients from the libsodium generator; `split_secret_with_randomness` takes them from the caller.

The [utils](src/utils) directory contains helper methods such as cryptographic random slicing of arrays etc.

## Using a native release

Version 0.2.8 provides shared and static libraries for Linux x86-64, macOS Intel, macOS Apple Silicon and Windows x86-64 with MinGW. Each archive includes the C header, the required libsodium headers, licenses and the exact source revisions in `BUILDINFO.txt`. The Windows archive also contains a DLL import library. [Release assets and SHA-256 checksums](https://github.com/p2party/libdemos/releases/tag/v0.2.8)

Download the archive for your platform and `SHA256SUMS` from the same release. On macOS or Linux, compare the archive's digest with the line for that filename. For example, on Linux run

```sh
sha256sum libdemos-0.2.8-linux-x86_64.tar.gz
tar -xzf libdemos-0.2.8-linux-x86_64.tar.gz
cc -std=c11 -Ilibdemos-0.2.8-linux-x86_64/include consumer.c \
  libdemos-0.2.8-linux-x86_64/lib/libdemos_static.a -lm -o consumer
./consumer
```

On macOS, `shasum -a 256` prints the digest. On Windows, use `Get-FileHash -Algorithm SHA256`. When statically linking with MinGW, compile the consumer with `-DDEMOS_PUBLIC=`. For dynamic linking on Windows, link to `libdemos.dll.a` and place `libdemos.dll` beside the executable or in its DLL search path. The consumer source calls SHA-512, generates a signing key, verifies a signature and rejects a changed signature. [Consumer example](scripts/native-consumer.c)

## Building from source

A recursive checkout includes the pinned libsodium source. To build and run the native C tests on macOS or Linux, install CMake 3.28.1 or later, a C toolchain and Python 3, which several checks use, then run

```sh
git clone --recurse-submodules https://github.com/p2party/libdemos.git
cd libdemos
./build.sh
```

The release build also requires Ninja and Python 3.12 or later. From a clean checkout, run `python3 scripts/build-native-package.py dist --tests N`, where N is the number of tests the platform must run (the release workflow gives it for each platform: 23 on Linux with valgrind, 22 on macOS, 18 on Windows); the package fails if another number ran. Verify both packaged libraries from a separate consumer directory with `python3 scripts/check-native-package.py dist/*.tar.gz`. To check a downloaded release archive, pass `--checksums SHA256SUMS` to that same command. MinGW builds use GCC and G++. [Release workflow](.github/workflows/release.yml)

The native suites cover commitments and ownership proofs, Shamir sharing, cryptography, Merkle trees with known-answer vectors, edge paths and size limits, libsodium initialisation, allocation failures and secret wiping. Two checks also confirm that the shared library exports only its API and that an application's own `verify` cannot replace the library's. `./build.sh -DDEMOS_SANITIZE=ON` runs every suite under AddressSanitizer and UndefinedBehaviorSanitizer; CI runs both builds on Linux. Where valgrind is installed, a constant-time test runs the Shamir code and the other functions whose secrets reach only constant-time code under memcheck, with the secrets marked undefined, and fails on any branch or memory address that depends on them; the configure output says whether it is registered. memcheck sees native code only. For WebAssembly there is no test: one module, built once with Emscripten 7.0.1 at `-O3` and read by hand with Binaryen's `wasm-dis` on November 28, 2026, had in its Shamir functions no `select`, no branch on a value derived from a secret and no load at such an address. Another toolchain, version or optimisation level may differ. The empty assembly statement that keeps native compilers from turning the masks back into branches compiles to nothing there. What the engine's own compiler (V8, SpiderMonkey, JavaScriptCore, Wasmtime and others) generates from those masks cannot be known from the module, and nothing here tests it. The library, the tests and the fuzz harnesses build with `-Wall -Wextra` and further warnings, and `-DDEMOS_WERROR=ON`, which CI uses, makes any of them fail the build. `-DBUILD_TESTING=OFF` builds the libraries without the tests and without Python. The optional ledger module has its own tests (`ctest -L ledger`) and CI workflow. [Native tests](__tests__) · [Ledger tests](ledger/test)

Four libFuzzer harnesses cover ownership proofs, Merkle trees, Shamir sharing and decryption. Each checks properties as well as memory safety: a changed proof, domain, action, commit or time must be rejected, every Merkle root must match a reference implementation, and every split must restore. Build them with Clang and `-DDEMOS_FUZZ=ON`; `ctest -R fuzz_` runs each one 20,000 times from its seed corpus, and CI does the same. Run a harness directly for longer, for example `build/fuzz/proof_fuzz -max_total_time=600 build/fuzz/corpus/proof fuzz/corpus/proof`. [Harnesses](fuzz)

With `-DDEMOS_BUILD_LEDGER=ON` a fifth harness fuzzes the move verifier from its known-answer vectors. It requires an accepted wire to be exactly the one the test signer makes for what was decoded, so no signature or encoding is malleable. [Fuzz the move verifier](ledger/README.md#fuzz-the-verifier)

### Building for WebAssembly

With Emscripten 7.0.1 activated, `emcmake cmake -S . -B build-wasm -DCMAKE_BUILD_TYPE=Release`, then `cmake --build build-wasm` and `ctest --test-dir build-wasm`, build the static libraries and run every suite under Node. Four checks do not apply to a single WebAssembly module and are not registered: the shared library's export list, the symbol interposition test (there is no shared library or dynamic symbol table), the `_FORTIFY_SOURCE` test (Emscripten's C library has no fortified functions), and the fuzz harnesses (libFuzzer is native only). Two checks are added: random bytes must come from libsodium's JavaScript source, and a program with every secure source removed must stop with `No secure random number generator found` before it produces a byte. The suites link with `-sNODERAWFS=1`, so they can read their vectors from the host, `-sALLOW_MEMORY_GROWTH=1`, because Argon2id needs 64 MiB, and `-sEXIT_RUNTIME=1`. CI runs the same build. [Test configuration](__tests__/CMakeLists.txt)

A binding that compiles the sources with its own build should do the following:

- Compile `src/demos.c` as one translation unit, together with the libsodium sources in `DEMOS_SODIUM_SOURCES` in [CMakeLists.txt](CMakeLists.txt). Leave out `randombytes_sysrandom.c`, which Emscripten never uses.
- Define the macros this CMake prints as "libsodium configuration" for Emscripten (`CONFIGURED=1`, `NATIVE_LITTLE_ENDIAN=1` and the detected `HAVE_*`), and also `SODIUM_STATIC`, `DEMOS_STATIC`, `MINIMAL` and `SODIUM_LIBRARY_MINIMAL`.
- Do not use `-pthread`.
- Do not define any `randombytes_*` function: libsodium's `randombytes.c` provides the generator.
- Provide at least 64 MiB of memory for Argon2id, or allow memory growth.
- libsodium's source takes `crypto.getRandomValues` from `window` or `self`, and otherwise loads Node's `crypto` module with `require`. Under Node, Emscripten's output defines `require` whenever `node` is in its `-sENVIRONMENT` list, which it is by default; an ES module (`-sEXPORT_ES6`) gets it through `createRequire`. Such a module needs nothing more. A binding must set `Module.getRandomValue`, to a function that returns a uniformly random 32-bit unsigned integer from `crypto.getRandomValues`, before its first call when its module can run under Node without that `require`: an ES module built without `node` in `-sENVIRONMENT` (for example `-sENVIRONMENT=web,worker`), or a module that a bundler rewrote so that `require` is gone. Without a source, every call that needs randomness throws `No secure random number generator found`.

## License

The source code is licensed under the terms of the Affero General Public License version 3.0 (see [LICENSE](LICENSE)).

## Copyright

Copyright (C) 2024 Deliberative Technologies P.C.
