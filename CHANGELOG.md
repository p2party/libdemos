# Release changes

## 0.3.0 (unreleased)

This release fixes the defects that a security audit found in the voting library on November 28, 2026. Nothing produced by 0.2.x verifies, decrypts or matches under 0.3.0, and there is no compatibility mode. [Ownership proofs](README.md#ownership-proofs) · [Header with every format and error code](include/demos.h)

### Breaking

- **Ownership proofs are bound to a domain, an action and an expiry.** `generate_proof(PROOF_LEN, IDENTITIES_LEN, domain, action, expiry, current_commit, previous_commit, nonces, public_keys, secret_key, proof)` and `verify_proof(PROOF_LEN, domain, action, now, current_commit, proof)` replace the old functions. A proof is version 2: version (1) ‖ suite (1, Ed25519) ‖ expiry (8, big-endian) ‖ previous commit ‖ the identities ‖ signature, so it is 10 bytes longer. Identity r signs `TH("demos/proof/v2", version ‖ domain ‖ suite ‖ current ‖ previous ‖ n − r ‖ action ‖ expiry)`. The verifier rejects another domain or action, an expired proof and an expiry of 0, and reports these through new error codes (−1 to −8). Before, the signature covered only the current commit, so a copied proof was valid for any purpose.
- **Commitments are tagged.** `commit` returns `TH("demos/commit/v2", details ‖ previous)` instead of `SHA-512(details ‖ previous)`, so no commitment equals a Merkle tree node.
- **Merkle trees follow RFC 9162 with SHA-512.** Leaves hash to `H(0x00 ‖ leaf)`, nodes to `H(0x01 ‖ left ‖ right)`, a lone node is no longer paired with itself, and the empty tree hashes to `SHA-512("")`. Every root differs from 0.2.x. Proofs are lists of 64-byte sibling hashes without direction bytes. `get_merkle_proof(LEAVES_LEN, leaves, LEAF_INDEX, proof)` takes the leaf index instead of searching for a hash. `get_merkle_root_from_proof(LEAVES_LEN, LEAF_INDEX, leaf, PROOF_ARTIFACTS_LEN, proof, root)` and `verify_merkle_proof(LEAVES_LEN, LEAF_INDEX, leaf, root, PROOF_ARTIFACTS_LEN, proof)` take the tree size and leaf index and reject a proof of any other length. A single-leaf tree has an empty proof. Trees are limited to `DEMOS_MERKLE_MAX_LEAVES` leaves.
- **Encryption uses XChaCha20-Poly1305.** Every output is a random 24-byte nonce ‖ ciphertext ‖ 16-byte tag, 40 bytes longer than the plaintext instead of 28. The asymmetric functions derive the sender's crypto_kx transmission key, which is the receiver's reception key; before, both sides used the other half of the key exchange output. The functions report allocation, key and initialisation failures through new error codes, wipe their output when encryption fails and wipe the plaintext when authentication fails.
- `split_secret_with_randomness` takes `COEFFICIENTS_LEN` after the secret and returns −4 unless it equals `SECRET_LEN * THRESHOLD`. Its coefficients are `const`: byte 0 of each row is ignored instead of being overwritten with the secret.
- `random_number_in_range(MIN, MAX, &number)` writes the number and returns 0, or −1 unless MIN < MAX.
- New and renumbered error codes: `random_bytes`, `keypair` and `argon2` return −1 if libsodium cannot be initialised (`argon2` −2 if Argon2id fails). `generate_identities` returns −1 for 0 or more than `DEMOS_PROOF_MAX_IDENTITIES` identities, −2 for initialisation and −3 for key generation. `generate_commit_details` returns −2 above that maximum. `split_secret` returns −4 when the shares would exceed `UINT_MAX` bytes and −5 for initialisation. `restore_secret` returns −3 for oversized shares and −4 for an x coordinate of 0 or a repeated one. `split_secret_with_randomness` returns −5 for oversized shares.
- **The shared library exports only its 25 API functions.** It no longer exports libsodium or internal symbols, so programs that called libsodium through libdemos must link libsodium themselves. On Windows the DLL exports the API with `dllexport`; users of the static library define `DEMOS_STATIC`, which CMake does for `demos_static`. The unused `demos_test` library is gone. [API list](scripts/exported-symbols.txt)
- `sign` and `verify` are declared with the `unsigned int` length that they always used.
- **Build.** libsodium is compiled as configured: `cmake/SodiumConfigure.cmake` runs libsodium's own feature checks, so `sodium_malloc` is the guarded allocator. The build type alone decides optimisation and defaults to Release; `-Ofast`, `-ffast-math` and `-ffp-contract=fast` are gone, and no option leaks into programs that link the libraries. Other build systems compiling these sources need the XChaCha20-Poly1305 and HChaCha20 sources, `CONFIGURED=1` with the detected `HAVE_*` macros, `SODIUM_STATIC`, and `DEMOS_BUILDING` for a DLL.
- **WebAssembly takes its random bytes from libsodium.** The library's own Emscripten `randombytes_random`, `randombytes_buf` and `randombytes` are gone. They clashed with libsodium's `randombytes.c`, which 0.3.0 needs for `randombytes_uniform` and `sodium_init`, so the Emscripten build failed to link. Under Emscripten every random byte now comes from libsodium's JavaScript source. That source uses `crypto.getRandomValues`, then Node's `crypto` module, or a `Module.getRandomValue` the embedder supplies. When none exists, the first call that needs randomness throws `No secure random number generator found`; it never falls back to weaker bytes. `emcmake cmake` builds the static libraries (there is no shared library for WebAssembly) and runs every suite under Node. [WebAssembly build](README.md#building-for-webassembly)

### Fixed

- Shamir sharing evaluated the wrong polynomial whenever every random coefficient of a byte was zero, reading before its buffer. About one in nine threshold-2 splits of a 32-byte key could not be restored. `split_secret_with_randomness` wrote past its coefficient buffer whenever the secret was longer than the threshold.
- The Shamir field arithmetic no longer reads lookup tables at indices taken from secret bytes, which a process sharing the CPU cache could observe. Multiplication is carry-less with masks instead of branches, and division multiplies by b^254 through a fixed chain of multiplications, so the instructions and memory accesses are the same for every byte. Shares and restored secrets are byte-identical to before. On ARM64, restoring is about 30 times slower and splitting up to 3 times slower.
- Encryption silently reused a stale nonce when an internal allocation failed, and ignored AEAD failures.
- The asymmetric decryption leaked memory on every call and checked the wrong pointer after an allocation.
- `random_number_in_range` had undefined behaviour for empty, reversed and large ranges.
- Zero-length inputs no longer hit undefined behaviour, `get_merkle_root` of no leaves no longer reads past an empty allocation, and short ciphertexts are rejected before they are read. A rejected 40-byte ciphertext with a NULL output no longer reaches `explicit_bzero(NULL, 0)`, which glibc declares undefined: a wipe of zero bytes now touches no pointer.
- Every function that needs libsodium initialises it, and keys, chain keys, polynomials, shares and hash states are wiped on every return path.
- Size calculations that could overflow 32 bits are checked before any byte is read.
- The CodeQL workflow builds the project and uploads the Flawfinder results.

### Added

- Known-answer vectors from an independent Python model of the tree and the commitment. [Vectors](__tests__/vectors)
- Builds and tests under AddressSanitizer and UndefinedBehaviorSanitizer (`-DDEMOS_SANITIZE=ON`), allocation-failure and wiping tests, and checks of the shared library's exports and resistance to symbol interposition. CI runs all of them on Linux.
- Four libFuzzer harnesses with seed corpora and a 20,000-run smoke test each in CI (`-DDEMOS_FUZZ=ON`). [Harnesses](fuzz)
- A CI job builds the library with Emscripten 7.0.1, fails on any compiler or linker warning, and runs every suite under Node. That includes a check that a program with no secure random source stops instead of producing bytes.

## Native release 0.2.8

The voting library release packages static and shared libraries for Linux x86-64, macOS x86-64 and ARM64, and Windows x86-64 with MinGW. The release checks compile and run an external C program against each packaged library after verifying the archive's SHA-256. Source and libsodium revisions are included in every archive. Browser and Node users can obtain the maintained WebAssembly binding separately. [Native release](https://github.com/p2party/libdemos/releases/tag/v0.2.8) · [WebAssembly binding](https://github.com/p2party/libdemos-ts)

## November 27, 2026

- The native voting library vendors libsodium 1.0.22 and builds its Argon2 NEON implementation on ARM64. The ledger verifier resolves libsodium from the host distribution in its separate build. [Upstream release](https://github.com/jedisct1/libsodium/releases/tag/1.0.22)

- The native transfer verifier reports an unavailable signature provider as a local failure (exit 2). Validators can retry the original request when the provider recovers. An invalid signature still returns exit 1. [Verifier contract](ledger/README.md)

- Fixed signature verification for a voting commitment proof. A proof now has to authenticate the current commitment. The original voting API uses Ed25519. [Fix](https://github.com/ondemos/libdemos/commit/e116d43)
- Added a separate native transfer format with independently selectable ML-DSA-65 and SLH-DSA-SHA2-192s ownership. Per-ledger masks select the permitted spend and receive suites. The exact encodings are 5,505 and 16,516 bytes respectively. The signed body binds the recipient and network to the spend. [C API](include/demos_ledger.h) · [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- Exposed the verifier as a bounded executable that checks one transfer at a time. It returns the authenticated move ID and output unit. The node must establish ordering, reject reused commitments and commit state atomically. A retry of an identical signed message can refer to its original receipt. [Verifier wire format](ledger/README.md) · [Testnet guide](https://github.com/p2party/p2party-js/blob/master/docs/testnet-1.md)
- Restored Linux CI for the four existing native suites. A second job tests the ledger and packages a static amd64 executable with the crypto libraries used to build it. The initial testnet verifier has SHA-256 `f8f06cf56f5409a7c6071eaa7131f93b729431f4bbf72091e7a2bacdc306027b`. [Native CI](https://github.com/ondemos/libdemos/actions/runs/45985760412) · [Verifier build](https://github.com/ondemos/libdemos/actions/runs/45985760486)
- Confirmed both transfer suites on the public testnet. Ethers submitted the ML-DSA-65 spend at height 2, and viem submitted the SLH-DSA-SHA2-192s spend at height 3. Retrying each signed transfer recovered the same receipt. [Public verification instructions](https://github.com/p2party/p2party-js/blob/master/docs/testnet-1.md)
- Added opt-in local native transfer fuzzing under AddressSanitizer and UndefinedBehaviorSanitizer. [Run the fuzzer](ledger/README.md#fuzz-the-transfer-verifier)

## Roadmap

Testnet 1 uses one validating node, fixed genesis issuance and whole-unit transfers. Public testing covers cross-suite transfers, receipt recovery and double spends. Further work includes independently operated validators and proof-of-stake ordering, suite retirement and key recovery, denomination splitting and joining, and review before a monetary network is proposed. The separate voting-ledger design also requires delegation and reclaim rules. [Testnet roadmap](https://github.com/p2party/p2party-js/blob/master/docs/testnet-1.md)
