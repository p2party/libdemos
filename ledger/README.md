# The ledger's move verifier (move format v2)

This directory holds the stateless verifier of the P2PARTY ledger's moves, format version 2, in C. A validator, the follower and the public API call it on every move. It decides what follows from a move's bytes and from the records the caller supplies for the units it spends: the encoding, the network, the kind, the suites, the amounts, conservation, the expiry bound, each spender's opening of its owner commitment and each post-quantum signature. Everything that needs ledger state stays with the caller. That covers whether the inputs exist and are unspent, whether a commitment was used before, the fee against the fee schedule, positions and validators.

Testnet 1's transfer format (version 1) and its `demos-ledger-verify` executable are gone, with no reader left for them.

[Header with the format, the identifiers and every error code](../include/demos_ledger.h) · [Known-answer vectors](vectors/v2.json)

## The format, in brief

The authoritative description is the comment at the top of [`include/demos_ledger.h`](../include/demos_ledger.h). All integers are big-endian, and `TH(tag, m)` is libdemos's tagged hash `SHA-512(u8 len(tag) || tag || m)`.

- **Body:** a 56-byte header (magic `PL`, version 2, kind, the 32-byte chain ID, `expiry_ms`, the fee, the input and output counts and `extra_len`), then the inputs (unit ID, suite, `SHA-512(nonce)`, public key), the outputs (units of 74 bytes and positions of 138 bytes) and the kind's extra data. A `TRANSFER` has 1 to 8 inputs, 1 to 16 outputs and no extra data.
- **Witness:** one signature per input, in input order, with no length prefix. The wire is body || witness, at most 131,072 bytes.
- **Identifiers:**
  - the move ID is `TH("p2party/ledger/v2/move-id", body)`. It covers the body only, so signing again gives the same move.
  - the witness hash is `TH("p2party/ledger/v2/witness", witness)`.
  - each output ID is `TH("p2party/ledger/v2/output-id", move ID || u16 index)`.
- **Owner commitment:** `TH("p2party/ledger/v2/owner", chain ID || u8 suite || SHA-512(nonce) || SHA-512(public key))`. It binds the network, and `demos_ledger_owner_v2` computes it.
- **Authorization:** input i signs libdemos's ownership-proof statement (`TH("demos/proof/v2", u8 2 || chain ID || u8 suite || commitment || unit ID || u64 1 || move ID || u64 expiry_ms)`). It is built by the same function as `generate_proof`'s and signed in the pure mode of FIPS 204 or 205 with the context string `p2party/ledger/v2/move`.
- **Suites:**

  | ID | Algorithm | Public key | Signature | Testnet 2 |
  |---:|---|---:|---:|---|
  | 1 | ML-DSA-65 | 1,952 | 3,309 | spend and receive |
  | 2 | SLH-DSA-SHA2-192s | 48 | 16,224 | spend and receive |
  | 3 | ML-DSA-87 | 2,592 | 4,627 | known, disabled |
  | 4 | SLH-DSA-SHAKE-256s | 64 | 29,792 | known, disabled |
  | 5 | ML-DSA-44 | 1,312 | 2,420 | never valid in a move |

  A policy enables suites 1 to 4 by bit `1 << (suite - 1)`. `DEMOS_LEDGER_TESTNET2_SPEND_SUITES` and `..._RECEIVE_SUITES` are Testnet 2's choice.
- **Expiry:** non-zero, and `now_ms <= expiry_ms <= now_ms + max_expiry_ms`, where the policy's bound is at most 24 hours.
- **Amounts:** each output amount is between 1 and 2^62. The input records' amounts must equal the outputs plus the fee exactly, and the sum never wraps. The policy's amount rule can also require powers of two, or exactly 1.

A move's size, with one input and unit outputs, matches the ledger design's section 7.1:

| Suite | 1 input, 1 output | 1 input, 2 outputs | Each further input |
|---|---:|---:|---:|
| ML-DSA-65 | 5,520 | 5,594 | 5,390 |
| SLH-DSA-SHA2-192s | 16,531 | 16,605 | 16,401 |
| ML-DSA-87 | 7,478 | 7,552 | 7,348 |
| SLH-DSA-SHAKE-256s | 30,115 | 30,189 | 29,985 |

## The interface

```c
int demos_ledger_check_move(const demos_ledger_policy *p,
                            const demos_ledger_auth *auths, size_t n_auths,
                            const uint8_t *wire, size_t len, uint64_t now_ms,
                            demos_ledger_result *out);
int demos_ledger_owner_v2(const uint8_t chain_id[32], uint8_t suite,
                          const uint8_t nonce_hash[64],
                          const uint8_t pk_hash[64], uint8_t out[64]);
int demos_ledger_rules_digest(uint8_t out[64]);
```

`demos_ledger_check_move` returns 0 for an accepted move and fills `out`: the kind, the move ID, the witness hash, the expiry, the fee, the body's length, the input IDs, and each output's type, suite, commitment, target, amount and ID. On any other result, `out` is all zero.

The function keeps no state and allocates nothing that outlives the call. It does no I/O, leaves the thread's OpenSSL error queue as it found it, and may be called from several threads at once. The checks run in a fixed order, and the first that fails gives the result, so a move with several faults always reports the earliest. The one description of that order is the numbered list "check order" in [`include/demos_ledger.h`](../include/demos_ledger.h), 31 steps from the arguments to the last signature. In outline: the arguments, the policy and the size; the header's structure (magic, version, a known kind, the counts and `extra_len` in range); the policy's kind, this verifier's kinds and the chain; the kind's own count and extra rules; the lists and the witness in wire order, then trailing bytes; the suites against the policy; the amounts; duplicates; the expiry; the records; conservation; every opening; every signature. `vectors/model.py` reads that list and runs its own checks in its order, and the `reject-pair-*` vectors each hold the faults of two neighbouring steps, so an order changed in the code, the header or the model alone fails a test. The shared library `libdemos_ledger` exports these three functions only. It contains no signing or key-generation code, and a test checks both.

### Results

| Code | Name | Meaning |
|---:|---|---|
| 0 | `DEMOS_LEDGER_OK` | accepted |
| −1 | `DEMOS_LEDGER_E_ARGUMENT` | a NULL pointer where data is needed |
| −2 | `DEMOS_LEDGER_E_POLICY` | the policy enables suite 5 or an unknown suite or kind, names an unknown amount rule, or bounds expiry by 0 or by more than 24 hours |
| −3 | `DEMOS_LEDGER_E_SIZE` | the wire is longer than 131,072 bytes |
| −4 | `DEMOS_LEDGER_E_TRUNCATED` | the wire ends inside a field |
| −5 | `DEMOS_LEDGER_E_TRAILING` | bytes follow the last signature |
| −6 | `DEMOS_LEDGER_E_MAGIC` | not `PL` |
| −7 | `DEMOS_LEDGER_E_VERSION` | not version 2 |
| −8 | `DEMOS_LEDGER_E_KIND_UNKNOWN` | kind 0 or above 9 |
| −9 | `DEMOS_LEDGER_E_KIND_DISABLED` | the policy does not enable the kind |
| −10 | `DEMOS_LEDGER_E_KIND_UNSUPPORTED` | enabled, but this verifier checks `TRANSFER` only |
| −11 | `DEMOS_LEDGER_E_CHAIN` | another chain ID |
| −12 | `DEMOS_LEDGER_E_TOO_MANY_INPUTS` | more than 8 inputs |
| −13 | `DEMOS_LEDGER_E_TOO_MANY_OUTPUTS` | more than 16 outputs |
| −14 | `DEMOS_LEDGER_E_EXTRA_TOO_LONG` | `extra_len` above 16,384 |
| −15 | `DEMOS_LEDGER_E_NO_INPUTS` | a `TRANSFER` without inputs |
| −16 | `DEMOS_LEDGER_E_NO_OUTPUTS` | a `TRANSFER` without outputs |
| −17 | `DEMOS_LEDGER_E_EXTRA` | a `TRANSFER` with a non-zero `extra_len` |
| −18 | `DEMOS_LEDGER_E_SUITE_UNKNOWN` | suite 0 or above 5 |
| −19 | `DEMOS_LEDGER_E_SUITE_NOT_LEDGER` | suite 5 in a move |
| −20 | `DEMOS_LEDGER_E_SPEND_SUITE_DISABLED` | an input or position return suite the policy does not enable for spending |
| −21 | `DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED` | a unit output suite the policy does not enable for receiving |
| −22 | `DEMOS_LEDGER_E_OUTPUT_TYPE` | an output that is neither a unit (1) nor a position (2) |
| −23 | `DEMOS_LEDGER_E_AMOUNT` | an output amount of 0 or above 2^62 |
| −24 | `DEMOS_LEDGER_E_AMOUNT_RULE` | an amount the policy's amount rule forbids |
| −25 | `DEMOS_LEDGER_E_DUPLICATE_INPUT` | one unit spent twice |
| −26 | `DEMOS_LEDGER_E_DUPLICATE_OUTPUT` | one commitment receives twice |
| −27 | `DEMOS_LEDGER_E_EXPIRY_ZERO` | `expiry_ms` is 0 |
| −28 | `DEMOS_LEDGER_E_EXPIRED` | `expiry_ms` is before `now_ms` |
| −29 | `DEMOS_LEDGER_E_EXPIRY_TOO_FAR` | `expiry_ms` is after `now_ms + max_expiry_ms` |
| −30 | `DEMOS_LEDGER_E_AUTH_COUNT` | not one record per input |
| −31 | `DEMOS_LEDGER_E_AUTH_MISMATCH` | a record of another kind, unit or suite, or one with a public key |
| −32 | `DEMOS_LEDGER_E_AUTH_AMOUNT` | a record amount of 0 or above 2^62 |
| −33 | `DEMOS_LEDGER_E_CONSERVATION` | the inputs differ from the outputs plus the fee |
| −34 | `DEMOS_LEDGER_E_OPENING` | the revealed key and nonce hash do not open the record's commitment on this chain |
| −35 | `DEMOS_LEDGER_E_SIGNATURE` | a signature does not verify |
| −36 | `DEMOS_LEDGER_E_PROVIDER` | a local fault: OpenSSL could not fetch an algorithm, import a key or allocate |

Every code except −36 rejects the move. −36 is a fault of the host, and a caller must never count it as a rejection.

### The rules digest

`demos_ledger_rules_digest` hashes everything that makes two verifiers agree:

- the rules version, the magic and the format version;
- the tags, the statement's tag and version, and the context string;
- the suite table and what this verifier checks of each kind;
- the size limits, the amount rules;
- the SHA-512 of `vectors/v2.json`.

`demos-ledger --rules` prints it, so two builds can be compared by one value, and the genesis pins it. The encoding is in the header. `ledger_move` rebuilds it from the header's constants and requires the recorded value, `DEMOS_LEDGER_RULES_DIGEST` in `ledger/CMakeLists.txt`, which `ledger_cli_rules` also requires `demos-ledger --rules` to print. The digest hashes `vectors/v2.json` as checked out, so `.gitattributes` marks that file `-text`: a checkout that converted its line endings (`core.autocrlf`) would give the same rules another digest. For this tree it is

```
dbc8616a7d031b3f98af6702ce7a6b3796f10b2d261067cacc9c8402abff7c8a
01ddbaec1c484a4563612d67be422fb9839e5c3f50e2166d492a0a8fda73c934
```

## Build and test

You need CMake 3.28.1 or later, a C toolchain, Python 3, Ninja (optional) and OpenSSL 3.5 or later. Of the vendored libsodium, the ledger compiles only its SHA-512; the one function that file needs from the rest of libsodium, `sodium_memzero`, is `sha512_wipe.c`, through OpenSSL's `OPENSSL_cleanse`. From the repository root:

```sh
cmake -S . -B build -DDEMOS_BUILD_LEDGER=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build -L ledger
```

On macOS with Homebrew, add `-DOPENSSL_ROOT_DIR=$(brew --prefix openssl)`. `-DDEMOS_SANITIZE=ON` runs the ledger tests under AddressSanitizer and UndefinedBehaviorSanitizer. The ledger tests are:

- `ledger_vectors`: every vector gives its code, and an accepted one its whole result. Each wire sits in a heap buffer of exactly its length. The program links the verifier only.
- `ledger_vectors_provider_fault`: under an OpenSSL configuration that loads no signature algorithm, every move that reaches the signatures is a local fault, never a rejection or an acceptance.
- `ledger_vectors_reproduce`: the test signer and the verifier, run again, produce `vectors/v2.json` byte for byte.
- `ledger_vectors_model`: an independent Python model of the codec, the identifiers and every check except the signature (`vectors/model.py`) agrees with every vector. It takes its check order from the header's list and fails if its own steps differ from it.
- `ledger_move`:
  - the rules digest against the header;
  - the identifiers and the statement against an independent construction;
  - hedged re-signing, which keeps the move ID;
  - the arguments and policies the verifier refuses, and the size and expiry bounds at the edges of `uint64_t`;
  - purity, and the decoder's round trip.
- `ledger_bit_flips`: every bit of an ML-DSA-65 public key and signature, every bit of an SLH-DSA-SHA2-192s public key and one bit of every byte of its signature: 58,696 changes, 74,696 checks. Each is rejected for its own reason: the key no longer opens its commitment; against the changed key's own commitment, the signature fails; a changed signature fails.
- `ledger_truncation`: every prefix of a 22,059-byte move is truncated, and the move followed by 1 or 4,096 bytes has trailing bytes. Each sits in an exact-size heap buffer.
- `ledger_threads`: two threads check their own moves 10,000 times each and get the single-threaded answers.
- `ledger_cli_rules`: `demos-ledger --rules` prints the recorded digest.
- `ledger_exported_symbols`: `libdemos_ledger` exports exactly the three functions and imports no OpenSSL signing or key-generation function. It is not registered under the sanitizers.

The test signer (`signer.c`) generates keys from seeds and signs with the deterministic variants: ML-DSA with `rnd = 0^32`, SLH-DSA with `opt_rand = PK.seed`. It is linked only into the tests, the vector generator and the fuzz harness. After a deliberate change of format or rules, regenerate the vectors and record the new digest in `ledger/CMakeLists.txt` and above:

```sh
build/ledger/ledger_vectors_generate > ledger/vectors/v2.json
cmake --build build && build/ledger/demos-ledger --rules
```

The generator refuses to write a vector that the verifier does not accept, or rejects for another reason than the one the vector is named for.

## Fuzz the verifier

`ledger/fuzz/move_fuzz.c` takes a policy, a time, the records and a wire. Its seeds are the vectors. It requires these properties:

- the same check twice gives the same answer;
- a rejection leaves the result zeroed, and no input ever causes a local fault;
- an accepted wire is byte for byte what the signer produces for the decoded content: the body encoded again, and each input's deterministic signature by the fixture key whose public key it reveals. A second valid signature, a tolerated non-canonical encoding or an unknown key all stop the fuzzer.

With Clang and libFuzzer:

```sh
cmake -S . -B build/fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DDEMOS_FUZZ=ON -DDEMOS_BUILD_LEDGER=ON
cmake --build build/fuzz
ctest --test-dir build/fuzz -R '^fuzz_move'
build/fuzz/ledger/move_fuzz -max_total_time=600 build/fuzz/ledger/corpus/move build/fuzz/ledger/seeds/move
```

`ctest -R '^fuzz_move'` writes the seeds and runs 20,000 inputs. The verifier and the signer are compiled with coverage, AddressSanitizer and UndefinedBehaviorSanitizer; OpenSSL is the installed build.
