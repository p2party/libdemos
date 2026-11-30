# Native transfer verifier

Build with `cmake -S ledger -B build/ledger`, `cmake --build build/ledger`, and `ctest --test-dir build/ledger`. The library uses OpenSSL 3.5 or later and libsodium. `demos-ledger-verify --version` returns `demos-ledger-verify/1`. With no arguments the executable reads one binary request to end-of-file and writes a 193-byte reply on success. Exit 1 means the input or transfer was rejected. Exit 2 indicates an invocation or I/O failure. Each process handles one transfer.

All integers use big-endian byte order. The input owner’s suite determines the exact signed transfer length. A transfer carries a 244-byte fixed body prefix, the raw public key and the signature.

| Suite ID | Signature algorithm | Policy bit | Public key bytes | Signature bytes | Transfer bytes |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | ML-DSA-65 | 1 | 1,952 | 3,309 | 5,505 |
| 2 | SLH-DSA-SHA2-192s | 2 | 48 | 16,224 | 16,516 |
| 3 | ML-DSA-87 | 4 | 2,592 | 4,627 | 7,463 |
| 4 | SLH-DSA-SHAKE-256s | 8 | 64 | 29,792 | 30,100 |

Public Testnet 1 authorizes IDs 1 and 2 (mask 3). A separate genesis can enable additional suites independently for spends and receipts. For example, spend mask 4 and receive mask 8 require ML-DSA-87 authorization of a transfer to an SLH-DSA-SHAKE-256s commitment. A spend from that commitment then requires bit 8 in the spend mask. [ML-DSA standard](https://csrc.nist.gov/pubs/fips/204/final) · [SLH-DSA standard](https://csrc.nist.gov/pubs/fips/205/final)

The following fields precede the signed transfer on the verifier’s standard input.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII `DLV1` |
| 4 | 32 | Ledger ID from trusted node configuration |
| 36 | 1 | Permitted input suites, nonzero bitmask 1–15 |
| 37 | 1 | Permitted output suites, nonzero bitmask 1–15 |
| 38 | 8 | Proposed inclusion height |
| 46 | 64 | Input ID from stored unspent unit |
| 110 | 8 | Stored input weight |
| 118 | 1 | Stored input signature suite |
| 119 | 64 | Stored input owner commitment |
| 183 | variable | Complete signed transfer |

The reply carries the 64-byte move ID, 64-byte new unit ID, one-byte recipient suite and 64-byte recipient commitment in that order. The original unit weight carries forward. The executable verifies the input with `demos_ledger_apply_transfer_id` and emits no state on refusal. The caller authenticates the input state, chooses the height, enforces lifetime commitment uniqueness and commits the spend and log entry atomically. Unit IDs, commitments and native move IDs are 64 bytes.

`demos-ledger-fixture` is generated only for test builds. It emits JSON containing newly signed synthetic transfers and their public commitments, including competing spends at the maximum denomination. Pass `--extended-suites` to produce a separate two-transfer chain from suite 3 to 4 to 1. The ephemeral signing keys stay in that process. With Node 26.13.1 or later available at configure time, CTest also checks signatures in both directions between Node and the native verifier, independently derives the move and output IDs, and rejects malformed or unauthorized requests.

The verifier returns status 1 for a rejected wire and status 2 for a local failure, including a missing OpenSSL signature provider. A validator aborts replay on status 2. The detailed C API supplies this distinction through `demos_ledger_apply_transfer_status`.

## Offline receipt log

`demos-ledger-log` reads receipt move IDs in ascending ledger height. Height 1 is index 0. Genesis contributes zero leaves. The leaf digest is `SHA512(0x00 || move_id)`, where `move_id` is the 64-byte binary native identifier. The digest of an internal node is `SHA512(0x01 || left || right)`. The empty root is SHA-512 of zero bytes. For an uneven tree, split at the largest power of two strictly smaller than its size. The existing voting Merkle functions have their own encoding. [RFC 9162 tree and proof construction](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1) · [C API](../include/demos_ledger_log.h)

IDs, roots and proof nodes use `0x` followed by 128 lowercase hex digits. On stdin and stdout each record ends with one LF. An empty file encodes zero records. Sizes and zero-based indices on the command line use unsigned 64-bit lowercase hex quantities such as `0x0` or `0x10`, with no leading zeroes. Inclusion and consistency proofs contain only the required sibling or subtree hashes in RFC order, beginning at the lowest level. The position and sizes determine orientation.

For an export containing three receipts, these commands calculate the root and create proofs for the third receipt and the prefix of length two.

```sh
build/ledger/demos-ledger-log root < receipt-ids.txt
build/ledger/demos-ledger-log inclusion 0x2 < receipt-ids.txt > third.proof
build/ledger/demos-ledger-log consistency 0x2 < receipt-ids.txt > extension.proof
```

Supply the expected move ID and the authenticated roots at heights two and three in the variables below. The verifier can run offline with only the proof and these public inputs.

```sh
build/ledger/demos-ledger-log verify-inclusion 0x3 0x2 "$MOVE_ID" "$ROOT_AT_3" < third.proof
build/ledger/demos-ledger-log verify-consistency 0x2 0x3 "$ROOT_AT_2" "$ROOT_AT_3" < extension.proof
```

Successful verification prints `ok`. Exit 1 rejects invalid input or a failed proof. Exit 2 reports an invocation, allocation or I/O failure. The local CLI accepts up to 1,048,576 receipts for proof generation. The C API uses an in-memory array and logarithmic stack space. Proof verification accepts any unsigned 64-bit size with up to 65 hashes. For equal sizes, consistency requires equal roots and an empty proof. For a zero-length prefix, the verifier checks the empty root and an empty proof. Every authenticated history contains that prefix.

A checkpoint authenticates a root and size for a particular chain and genesis. Inclusion establishes the position of the identified move. Consistency establishes that the earlier history is a prefix of the later one. Transfer validity requires replay of the ledger rules. Current spendability requires a trusted state or a state proof.

CTest runs C proof and boundary checks. With Python 3 installed at configure time it also compares the CLI with an independent SHA-512 implementation, including a 65-node proof for a tree of size `0xffffffffffffffff`. To fuzz generated proofs, configure the sanitizer build below, then run

```sh
cmake --build build/fuzz --target ledger_log_fuzz
build/fuzz/ledger_log_fuzz -max_len=256 -max_total_time=30
```

## Offline state proofs

A client can check whether a unit has been spent, a move has been applied, or an owner commitment has already been used. Genesis inserts every allocated owner commitment. For each accepted whole-unit transfer, the validator atomically inserts the input ID as `spent`, the native move ID as `move` and the recipient commitment as `owner`. The owner claim uses the full 64-byte commitment from the signed wire. An input and a recipient pass the single-use rule only when their corresponding entries are absent before execution. [C API](../include/demos_ledger_state.h)

The native sparse tree stores the SHA-512 digest at depth 32 for each occupied leaf, using the same space that a branching node uses for its children. When a new claim splits a compressed path, both construction and proof generation can reuse the 480 levels already hashed. Deeper splits still derive their digest directly from the leaf. The verifier independently reconstructs the full 512-level path. On an M2 Max, an append of 1,024 claims to a tree containing 593 took a median 273.4 ms, down from 455.5 ms in six alternating pairs. Every intermediate root matched the previous executable. [Benchmark and raw measurements](https://github.com/p2party/p2party-server/blob/master/tools/ordering/component-timings.md)

Each branch hashes a 137-byte block consisting of the one-byte domain length, the eight bytes of `smt/node`, and two 64-byte child hashes. The native library passes that block to OpenSSL’s SHA-512 provider in one call. If the provider is unavailable, libsodium hashes the same block. Across six alternating pairs on an Apple M2 Max, extending a 593-claim tree by 1,024 claims took 142.75 ms at the median with OpenSSL and 270.91 ms with the previous backend. Each intermediate root matched the previous executable. [OpenSSL Project, *EVP message digests*](https://docs.openssl.org/3.5/man3/EVP_DigestInit/) · [Validator and native measurements](https://github.com/p2party/p2party-server/blob/master/tools/ordering/component-timings.md)

The ordered log and state set share a checkpoint. A wallet checks the chain, genesis, height and both roots against a checkpoint it accepts as current. It can then establish a unit's creation from its pinned genesis or from a signed transfer bound to an included move. It checks the unit's full owner, weight, and a fresh absence proof for the unit's spent marker. A spent-marker proof alone says nothing about whether a unit was issued. Roots and paths generated by this tool have no signature of their own.

Write `H(t, m) = SHA512(u8(len(t)) || ASCII(t) || m)`. Keys are `H("smt/spent", id)`, `H("smt/move", id)` and `H("smt/owner", commitment)`. Each identifier is 64 bytes. Read the 512 key bits most significant first from root to leaf. A present leaf is `H("smt/leaf", key)`, an empty leaf is `H("smt/empty", "")`, and each branch is `H("smt/node", left || right)`. Recursively hashing a pair of equal empty children defines the default digest at each height. Insertion order does not affect the root.

The proof consists of the four ASCII bytes `DSS1`, one kind byte (1 spent, 2 move, 3 owner), one presence byte (0 or 1), the original 64-byte identifier, a 64-byte bitmap and zero or more 64-byte sibling digests. Bitmap bit zero is the high bit of byte zero and represents root depth zero. A set bit includes that sibling, in ascending depth order. A clear bit uses the default sibling at that depth. Explicit default siblings and trailing bytes are invalid. Proofs range from 134 to 32,902 bytes.

For offline exports, the set file contains one `KIND 0x<128 lowercase hex digits>` line per entry, with a single ASCII space and a final LF. Duplicate entries are invalid. The CLI accepts up to 65,536 entries. A single `-` in a file position reads standard input. The following commands create and check a witness for an as-yet-unspent unit.

```sh
root=$(build/ledger/demos-ledger-state root state.txt)
build/ledger/demos-ledger-state prove state.txt spent "$unit_id" > spent.proof
build/ledger/demos-ledger-state verify "$root" spent "$unit_id" absent spent.proof
build/ledger/demos-ledger-state insert-root "$root" spent "$unit_id" spent.proof
```

The last command computes the root after adding just that marker. A complete transfer also needs the other two insertions and native authorization. Supply proofs sequentially against the intermediate roots when checking a transition without the full set.

## Fuzz the transfer verifier

Use Clang with libFuzzer and its sanitizer runtimes, CMake, Python 3.9 or later, OpenSSL 3.5 or later and libsodium. From the repository root, run

```sh
cmake -S ledger -B build/fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=RelWithDebInfo -DDEMOS_LEDGER_FUZZ=ON
cmake --build build/fuzz --parallel --target ledger_transfer_fuzz demos-ledger-fixture demos-ledger-verify ledger_transfer_test
build/fuzz/ledger_transfer_test
build/fuzz/demos-ledger-fixture | python3 ledger/fuzz/seed_corpus.py build/fuzz/corpus build/fuzz/demos-ledger-verify
build/fuzz/demos-ledger-fixture --extended-suites | python3 ledger/fuzz/seed_corpus.py build/fuzz/corpus build/fuzz/demos-ledger-verify
build/fuzz/ledger_transfer_fuzz -max_len=30230 -max_total_time=45 build/fuzz/corpus
```

The fixture generates a signed spend for each suite with ephemeral local keys. LibFuzzer mutates the public input state and signed bytes, including their lengths. On rejection the input unit must stay intact. On acceptance its weight must be conserved, its owner and ID must change, and the same transfer must fail against the new state. ASan and UBSan instrument the verifier and harness. OpenSSL and libsodium use their installed builds.

The fuzzer is opt-in and runs locally. Keep the generated corpus for longer runs and adjust `-max_total_time` for the time available. The executable works offline after the build dependencies are installed.
