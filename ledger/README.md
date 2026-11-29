# The ledger's move verifier (move format v2)

This C library verifies the signed bytes of a proposed P2PARTY v2 move against the records its caller supplies. It supports transferring units, reclaiming a bonded position, registering a validator, rotating a key, changing an endpoint, retiring a validator and presenting evidence of conflicting headers. A receiving commitment binds the network and signature suite to the nonce and public-key hashes. Opening it and signing the move authorizes that particular action. The node must still look up unspent inputs, establish committee membership in the evidence epoch, check the state-dependent fee and bond rules and agree on the order. [D. Karoukis, *Publicly verifiable delegative democracy with secret voting power*, arXiv:2302.14421v2 (2023)](https://arxiv.org/abs/2302.14421v2)

Two signature families are exercised in the development policy. ML-DSA uses module lattices and SLH-DSA uses hashes. Their sizes and permitted roles are listed below. The 259 deterministic vectors compare the C verifier with an independent Python model. Release tests, sanitizer runs and a local libFuzzer run check implementation behavior. The public Testnet 1 service and wallet still use their published v1 verifier. Switching the network to v2 requires a separate state and consensus rollout. [NIST, FIPS 204 (2024)](https://doi.org/10.6028/NIST.FIPS.204) · [NIST, FIPS 205 (2024)](https://doi.org/10.6028/NIST.FIPS.205) · [Project field note](https://p2party.com/blog/recovering-transfers-and-verifying-ledger-moves/)

[Header with the format, the identifiers and every error code](../include/demos_ledger.h) · [Known-answer vectors](vectors/v2.json)

The POSIX native worker applies these same rules over standard input and output. It returns the move and output IDs needed by a validator and reports a local provider fault separately from an invalid move. [Native worker, wire format and custody](worker.md)

## The format, in brief

The authoritative description is the comment at the top of [`include/demos_ledger.h`](../include/demos_ledger.h). All integers are big-endian, and `TH(tag, m)` is libdemos's tagged hash `SHA-512(u8 len(tag) || tag || m)`.

- **Body:** a 56-byte header (magic `PL`, version 2, kind, the 32-byte chain ID, `expiry_ms`, the fee, the input and output counts and `extra_len`), then the inputs (unit ID, suite, `SHA-512(nonce)`, public key), the outputs (units of 74 bytes and positions of 138 bytes) and the kind's extra data.
- **Witness:** one signature per authorizer, with no length prefix: the inputs' in input order, then the kind's own authorizer's. The wire is body || witness, at most 131,072 bytes.
- **Kinds** (`pk` is the suite's public key):

  | Kind | Inputs / outputs | Extra data | Its own authorizer |
  |---|---|---|---|
  | 1 `TRANSFER` | 1–8 / 1–16 | none | none |
  | 2 `RECLAIM` | 0 / 0 | position ID 64, owner suite 1, `SHA-512(owner nonce)` 64, owner `pk`, destination suite 1, destination commitment 64 | the owner, whose key opens the position's return commitment |
  | 3 `VALIDATOR` register | 1–8 / 0–16 | `0x01`, operator suite 1, operator `pk`, `for_epoch` 4, consensus suite 1, consensus `pk`, `endpoint_len` 1, endpoint, `commission_bps` 2 | the operator key it reveals |
  | 3 `VALIDATOR` rotate | 0 / 0 | `0x02`, validator ID 64, `signer_role` 1, `for_epoch` 4, consensus suite 1, consensus `pk` | role 0: the current consensus key; role 1: the operator key; both from the record |
  | 3 `VALIDATOR` endpoint | 1–8 / 0–16 | `0x03`, validator ID 64, `endpoint_len` 1, endpoint | the operator key, from the record |
  | 3 `VALIDATOR` retire | 0 / 0 | `0x04`, validator ID 64 | the operator key, from the record |
  | 4 `EVIDENCE` | 0 / 0 | evidence kind 1 (1 equivocation, 2 execution conflict), `len_a` 4, header a, `len_b` 4, header b, each header its body and its signature | none |

  Kinds 5 to 9 are refused as not checked here. A block header body is Appendix A.2 of the ledger design, 398 bytes and 70 per parent; the header documents every field and the rules a header must meet. An equivocation's headers are of this chain, one author, one epoch and one round, and differ; an execution conflict's are of this chain, one author and one epoch, attest one commit index and differ in another exec field.
- **Identifiers:**
  - the move ID is `TH("p2party/ledger/v2/move-id", body)`. It covers the body only, so signing again gives the same move.
  - the witness hash is `TH("p2party/ledger/v2/witness", witness)`.
  - each output ID is `TH("p2party/ledger/v2/output-id", move ID || u16 index)`.
  - the validator ID is `TH("p2party/ledger/v2/validator-id", chain ID || u8 operator suite || SHA-512(operator public key))`.
- **Owner commitment:** `TH("p2party/ledger/v2/owner", chain ID || u8 suite || SHA-512(nonce) || SHA-512(public key))`. It binds the network, and `demos_ledger_owner_v2` computes it.
- **Authorization:** each authorizer signs libdemos's ownership-proof statement `TH("demos/proof/v2", u8 2 || chain ID || u8 suite || current || previous || u64 1 || move ID || u64 expiry_ms)`, built by the same function as `generate_proof`'s, in the pure mode of FIPS 204 or 205 with the context string `p2party/ledger/v2/move`:

  | Authorizer | current | previous |
  |---|---|---|
  | an input | the unit's owner commitment | the unit ID |
  | `RECLAIM`'s owner | the position's return commitment | the position ID |
  | a register's operator | the validator ID | 64 zero bytes |
  | rotate, endpoint, retire | the validator ID | the validator ID |

  A rotate of `signer_role` 0 is signed by the consensus key with the context string `p2party/consensus/v2/rotate` instead, so a consensus key never signs the move context. A block header is signed over `TH("p2party/consensus/v2/block", body)` with the context string of the same name.
- **Endpoint:** at most 200 bytes, every byte printable ASCII other than the space (0x21 to 0x7e), starting with `https://`, with no `#`, and an authority (the bytes after `https://` up to the first `/`, `?` or the end) that is not empty, does not start with `:` and holds no `@`. The commission is at most 10,000 basis points; whether a network requires 0 (Testnet 2) is a rule of the state layer.
- **Suites:**

  | ID | Algorithm | Public key | Signature | Testnet 2 |
  |---:|---|---:|---:|---|
  | 1 | ML-DSA-65 | 1,952 | 3,309 | spend, receive and consensus |
  | 2 | SLH-DSA-SHA2-192s | 48 | 16,224 | spend and receive |
  | 3 | ML-DSA-87 | 2,592 | 4,627 | known, disabled |
  | 4 | SLH-DSA-SHAKE-256s | 64 | 29,792 | known, disabled |
  | 5 | ML-DSA-44 | 1,312 | 2,420 | never valid in a move |

  A policy enables suites 1 to 4 by bit `1 << (suite - 1)` in three masks. The spend mask holds input suites, position return suites, `RECLAIM`'s owner suite and a register's operator suite, all keys that sign the move context. The receive mask holds unit output suites and `RECLAIM`'s destination suite. The consensus mask holds a register's or rotate's new consensus key and each `EVIDENCE` header's suite. `DEMOS_LEDGER_TESTNET2_SPEND_SUITES`, `..._RECEIVE_SUITES`, `..._CONSENSUS_SUITES` (suite 1) and `..._KINDS` (kinds 1 to 4) are Testnet 2's choice.
- **Expiry:** non-zero, and `now_ms <= expiry_ms <= now_ms + max_expiry_ms`, where the policy's bound is at most 24 hours.
- **Amounts:** each output amount is between 1 and 2^62. For a `TRANSFER`, a register and an endpoint action, the input records' amounts must equal the outputs plus the fee exactly, and the sum never wraps. A `RECLAIM`'s fee is taken from its position at release, and the other kinds have no inputs: their fees are the state layer's. The policy's amount rule can also require powers of two, or exactly 1.

A move's size, with one input and unit outputs, matches the ledger design's section 7.1:

| Suite | 1 input, 1 output | 1 input, 2 outputs | Each further input |
|---|---:|---:|---:|
| ML-DSA-65 | 5,520 | 5,594 | 5,390 |
| SLH-DSA-SHA2-192s | 16,531 | 16,605 | 16,401 |
| ML-DSA-87 | 7,478 | 7,552 | 7,348 |
| SLH-DSA-SHAKE-256s | 30,115 | 30,189 | 29,985 |

The other kinds, with ML-DSA-65 keys (from the vectors): a `RECLAIM` is 5,511 bytes; a register with one input, one change output and a 35-byte endpoint 12,778; a rotate 5,388, the design's figure (56 + 2,023 + 3,309); an endpoint action with one input, one output and a 50-byte endpoint 8,945; a retire 3,430; an `EVIDENCE` of two headers with three parents each 7,899.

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

The policy is `chain_id`, `spend_suites`, `receive_suites`, `consensus_suites`, `kinds`, `amount_rule` and `max_expiry_ms`, in that order in any encoding of it (a genesis, the worker's frame). A policy that enables a suite other than 1 to 4 in any mask is invalid.

The records (`demos_ledger_auth`) are the caller's state for each authorizer, in this order: one `UNIT` record per input, then the record of the kind. A field a record kind does not name is 0 (an array all zero, a key `NULL` with length 0).

| Record kind | Taken by | Fields |
|---|---|---|
| 1 `UNIT` | each input | `id` the unit ID, `amount` 1 to 2^62, `suite` and `commitment` its owner suite and owner commitment |
| 2 `POSITION` | `RECLAIM` | `id` the position ID, `amount` 1 to 2^62, `suite` and `commitment` its return suite and return commitment |
| 3 `VALIDATOR` | rotate, endpoint, retire | `id` the validator ID, `suite` the operator suite, `commitment` `SHA-512` of the operator key as the state holds it, `public_key` the operator key, `consensus_suite` and `consensus_public_key` the current consensus key; all present, whichever key signs |
| 4 `AUTHOR` | `EVIDENCE` | `consensus_suite` and `consensus_public_key`: the key of the headers' author in their epoch |

A `TRANSFER` and a register take no record of their kind. The operator key of a `VALIDATOR` record is bound to its validator ID; its consensus key, and the author's key, are the state's word, which only the signatures they make test. In an encoding of a record (the worker's frame) the fields come in this order.

`demos_ledger_check_move` returns 0 for an accepted move and fills `out`: the kind, the move ID, the witness hash, the expiry, the fee, the body's length, the input IDs, and each output's type, suite, commitment, target, amount and ID. A kind's extra data is not repeated there: the state layer decodes it. On any other result, `out` is all zero.

The function keeps no state and allocates nothing that outlives the call. It does no I/O, leaves the thread's OpenSSL error queue as it found it, and may be called from several threads at once. The checks run in a fixed order, and the first that fails gives the result, so a move with several faults always reports the earliest. The one description of that order is the numbered list "check order" in [`include/demos_ledger.h`](../include/demos_ledger.h), 36 named steps from the arguments to the last signature. In outline: the arguments, the policy and the size; the header's structure (magic, version, a known kind, the counts and `extra_len` in range); the policy's kind, this verifier's kinds and the chain; the kind's counts and longest extra data; the lists, then the kind's extra data field by field, then the witness in wire order, then trailing bytes; the suites against the policy, inputs, outputs and the extra data's; the amounts; duplicates; the expiry; the kind's own rules (endpoint, commission, the evidence's offence); the records; the length of a signature whose suite a record gives; conservation; every opening; every signature. `vectors/model.py` reads that list and runs its own checks in its order, matching each step by number, name and results, and the `reject-pair-*` vectors each hold two faults of neighbouring steps or of one step in wire order, so an order changed in the code, the header or the model alone fails a test. The shared library `libdemos_ledger` exports these three functions only. It contains no signing or key-generation code, and a test checks both.

### Results

| Code | Name | Meaning |
|---:|---|---|
| 0 | `DEMOS_LEDGER_OK` | accepted |
| −1 | `DEMOS_LEDGER_E_ARGUMENT` | a NULL pointer where data is needed |
| −2 | `DEMOS_LEDGER_E_POLICY` | the policy enables suite 5 or an unknown suite in any suite mask, or an unknown kind, names an unknown amount rule, or bounds expiry by 0 or by more than 24 hours |
| −3 | `DEMOS_LEDGER_E_SIZE` | the wire is longer than 131,072 bytes |
| −4 | `DEMOS_LEDGER_E_TRUNCATED` | the wire ends inside a field, or the last signature, whose suite a record gives, is shorter than that suite's |
| −5 | `DEMOS_LEDGER_E_TRAILING` | bytes follow the last signature |
| −6 | `DEMOS_LEDGER_E_MAGIC` | not `PL` |
| −7 | `DEMOS_LEDGER_E_VERSION` | not version 2 |
| −8 | `DEMOS_LEDGER_E_KIND_UNKNOWN` | kind 0 or above 9 |
| −9 | `DEMOS_LEDGER_E_KIND_DISABLED` | the policy does not enable the kind |
| −10 | `DEMOS_LEDGER_E_KIND_UNSUPPORTED` | kinds 5 to 9, enabled but not checked here |
| −11 | `DEMOS_LEDGER_E_CHAIN` | another chain ID |
| −12 | `DEMOS_LEDGER_E_TOO_MANY_INPUTS` | more than 8 inputs |
| −13 | `DEMOS_LEDGER_E_TOO_MANY_OUTPUTS` | more than 16 outputs |
| −14 | `DEMOS_LEDGER_E_EXTRA_TOO_LONG` | `extra_len` above 16,384 |
| −15 | `DEMOS_LEDGER_E_NO_INPUTS` | a `TRANSFER`, a register or an endpoint action without inputs |
| −16 | `DEMOS_LEDGER_E_NO_OUTPUTS` | a `TRANSFER` without outputs |
| −17 | `DEMOS_LEDGER_E_EXTRA` | `extra_len` above the most the kind's extra data can hold: 0 for a `TRANSFER`, 2,786 for a `RECLAIM`, 5,449 for a `VALIDATOR` |
| −18 | `DEMOS_LEDGER_E_SUITE_UNKNOWN` | suite 0 or above 5 |
| −19 | `DEMOS_LEDGER_E_SUITE_NOT_LEDGER` | suite 5 in a move |
| −20 | `DEMOS_LEDGER_E_SPEND_SUITE_DISABLED` | an input, position return, `RECLAIM` owner or register operator suite the policy does not enable for spending |
| −21 | `DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED` | a unit output or `RECLAIM` destination suite the policy does not enable for receiving |
| −22 | `DEMOS_LEDGER_E_OUTPUT_TYPE` | an output that is neither a unit (1) nor a position (2) |
| −23 | `DEMOS_LEDGER_E_AMOUNT` | an output amount of 0 or above 2^62 |
| −24 | `DEMOS_LEDGER_E_AMOUNT_RULE` | an amount the policy's amount rule forbids |
| −25 | `DEMOS_LEDGER_E_DUPLICATE_INPUT` | one unit spent twice |
| −26 | `DEMOS_LEDGER_E_DUPLICATE_OUTPUT` | one commitment receives twice |
| −27 | `DEMOS_LEDGER_E_EXPIRY_ZERO` | `expiry_ms` is 0 |
| −28 | `DEMOS_LEDGER_E_EXPIRED` | `expiry_ms` is before `now_ms` |
| −29 | `DEMOS_LEDGER_E_EXPIRY_TOO_FAR` | `expiry_ms` is after `now_ms + max_expiry_ms` |
| −30 | `DEMOS_LEDGER_E_AUTH_COUNT` | not the number of records the move takes |
| −31 | `DEMOS_LEDGER_E_AUTH_MISMATCH` | a record of another kind, or for another unit, position or validator, or of another suite than the wire's; or one with a field its kind does not use, or without one it needs, or a key not of its suite's length |
| −32 | `DEMOS_LEDGER_E_AUTH_AMOUNT` | a unit's or a position's record amount of 0 or above 2^62 |
| −33 | `DEMOS_LEDGER_E_CONSERVATION` | the inputs differ from the outputs plus the fee |
| −34 | `DEMOS_LEDGER_E_OPENING` | a revealed key and nonce hash do not open their record's commitment on this chain, or a validator record's operator key does not hash to its key hash, or that hash and its suite do not give its validator ID on this chain |
| −35 | `DEMOS_LEDGER_E_SIGNATURE` | a signature does not verify |
| −36 | `DEMOS_LEDGER_E_PROVIDER` | a local fault: OpenSSL could not fetch an algorithm, import a key or allocate |
| −37 | `DEMOS_LEDGER_E_KIND_INPUTS` | inputs in a `RECLAIM`, an `EVIDENCE`, a rotate or a retire |
| −38 | `DEMOS_LEDGER_E_KIND_OUTPUTS` | outputs in a `RECLAIM`, an `EVIDENCE`, a rotate or a retire |
| −39 | `DEMOS_LEDGER_E_EXTRA_LENGTH` | the kind's extra data is not exactly its fields: one is cut short by `extra_len`, a header length runs past it, or bytes follow the last field |
| −40 | `DEMOS_LEDGER_E_VALIDATOR_ACTION` | a `VALIDATOR` action other than 1 to 4 |
| −41 | `DEMOS_LEDGER_E_SIGNER_ROLE` | a rotate's `signer_role` other than 0 or 1 |
| −42 | `DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED` | a register's or rotate's consensus key, or an `EVIDENCE` header, of a suite the policy does not enable for consensus |
| −43 | `DEMOS_LEDGER_E_ENDPOINT` | an endpoint the byte rules above refuse |
| −44 | `DEMOS_LEDGER_E_COMMISSION` | `commission_bps` above 10,000 |
| −45 | `DEMOS_LEDGER_E_EVIDENCE_KIND` | an evidence kind other than 1 or 2 |
| −46 | `DEMOS_LEDGER_E_EVIDENCE_HEADER` | a header that does not decode: a version other than 2, a field cut short by its length, parents not sorted by (round, author) or two alike, a payload above 1,048,576 bytes or more than 512 moves, or a signature that is not its suite's length, missing included |
| −47 | `DEMOS_LEDGER_E_EVIDENCE_CHAIN` | a header of another chain |
| −48 | `DEMOS_LEDGER_E_EVIDENCE_AUTHOR` | headers of two epochs or two authors |
| −49 | `DEMOS_LEDGER_E_EVIDENCE_ROUND` | an equivocation over two rounds |
| −50 | `DEMOS_LEDGER_E_EVIDENCE_SAME_HEADER` | an equivocation of one header twice: equal digests |
| −51 | `DEMOS_LEDGER_E_EVIDENCE_COMMIT_INDEX` | an execution conflict over two commit indexes |
| −52 | `DEMOS_LEDGER_E_EVIDENCE_SAME_EXEC` | an execution conflict whose other exec fields are all equal |

Every code except −36 rejects the move. −36 is a fault of the host, and a caller must never count it as a rejection.

### The rules digest

`demos_ledger_rules_digest` hashes everything that makes two verifiers agree:

- the rules version (`libdemos ledger rules 2`), the magic and the format version;
- the tags (move ID, witness, output ID, owner, validator ID, block), the statement's tag and version, and the context strings (move, rotate, block);
- the suite table, what this verifier checks of each kind, the counts of each `VALIDATOR` action and the record kinds;
- the size limits, the endpoint and commission bounds, the block header's version, sizes and limits, the evidence kinds, the amount rules;
- the SHA-512 of `vectors/v2.json`.

`demos-ledger --rules` prints it, so two builds can be compared by one value, and the genesis pins it. The encoding is in the header. `ledger_move` rebuilds it from the header's constants and requires the recorded value, `DEMOS_LEDGER_RULES_DIGEST` in `ledger/CMakeLists.txt`, which `ledger_cli_rules` also requires `demos-ledger --rules` to print. The digest hashes `vectors/v2.json` as checked out, so `.gitattributes` marks that file `-text`: a checkout that converted its line endings (`core.autocrlf`) would give the same rules another digest. For this tree it is

```
8da203c0ec75da7f6279683f2449abe69affd8b4634855ec217d0a12989fef66
fe8e38fac7930fd1942a49c3e95479ba41661da2962fb9a49b6802e80a322b1d
```

## Build and test

You need CMake 3.28.1 or later, a C toolchain, Python 3, Ninja (optional) and OpenSSL 3.5 or later. Of the vendored libsodium, the ledger compiles only its SHA-512; the one function that file needs from the rest of libsodium, `sodium_memzero`, is `sha512_wipe.c`, through OpenSSL's `OPENSSL_cleanse`. From the repository root:

```sh
cmake -S . -B build -DDEMOS_BUILD_LEDGER=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build -L ledger
```

On macOS with Homebrew, add `-DOPENSSL_ROOT_DIR=$(brew --prefix openssl)`. `-DDEMOS_SANITIZE=ON` runs the ledger tests under AddressSanitizer and UndefinedBehaviorSanitizer. The ledger tests are:

- `ledger_vectors`: every vector gives its code, and an accepted one its whole result. Each wire sits in a heap buffer of exactly its length. The program links the verifier only. The vectors cover every kind and `VALIDATOR` action, accepted and refused at each of their checks, and the `reject-pair-*` vectors pin the order of neighbouring steps.
- `ledger_vectors_provider_fault`: under an OpenSSL configuration that loads no signature algorithm, every move that reaches the signatures is a local fault, never a rejection or an acceptance.
- `ledger_vectors_reproduce`: the test signer and the verifier, run again, produce `vectors/v2.json` byte for byte.
- `ledger_vectors_model`: an independent Python model of the codec, every kind's extra data, the block header, the identifiers and every check except the signature (`vectors/model.py`) agrees with every vector. It takes its check order from the header's list and fails if its own steps differ from it in number, name or results.
- `ledger_move`:
  - the rules digest against the header;
  - the identifiers and the statement against an independent construction, and a register (its validator ID), a rotate of `signer_role` 0 (the rotate context) and an equivocation (the block message) built and signed from the header's layouts alone;
  - the endpoint rules, case by case;
  - every accepted vector, decoded and encoded again, is its body;
  - hedged re-signing, which keeps the move ID;
  - the arguments and policies the verifier refuses (a consensus suite other than 1 to 4 included), records with a field their kind does not use, and the size and expiry bounds at the edges of `uint64_t`;
  - purity, and the decoder's round trip.
- `ledger_bit_flips`: every bit of an ML-DSA-65 public key and signature, every bit of an SLH-DSA-SHA2-192s public key and one bit of every byte of its signature: 58,696 changes, 74,696 checks. Each is rejected for its own reason: the key no longer opens its commitment; against the changed key's own commitment, the signature fails; a changed signature fails. Then every bit of a rotate's (`signer_role` 0) new consensus key, of the current consensus key in its record and of its signature (57,704), and every bit of an equivocation's author key and of its header a's signature (42,088): each fails the signature.
- `ledger_truncation`: every prefix of a 22,059-byte transfer, and of one accepted wire of `RECLAIM`, of each `VALIDATOR` action (both rotate roles) and of each evidence kind, is truncated, and each wire followed by 1 or 4,096 bytes has trailing bytes. Each sits in an exact-size heap buffer.
- `ledger_threads`: two threads check their own moves 10,000 times each and get the single-threaded answers: five transfers, and a `RECLAIM`, each `VALIDATOR` action and each evidence kind, accepted and with a flipped signature bit.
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
- an accepted wire is byte for byte what the signer produces for the decoded content: the body encoded again, the kind's extra data and each block header included, and each authorizer's deterministic signature by the fixture key it reveals or its record gives, with its context string, and each evidence header's by the author's key. A second valid signature, a tolerated non-canonical encoding or an unknown key all stop the fuzzer.
- an accepted move's records are the ones it takes, field by field, a validator record's key hash and validator ID derived again.

With Clang and libFuzzer:

```sh
cmake -S . -B build/fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DDEMOS_FUZZ=ON -DDEMOS_BUILD_LEDGER=ON
cmake --build build/fuzz
ctest --test-dir build/fuzz -R '^fuzz_move'
build/fuzz/ledger/move_fuzz -max_total_time=600 build/fuzz/ledger/corpus/move build/fuzz/ledger/seeds/move
```

`ctest -R '^fuzz_move'` writes the seeds and runs 20,000 inputs. The verifier and the signer are compiled with coverage, AddressSanitizer and UndefinedBehaviorSanitizer; OpenSSL is the installed build.
