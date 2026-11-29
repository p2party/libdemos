# Calling the native v2 worker

A node can keep one native process open while it checks a sequence of proposed moves. It supplies the chain policy, consensus time and authorizer records for each move. An accepted reply gives the move ID, witness hash and output IDs. The node still has to obtain those records from a consistent ledger state, agree on transaction order and commit the result. Public Testnet 1 uses its original verifier. [Move rules](README.md) · [Protocol and public network](https://p2party.com/protocol/)

## Build and identify a worker

On Linux or macOS with CMake 3.28.1 or newer and OpenSSL 3.5 or newer, check out this revision with its pinned libsodium submodule and run the following commands from the repository root.

```sh
cmake -S . -B build -DDEMOS_BUILD_LEDGER=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --target demos-ledger-worker
build/ledger/demos-ledger-worker --rules
```

Compare the 128 hexadecimal characters with the rules digest pinned by the network you intend to verify. The file's SHA-256 identifies a particular executable. The rules digest identifies the compiled move policy and vector set. The Linux workflow packages the executable, license, revision, linked libraries and checksums. To build that package on Linux, run `ledger/build-linux-worker.sh build /tmp/ledger-worker-release`. Unpack the archive and verify `sha256sum -c SHA256SUMS` inside it.

## Frames

The caller writes `u32 length | u8 operation | payload` to standard input. Length includes the operation byte. All integers are unsigned and big-endian. The maximum frame body is 262,144 bytes. The worker replies in request order with `u32 length | u8 status | payload`. A status of 1 means acceptance. A status of 0 carries a two-byte rejection code. A status of 2 has an empty payload and terminates the worker. A truncated response, unexpected exit or local fault prevents an execution vote. A node may retry verification on a fresh worker. A node using custody must reconcile a key-creation result from storage before retrying creation.

| Operation | Request payload | Accepted payload |
| --- | --- | --- |
| 1 `CHECK_MOVE` | Policy, `u64 now_ms`, `u8 record_count`, the records, `u32 move_length`, move bytes | 64-byte move ID, 64-byte witness hash, `u8 output_count`, one 64-byte ID per output |
| 2 `VERIFY_SIG` | `u8 suite`, context prefixed with `u8` length, 64-byte message, public key and signature each prefixed with `u16` length | Empty |
| 3 `SIGN` | Key filename prefixed with `u16` length, context prefixed with `u8` length, 64-byte message | Hedged signature |
| 4 `KEYGEN` | Key filename prefixed with `u16` length, `u8 purpose`, `u8 suite`, seed prefixed with `u8` length | Raw public key |
| 5 `RULES` | Empty | 64-byte rules digest |

Policy fields are the 32-byte chain ID, four `u32` masks in spending, receiving, consensus and move-kind order, the one-byte amount rule and `u64 max_expiry_ms`. A record contains `u8 kind | id[64] | u64 amount | u8 suite | commitment[64] | u16 operator_key_length | operator_key | u8 consensus_suite | u16 consensus_key_length | consensus_key`. The historical author record makes it possible to check evidence against the consensus key from the relevant epoch. At most 16 records fit the worker interface. The move verifier checks the count appropriate to the move. [Record kinds, suite identifiers and lengths](../include/demos_ledger.h)

Rejection codes are 1 for encoding or move structure, 2 for the chain, 3 for move kind, 4 for suite, 5 for expiry, 6 for conservation, 7 for amount, 8 for authorizer records, 9 for an opening, 10 for a signature, 11 for a duplicate output commitment, 12 for move size and 13 for key-purpose or custody refusal. A malformed outer frame, invalid local policy or cryptographic provider failure is a local fault. The test driver sends all 259 checked-in move vectors through this interface and compares the replies, including the complete identifiers on accepted moves. [Worker tests](test/worker_test.py)

## Private keys

The default process accepts verification requests. Key operations require `demos-ledger-worker --key-dir DIRECTORY`. Run the signing process separately from public request handlers. Use an operator-owned private directory and a simple filename inside it. Each named key is a complete, mode-0600 DER PKCS#8 file. The worker publishes it atomically and refuses to replace an existing file. If a process dies before publication, its private directory may contain an unreferenced hidden temporary file.

Purpose 1 permits consensus block, link and rotation signatures. Purpose 2 permits spending signatures over the ledger move context. The file records its purpose in the PKCS#9 friendlyName attribute. The operating-system account controls the directory and its files. A caller with access to the signing process can request signatures in that key's permitted contexts. A zero-length seed selects the system random generator. For deterministic regeneration the caller supplies 32 bytes for ML-DSA, 72 for SLH-DSA-SHA2-192s or 96 for SLH-DSA-SHAKE-256s. Use separately derived seeds for different roles. [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) · [NIST FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)

ML-DSA files use the 32-byte seed choice in RFC 9881. SLH-DSA files contain the three seed elements and the derived public root prescribed by RFC 9909. The worker recomputes the root and checks it when opening a hash-based key. The tests import each file using the independent OpenSSL command-line decoder and compare the public key with the native known-answer vector. [IETF RFC 9881, ML-DSA algorithm identifiers](https://www.rfc-editor.org/rfc/rfc9881) · [IETF RFC 9909, SLH-DSA algorithm identifiers](https://www.rfc-editor.org/rfc/rfc9909)

The portable Linux package links OpenSSL 3.5.9 into the executable. The release build checks for dynamic dependencies and runs the worker protocol tests against that executable. The package includes the provider and libsodium licenses. [OpenSSL source and license](https://github.com/openssl/openssl/releases/tag/openssl-3.5.9)
