"""Exercise the published worker frame format as an independent caller."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

WORKER = sys.argv[1]
VECTORS = json.loads(Path(sys.argv[2]).read_text())
RULES = bytes.fromhex(sys.argv[3])
MOVE = b"p2party/ledger/v2/move"
BLOCK = b"p2party/consensus/v2/block"
ROTATE = b"p2party/consensus/v2/rotate"
LINK = b"p2party/consensus/v2/link"
MESSAGE = bytes(range(64))
FAULT = (2, b"")


def frame(op, payload=b""):
    return struct.pack(">IB", 1 + len(payload), op) + payload


def field(data, width):
    return len(data).to_bytes(width, "big") + data


def run(wires, directory=None, code=0, env=None):
    args = [WORKER] + (["--key-dir", str(directory)] if directory else [])
    result = subprocess.run(args, input=wires, capture_output=True, env=env, timeout=90)
    assert result.returncode == code, (result.returncode, code, result.stderr)
    replies = []
    at = 0
    while at < len(result.stdout):
        size, status = struct.unpack_from(">IB", result.stdout, at)
        assert 0 < size <= 256 * 1024 and at + 4 + size <= len(result.stdout)
        replies.append((status, result.stdout[at + 5:at + 4 + size]))
        at += 4 + size
    return replies


def check_request(v):
    p = v["policy"]
    data = bytes.fromhex(p["chain_id"]) + struct.pack(
        ">IIIIBQQB", p["spend_suites"], p["receive_suites"], p["consensus_suites"],
        p["kinds"], p["amount_rule"], int(p["max_expiry_ms"]), int(v["now_ms"]), len(v["auths"]))
    for a in v["auths"]:
        data += (bytes([a["kind"]]) + bytes.fromhex(a["id"]) +
                 struct.pack(">QB", int(a["amount"]), a["suite"]) + bytes.fromhex(a["commitment"]) +
                 field(bytes.fromhex(a["public_key"]), 2) + bytes([a["consensus_suite"]]) +
                 field(bytes.fromhex(a["consensus_public_key"]), 2))
    return frame(1, data + field(bytes.fromhex(v["wire"]), 4))


def reject(reason):
    return 0, reason.to_bytes(2, "big")


def expected(v):
    code = v["code"]
    if code == 0:
        r = v["result"]
        return (1, bytes.fromhex(r["move_id"] + r["witness_hash"]) + bytes([len(r["outputs"])]) +
                b"".join(bytes.fromhex(o["id"]) for o in r["outputs"]))
    if code in (-1, -2, -36):
        return FAULT
    categories = {2: (-11, -47), 3: (-8, -9, -10), 4: (-18, -19, -20, -21, -42),
                  5: (-27, -28, -29), 6: (-33,), 7: (-23, -24), 8: (-30, -31, -32),
                  9: (-34,), 10: (-35,), 11: (-26,), 12: (-3,)}
    return reject(next((k for k, codes in categories.items() if code in codes), 1))


def keygen(name, role, suite, seed=b""):
    return frame(4, field(name.encode(), 2) + bytes([role, suite]) + field(seed, 1))


def sign(name, ctx):
    return frame(3, field(name.encode(), 2) + field(ctx, 1) + MESSAGE)


def verify(suite, pk, sig, ctx):
    return frame(2, bytes([suite]) + field(ctx, 1) + MESSAGE + field(pk, 2) + field(sig, 2))


def moves():
    batch = bytearray()
    wants = []
    for v in VECTORS["vectors"]:
        payload, want = check_request(v), expected(v)
        if want == FAULT:
            assert run(payload + frame(5), code=2) == [FAULT], v["name"]
        else:
            batch.extend(payload)
            wants.append(want)
    got = run(batch + frame(5))
    assert got == wants + [(1, RULES)]
    unavailable = dict(os.environ, OPENSSL_CONF=str(Path(__file__).with_name("null-provider.cnf")))
    valid = next(v for v in VECTORS["vectors"] if v["code"] == 0)
    assert run(check_request(valid), code=2, env=unavailable) == [FAULT]


def framing():
    assert run(b"") == []
    assert bytes.fromhex(subprocess.check_output([WORKER, "--rules"]).decode().strip()) == RULES
    for invalid in (b"\0", b"\0\0\0\0", struct.pack(">I", 262145),
                    frame(5, b"x"), frame(0), frame(1, b""), frame(5)[:-1],
                    frame(2, b"\1")):
        assert run(frame(5) + invalid, code=2) == [(1, RULES), FAULT]
    assert run(keygen("a", 1, 1) + sign("a", BLOCK)) == [reject(13), reject(13)]


def custody(directory):
    for suite in (1, 2, 3, 4):
        vector = next(v for v in VECTORS["keys"] if v["suite"] == suite)
        seed = bytes.fromhex(vector["seed"])
        pk = bytes.fromhex(vector["public_key"])
        name = f"spend-{suite}.der"
        assert run(keygen(name, 2, suite, seed), directory) == [(1, pk)]
        path = directory / name
        original = path.read_bytes()
        assert path.stat().st_mode & 0o777 == 0o600
        assert run(keygen(name, 1, suite), directory, code=2) == [FAULT]
        assert path.read_bytes() == original
        # Whole file can be imported by an external PKCS#8 implementation.
        decoded = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", str(path),
                                  "-pubout", "-outform", "DER"], capture_output=True)
        assert decoded.returncode == 0 and decoded.stdout.endswith(pk), decoded.stderr
        first, second, forbidden = run(sign(name, MOVE) + sign(name, MOVE) + sign(name, BLOCK), directory)
        assert first[0] == second[0] == 1 and first[1] != second[1] and forbidden == reject(13)
        assert run(verify(suite, pk, first[1], MOVE) + verify(suite, pk, second[1], MOVE) +
                   verify(suite, pk, first[1], MOVE + b"\0")) == [(1, b""), (1, b""), reject(10)]
        if suite == 2:
            # The fourth SLH-DSA element is the public root derived from the three seeds.
            offset = original.index(pk) + len(pk) - 1
            changed = bytearray(original)
            changed[offset] ^= 1
            path.write_bytes(changed)
            assert run(sign(name, MOVE), directory, code=2) == [FAULT]
            path.write_bytes(original)

    name = "epoch-1.der"
    pk = run(keygen(name, 1, 1), directory)[0][1]
    for context in (BLOCK, ROTATE, LINK):
        status, sig = run(sign(name, context), directory)[0]
        assert status == 1 and run(verify(1, pk, sig, context)) == [(1, b"")]
    for context in (MOVE, b"unknown", BLOCK + b"\0"):
        assert run(sign(name, context), directory) == [reject(13)]
    assert run(keygen("relay.der", 2, 5), directory) == [reject(4)]
    assert run(keygen("bad.der", 2, 1, b"short"), directory) == [reject(1)]
    assert run(keygen("nested/file", 2, 1), directory, code=2) == [FAULT]
    (directory / name).chmod(0o644)
    assert run(sign(name, BLOCK), directory, code=2) == [FAULT]
    (directory / name).chmod(0o600)
    (directory / "alias").symlink_to(name)
    assert run(sign("alias", BLOCK), directory, code=2) == [FAULT]
    # Two independent processes race for the same key name. Only the bytes
    # of the published winner may authorize a signature.
    race = keygen("racing.der", 1, 1)
    def race_once(_):
        return subprocess.run([WORKER, "--key-dir", str(directory)], input=race,
                              capture_output=True, timeout=30)
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(race_once, (0, 1)))
    assert sorted(r.returncode for r in outcomes) == [0, 2]
    winner = next(r.stdout for r in outcomes if r.returncode == 0)
    loser = next(r.stdout for r in outcomes if r.returncode == 2)
    assert winner[:5] == struct.pack(">IB", 1953, 1) and loser == frame(2)
    status, sig = run(sign("racing.der", BLOCK), directory)[0]
    assert status == 1 and run(verify(1, winner[5:], sig, BLOCK)) == [(1, b"")]
    assert not list(directory.glob(".tmp-*"))


if __name__ == "__main__":
    moves()
    framing()
    with tempfile.TemporaryDirectory() as private_dir:
        custody(Path(private_dir))
    print(f"Matched all {len(VECTORS['vectors'])} v2 move vectors, framing, signatures and key custody.")
