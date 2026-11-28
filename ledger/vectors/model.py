#!/usr/bin/env python3
"""An independent model of move format v2, checked against v2.json.

It decodes every wire with its own reader, applies every check of
demos_ledger_check_move except the signature itself, in the order the
header documents, and requires the vector's code wherever that code comes
from those checks. A vector rejected for its signature must pass them all,
as must an accepted one, whose identifiers (move ID, witness hash, output
IDs) and outputs the model recomputes. It also recomputes the file's
derivations: the chain IDs, the key seeds, and each record's unit ID and
nonce hash. Only Python's hashlib is used; there is no ML-DSA or SLH-DSA
here, so the signatures are left to the C tests.

    python3 model.py ledger/vectors/v2.json
"""

import hashlib
import json
import sys

MAGIC, VERSION, HEADER = b"PL", 2, 56
MAX_INPUTS, MAX_OUTPUTS, MAX_EXTRA, MAX_WIRE = 8, 16, 16384, 131072
MAX_AMOUNT, MAX_EXPIRY = 1 << 62, 86400000
# suite: (public key bytes, signature bytes, usable in a move)
SUITES = {1: (1952, 3309, True), 2: (48, 16224, True), 3: (2592, 4627, True),
          4: (64, 29792, True), 5: (1312, 2420, False)}
CODES = {
    "ok": 0, "policy": -2, "size": -3, "truncated": -4, "trailing": -5, "magic": -6,
    "version": -7, "kind_unknown": -8, "kind_disabled": -9, "kind_unsupported": -10,
    "chain": -11, "too_many_inputs": -12, "too_many_outputs": -13, "extra_too_long": -14,
    "no_inputs": -15, "no_outputs": -16, "extra": -17, "suite_unknown": -18,
    "suite_not_ledger": -19, "spend_suite_disabled": -20, "receive_suite_disabled": -21,
    "output_type": -22, "amount": -23, "amount_rule": -24, "duplicate_input": -25,
    "duplicate_output": -26, "expiry_zero": -27, "expired": -28, "expiry_too_far": -29,
    "auth_count": -30, "auth_mismatch": -31, "auth_amount": -32, "conservation": -33,
    "opening": -34, "signature": -35,
}


class Reject(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.code = CODES[reason]


def th(tag, data):
    tag = tag.encode()
    return hashlib.sha512(bytes([len(tag)]) + tag + data).digest()


def fixture_bytes(label, index, length):
    out = b""
    for block in range((length + 63) // 64):
        out += hashlib.sha512(label.encode() + index.to_bytes(4, "big")
                              + block.to_bytes(4, "big")).digest()
    return out[:length]


def bit(n):
    return 1 << (n - 1)


class Reader:
    def __init__(self, wire):
        self.wire, self.at = wire, 0

    def take(self, n):
        if n > len(self.wire) - self.at:
            raise Reject("truncated")
        piece = self.wire[self.at:self.at + n]
        self.at += n
        return piece

    def number(self, n):
        return int.from_bytes(self.take(n), "big")


def suite_in_moves(suite):
    if suite not in SUITES:
        raise Reject("suite_unknown")
    if not SUITES[suite][2]:
        raise Reject("suite_not_ledger")


def check(policy, now, auths, wire):
    """Returns the decoded move, or raises Reject; never checks signatures."""
    chain = bytes.fromhex(policy["chain_id"])
    spend, receive = policy["spend_suites"], policy["receive_suites"]
    if (spend | receive) & ~0xF or policy["kinds"] & ~0x1FF or policy["amount_rule"] > 2 \
            or not 1 <= int(policy["max_expiry_ms"]) <= MAX_EXPIRY:
        raise Reject("policy")
    if len(wire) > MAX_WIRE:
        raise Reject("size")
    r = Reader(wire)
    header = r.take(HEADER)
    if header[:2] != MAGIC:
        raise Reject("magic")
    if header[2] != VERSION:
        raise Reject("version")
    kind = header[3]
    if not 1 <= kind <= 9:
        raise Reject("kind_unknown")
    expiry, fee = int.from_bytes(header[36:44], "big"), int.from_bytes(header[44:52], "big")
    n_in, n_out, extra_len = header[52], header[53], int.from_bytes(header[54:56], "big")
    if n_in > MAX_INPUTS:
        raise Reject("too_many_inputs")
    if n_out > MAX_OUTPUTS:
        raise Reject("too_many_outputs")
    if extra_len > MAX_EXTRA:
        raise Reject("extra_too_long")
    if not policy["kinds"] & bit(kind):
        raise Reject("kind_disabled")
    if kind != 1:
        raise Reject("kind_unsupported")
    if header[4:36] != chain:
        raise Reject("chain")
    if n_in == 0:
        raise Reject("no_inputs")
    if n_out == 0:
        raise Reject("no_outputs")
    if extra_len != 0:
        raise Reject("extra")

    inputs, outputs = [], []
    for _ in range(n_in):
        unit = r.take(64)
        suite = r.number(1)
        suite_in_moves(suite)
        nonce_hash = r.take(64)
        inputs.append((unit, suite, nonce_hash, r.take(SUITES[suite][0])))
    for _ in range(n_out):
        kind_of_output = r.number(1)
        if kind_of_output == 1:
            target = bytes(64)
        elif kind_of_output == 2:
            target = r.take(64)
        else:
            raise Reject("output_type")
        suite = r.number(1)
        suite_in_moves(suite)
        outputs.append((kind_of_output, suite, r.take(64), target, r.number(8)))
    r.take(extra_len)
    body_len = r.at
    signatures = [r.take(SUITES[suite][1]) for (_, suite, _, _) in inputs]
    if r.at != len(wire):
        raise Reject("trailing")

    if any(not spend & bit(suite) for (_, suite, _, _) in inputs):
        raise Reject("spend_suite_disabled")
    for (kind_of_output, suite, _, _, _) in outputs:
        if kind_of_output == 2 and not spend & bit(suite):
            raise Reject("spend_suite_disabled")
        if kind_of_output == 1 and not receive & bit(suite):
            raise Reject("receive_suite_disabled")
    for (_, _, _, _, amount) in outputs:
        if not 1 <= amount <= MAX_AMOUNT:
            raise Reject("amount")
        if policy["amount_rule"] == 1 and amount & (amount - 1) \
                or policy["amount_rule"] == 2 and amount != 1:
            raise Reject("amount_rule")
    if len({unit for (unit, _, _, _) in inputs}) != len(inputs):
        raise Reject("duplicate_input")
    if len({commitment for (_, _, commitment, _, _) in outputs}) != len(outputs):
        raise Reject("duplicate_output")
    if expiry == 0:
        raise Reject("expiry_zero")
    if expiry < now:
        raise Reject("expired")
    if expiry - now > int(policy["max_expiry_ms"]):
        raise Reject("expiry_too_far")
    if len(auths) != len(inputs):
        raise Reject("auth_count")
    for auth, (unit, suite, _, _) in zip(auths, inputs):
        if auth["kind"] != 1 or bytes.fromhex(auth["id"]) != unit or auth["suite"] != suite:
            raise Reject("auth_mismatch")
        if not 1 <= int(auth["amount"]) <= MAX_AMOUNT:
            raise Reject("auth_amount")
    if sum(int(a["amount"]) for a in auths) != sum(o[4] for o in outputs) + fee:
        raise Reject("conservation")
    for auth, (unit, suite, nonce_hash, public_key) in zip(auths, inputs):
        opened = th("p2party/ledger/v2/owner", chain + bytes([suite]) + nonce_hash
                    + hashlib.sha512(public_key).digest())
        if opened != bytes.fromhex(auth["commitment"]):
            raise Reject("opening")
    return kind, expiry, fee, inputs, outputs, wire[:body_len], wire[body_len:], signatures


def main(path):
    with open(path) as f:
        document = json.load(f)
    failures = []

    for index, chain in enumerate(document["chains"]):
        if bytes.fromhex(chain) != fixture_bytes("chain", index, 32):
            failures.append(f"chain {index} is not fixture_bytes(chain, {index})")
    for key in document["keys"]:
        suite, number = key["suite"], int(key["name"].split("/")[1])
        length = {1: 32, 2: 72, 3: 32, 4: 96, 5: 32}[suite]
        if bytes.fromhex(key["seed"]) != fixture_bytes("key", 16 * suite + number, length):
            failures.append(f"key {key['name']}: the seed is not the documented one")
        if len(key["public_key"]) // 2 != SUITES[suite][0]:
            failures.append(f"key {key['name']}: the public key has the wrong length")

    accepted = signature_stage = 0
    for v in document["vectors"]:
        name, code, wire = v["name"], v["code"], bytes.fromhex(v["wire"])
        # Rejected vectors may carry a record for another unit on purpose.
        for auth in v["auths"] if code == 0 else []:
            if bytes.fromhex(auth["id"]) != fixture_bytes("unit", auth["unit"], 64):
                failures.append(f"{name}: a record's unit ID is not fixture_bytes(unit, u)")
        try:
            kind, expiry, fee, inputs, outputs, body, witness, _ = check(
                v["policy"], int(v["now_ms"]), v["auths"], wire)
        except Reject as reject:
            if reject.code != code:
                failures.append(f"{name}: the model rejects it as {reject} ({reject.code}), "
                                f"the vector says {v['expect']} ({code})")
            continue
        if code == CODES["signature"]:
            signature_stage += 1
            continue
        if code != 0:
            failures.append(f"{name}: the model reaches the signatures, the vector says "
                            f"{v['expect']}")
            continue
        accepted += 1
        result, move_id = v["result"], th("p2party/ledger/v2/move-id", body)
        for (unit, _, nonce_hash, _), auth in zip(inputs, v["auths"]):
            nonce = fixture_bytes("nonce", auth["unit"], 32)
            if hashlib.sha512(nonce).digest() != nonce_hash:
                failures.append(f"{name}: an input's nonce hash is not SHA-512(fixture nonce)")
        want = {
            "kind": kind, "move_id": move_id.hex(),
            "witness_hash": th("p2party/ledger/v2/witness", witness).hex(),
            "expiry_ms": str(expiry), "fee": str(fee), "body_len": len(body),
            "input_ids": [unit.hex() for (unit, _, _, _) in inputs],
            "outputs": [{"type": t, "suite": s, "commitment": c.hex(), "target": g.hex(),
                         "amount": str(a),
                         "id": th("p2party/ledger/v2/output-id",
                                  move_id + i.to_bytes(2, "big")).hex()}
                        for i, (t, s, c, g, a) in enumerate(outputs)],
        }
        if want != result:
            failures.append(f"{name}: the model's result differs from the vector's")

    if failures:
        sys.exit("\n".join(f"FAIL: {failure}" for failure in failures))
    print(f"PASS: the model agrees with all {len(document['vectors'])} vectors: "
          f"{accepted} accepted with the same identifiers, {signature_stage} rejected "
          f"only by their signature, every other rejection for its own reason; the "
          f"chains, {len(document['keys'])} key seeds, unit IDs and nonce hashes are "
          f"the documented derivations")


if __name__ == "__main__":
    main(sys.argv[1])
