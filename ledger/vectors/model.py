#!/usr/bin/env python3
"""An independent model of move format v2, checked against v2.json.

The order of the checks is the numbered list "check order:" in
include/demos_ledger.h, the one description of it. The model reads that
list and the result codes from the header. Its own checks are STEPS, one
per numbered step, run in that order, and it fails unless each step of
STEPS has the number, the name and the results of the header's step, so
two steps swapped in the header fail even where their results are the
same. So an order changed in the header, in the model or (through the
reject-pair-* vectors, which hold two faults of neighbouring steps or of
one step in wire order) in the verifier without the others fails this
test.

It decodes every wire with its own reader and applies every check of
demos_ledger_check_move except the signature itself. It requires the
vector's code wherever that code comes from those checks. A vector
rejected for its signature must pass them all, as must an accepted one,
whose identifiers (move ID, witness hash, output IDs) and outputs the model
recomputes. For the accepted vectors it also recomputes the file's
derivations: the chain IDs, the key seeds, each record's unit ID and nonce
hash. Only Python's hashlib is used; there is no ML-DSA or SLH-DSA here, so
the signatures are left to the C tests.

    python3 model.py ledger/vectors/v2.json [include/demos_ledger.h]
"""

import hashlib
import json
from pathlib import Path
import re
import sys

MAGIC, VERSION, HEADER = b"PL", 2, 56
MAX_INPUTS, MAX_OUTPUTS, MAX_EXTRA, MAX_WIRE = 8, 16, 16384, 131072
MAX_AMOUNT, MAX_EXPIRY = 1 << 62, 86400000
# suite: (public key bytes, signature bytes, usable in a move)
SUITES = {1: (1952, 3309, True), 2: (48, 16224, True), 3: (2592, 4627, True),
          4: (64, 29792, True), 5: (1312, 2420, False)}


class Reject(Exception):
    """A check failed; reason is a result's name in the header (TRUNCATED, ...)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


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


def documented(header):
    """The header's result codes by name, and its numbered check order as
    (number, name, results) for each step."""
    text = header.read_text()
    codes = {name: int(value) for name, value in
             re.findall(r"DEMOS_LEDGER_(?:E_)?(\w+) = (-?\d+)", text)}
    start, end = text.find("check order:"), text.find("end of the check order.")
    if start < 0 or end < start:
        sys.exit(f"FAIL: {header} has no check order")
    steps = re.findall(r"^\s*\*\s+(\d+)\.\s+([A-Z_]+(?:, [A-Z_]+)*) \(([a-z][a-z0-9-]*)\):",
                       text[start:end], re.M)
    numbered = re.findall(r"^\s*\*\s+(\d+)\.\s", text[start:end], re.M)
    if len(numbered) != len(steps):
        sys.exit(f"FAIL: a step of {header}'s check order has no results and name")
    if [int(number) for number, _, _ in steps] != list(range(1, len(steps) + 1)):
        sys.exit(f"FAIL: the steps of {header}'s check order are not numbered 1 to n")
    if len({name for _, _, name in steps}) != len(steps):
        sys.exit(f"FAIL: two steps of {header}'s check order have one name")
    return codes, [(int(number), name, tuple(results.split(", ")))
                   for number, results, name in steps]


class Move:
    """What the steps have read so far."""

    def __init__(self, policy, now, auths, wire):
        self.policy, self.now, self.auths, self.wire, self.at = policy, now, auths, wire, 0
        self.chain = bytes.fromhex(policy["chain_id"])

    def take(self, n):
        if n > len(self.wire) - self.at:
            raise Reject("TRUNCATED")
        piece = self.wire[self.at:self.at + n]
        self.at += n
        return piece

    def number(self, n):
        return int.from_bytes(self.take(n), "big")


def suite_in_moves(suite):
    if suite not in SUITES:
        raise Reject("SUITE_UNKNOWN")
    if not SUITES[suite][2]:
        raise Reject("SUITE_NOT_LEDGER")


def s_arguments(m):
    """The vectors cannot hold a NULL pointer: nothing to check here."""


def s_policy(m):
    p = m.policy
    if (p["spend_suites"] | p["receive_suites"]) & ~0xF or p["kinds"] & ~0x1FF \
            or p["amount_rule"] > 2 or not 1 <= int(p["max_expiry_ms"]) <= MAX_EXPIRY:
        raise Reject("POLICY")


def s_size(m):
    if len(m.wire) > MAX_WIRE:
        raise Reject("SIZE")


def s_header(m):
    h = m.h = m.take(HEADER)
    m.kind, m.chain_id = h[3], h[4:36]
    m.expiry, m.fee = int.from_bytes(h[36:44], "big"), int.from_bytes(h[44:52], "big")
    m.n_in, m.n_out, m.extra_len = h[52], h[53], int.from_bytes(h[54:56], "big")


def s_magic(m):
    if m.h[:2] != MAGIC:
        raise Reject("MAGIC")


def s_version(m):
    if m.h[2] != VERSION:
        raise Reject("VERSION")


def s_kind_known(m):
    if not 1 <= m.kind <= 9:
        raise Reject("KIND_UNKNOWN")


def s_inputs_counted(m):
    if m.n_in > MAX_INPUTS:
        raise Reject("TOO_MANY_INPUTS")


def s_outputs_counted(m):
    if m.n_out > MAX_OUTPUTS:
        raise Reject("TOO_MANY_OUTPUTS")


def s_extra_bounded(m):
    if m.extra_len > MAX_EXTRA:
        raise Reject("EXTRA_TOO_LONG")


def s_kind_enabled(m):
    if not m.policy["kinds"] & bit(m.kind):
        raise Reject("KIND_DISABLED")


def s_kind_supported(m):
    if m.kind != 1:
        raise Reject("KIND_UNSUPPORTED")


def s_chain(m):
    if m.chain_id != m.chain:
        raise Reject("CHAIN")


def s_some_inputs(m):
    if m.n_in == 0:
        raise Reject("NO_INPUTS")


def s_some_outputs(m):
    if m.n_out == 0:
        raise Reject("NO_OUTPUTS")


def s_no_extra(m):
    if m.extra_len != 0:
        raise Reject("EXTRA")


def s_lists(m):
    m.inputs, m.outputs = [], []
    for _ in range(m.n_in):
        unit = m.take(64)
        suite = m.number(1)
        suite_in_moves(suite)
        nonce_hash = m.take(64)
        m.inputs.append((unit, suite, nonce_hash, m.take(SUITES[suite][0])))
    for _ in range(m.n_out):
        kind = m.number(1)
        if kind == 1:
            target = bytes(64)
        elif kind == 2:
            target = m.take(64)
        else:
            raise Reject("OUTPUT_TYPE")
        suite = m.number(1)
        suite_in_moves(suite)
        m.outputs.append((kind, suite, m.take(64), target, m.number(8)))
    m.take(m.extra_len)
    m.body = m.wire[:m.at]
    for (_, suite, _, _) in m.inputs:
        m.take(SUITES[suite][1])
    m.witness = m.wire[len(m.body):m.at]


def s_trailing(m):
    if m.at != len(m.wire):
        raise Reject("TRAILING")


def s_input_suites(m):
    if any(not m.policy["spend_suites"] & bit(suite) for (_, suite, _, _) in m.inputs):
        raise Reject("SPEND_SUITE_DISABLED")


def s_output_suites(m):
    for (kind, suite, _, _, _) in m.outputs:
        if kind == 2 and not m.policy["spend_suites"] & bit(suite):
            raise Reject("SPEND_SUITE_DISABLED")
        if kind == 1 and not m.policy["receive_suites"] & bit(suite):
            raise Reject("RECEIVE_SUITE_DISABLED")


def s_amounts(m):
    rule = m.policy["amount_rule"]
    for (_, _, _, _, amount) in m.outputs:
        if not 1 <= amount <= MAX_AMOUNT:
            raise Reject("AMOUNT")
        if rule == 1 and amount & (amount - 1) or rule == 2 and amount != 1:
            raise Reject("AMOUNT_RULE")


def s_distinct_inputs(m):
    if len({unit for (unit, _, _, _) in m.inputs}) != len(m.inputs):
        raise Reject("DUPLICATE_INPUT")


def s_distinct_outputs(m):
    if len({commitment for (_, _, commitment, _, _) in m.outputs}) != len(m.outputs):
        raise Reject("DUPLICATE_OUTPUT")


def s_expiry_set(m):
    if m.expiry == 0:
        raise Reject("EXPIRY_ZERO")


def s_not_expired(m):
    if m.expiry < m.now:
        raise Reject("EXPIRED")


def s_expiry_near(m):
    if m.expiry - m.now > int(m.policy["max_expiry_ms"]):
        raise Reject("EXPIRY_TOO_FAR")


def s_record_count(m):
    if len(m.auths) != len(m.inputs):
        raise Reject("AUTH_COUNT")


def s_records(m):
    for auth, (unit, suite, _, _) in zip(m.auths, m.inputs):
        if auth["kind"] != 1 or bytes.fromhex(auth["id"]) != unit or auth["suite"] != suite \
                or auth["public_key"]:
            raise Reject("AUTH_MISMATCH")
        if not 1 <= int(auth["amount"]) <= MAX_AMOUNT:
            raise Reject("AUTH_AMOUNT")


def s_conservation(m):
    if sum(int(a["amount"]) for a in m.auths) != sum(o[4] for o in m.outputs) + m.fee:
        raise Reject("CONSERVATION")


def s_openings(m):
    for auth, (unit, suite, nonce_hash, public_key) in zip(m.auths, m.inputs):
        opened = th("p2party/ledger/v2/owner", m.chain + bytes([suite]) + nonce_hash
                    + hashlib.sha512(public_key).digest())
        if opened != bytes.fromhex(auth["commitment"]):
            raise Reject("OPENING")


def s_signatures(m):
    """Left to the C tests: no ML-DSA or SLH-DSA here."""


# The model's checks, one per step of the header's check order, run in this
# order: the step's number, its name, the results it may give, the check.
STEPS = [
    (1, "arguments", ("ARGUMENT",), s_arguments),
    (2, "policy", ("POLICY",), s_policy),
    (3, "size", ("SIZE",), s_size),
    (4, "header", ("TRUNCATED",), s_header),
    (5, "magic", ("MAGIC",), s_magic),
    (6, "version", ("VERSION",), s_version),
    (7, "kind", ("KIND_UNKNOWN",), s_kind_known),
    (8, "input-count", ("TOO_MANY_INPUTS",), s_inputs_counted),
    (9, "output-count", ("TOO_MANY_OUTPUTS",), s_outputs_counted),
    (10, "extra-length", ("EXTRA_TOO_LONG",), s_extra_bounded),
    (11, "kind-enabled", ("KIND_DISABLED",), s_kind_enabled),
    (12, "kind-checked", ("KIND_UNSUPPORTED",), s_kind_supported),
    (13, "chain", ("CHAIN",), s_chain),
    (14, "some-inputs", ("NO_INPUTS",), s_some_inputs),
    (15, "some-outputs", ("NO_OUTPUTS",), s_some_outputs),
    (16, "no-extra", ("EXTRA",), s_no_extra),
    (17, "lists", ("TRUNCATED", "SUITE_UNKNOWN", "SUITE_NOT_LEDGER", "OUTPUT_TYPE"), s_lists),
    (18, "trailing", ("TRAILING",), s_trailing),
    (19, "input-suites", ("SPEND_SUITE_DISABLED",), s_input_suites),
    (20, "output-suites", ("SPEND_SUITE_DISABLED", "RECEIVE_SUITE_DISABLED"), s_output_suites),
    (21, "amounts", ("AMOUNT", "AMOUNT_RULE"), s_amounts),
    (22, "distinct-inputs", ("DUPLICATE_INPUT",), s_distinct_inputs),
    (23, "distinct-outputs", ("DUPLICATE_OUTPUT",), s_distinct_outputs),
    (24, "expiry-set", ("EXPIRY_ZERO",), s_expiry_set),
    (25, "not-expired", ("EXPIRED",), s_not_expired),
    (26, "expiry-near", ("EXPIRY_TOO_FAR",), s_expiry_near),
    (27, "record-count", ("AUTH_COUNT",), s_record_count),
    (28, "records", ("AUTH_MISMATCH", "AUTH_AMOUNT"), s_records),
    (29, "conservation", ("CONSERVATION",), s_conservation),
    (30, "openings", ("OPENING",), s_openings),
    (31, "signatures", ("SIGNATURE", "PROVIDER"), s_signatures),
]


def check(policy, now, auths, wire):
    """Runs STEPS in order; returns the move, or raises the first Reject."""
    m = Move(policy, now, auths, wire)
    for _, _, names, step in STEPS:
        try:
            step(m)
        except Reject as reject:
            if reject.reason not in names:
                sys.exit(f"FAIL: model step {step.__name__} gave {reject.reason}, "
                         f"which is not among its results {names}")
            raise
    return m


def main(path, header):
    codes, order = documented(header)
    failures = []
    mine = [(number, name, names) for number, name, names, _ in STEPS]
    if mine != order:
        first = next((i for i, (a, b) in enumerate(zip(mine, order)) if a != b),
                     min(len(mine), len(order)))
        sys.exit(f"FAIL: the model's check order and the header's differ at step "
                 f"{first + 1}: the model has {mine[first] if first < len(mine) else 'nothing'}, "
                 f"the header {order[first] if first < len(order) else 'nothing'}")
    for _, _, names in order:
        for name in names:
            if name not in codes:
                failures.append(f"the header's check order names {name}, which is no result")

    with open(path) as f:
        document = json.load(f)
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

    accepted = signature_stage = pairs = 0
    for v in document["vectors"]:
        name, code, wire = v["name"], v["code"], bytes.fromhex(v["wire"])
        pairs += name.startswith("reject-pair-")
        if code != codes.get("OK" if v["expect"] == "accept" else v["expect"][len("DEMOS_LEDGER_E_"):]):
            failures.append(f"{name}: its code {code} is not the header's {v['expect']}")
        # Rejected vectors may carry a record for another unit on purpose.
        for auth in v["auths"] if code == 0 else []:
            if bytes.fromhex(auth["id"]) != fixture_bytes("unit", auth["unit"], 64):
                failures.append(f"{name}: a record's unit ID is not fixture_bytes(unit, u)")
        try:
            m = check(v["policy"], int(v["now_ms"]), v["auths"], wire)
        except Reject as reject:
            if codes[reject.reason] != code:
                failures.append(f"{name}: the model rejects it as {reject.reason} "
                                f"({codes[reject.reason]}), the vector says {v['expect']} ({code})")
            continue
        if code == codes["SIGNATURE"]:
            signature_stage += 1
            continue
        if code != 0:
            failures.append(f"{name}: the model reaches the signatures, the vector says "
                            f"{v['expect']}")
            continue
        accepted += 1
        result, move_id = v["result"], th("p2party/ledger/v2/move-id", m.body)
        for (unit, _, nonce_hash, _), auth in zip(m.inputs, v["auths"]):
            nonce = fixture_bytes("nonce", auth["unit"], 32)
            if hashlib.sha512(nonce).digest() != nonce_hash:
                failures.append(f"{name}: an input's nonce hash is not SHA-512(fixture nonce)")
        want = {
            "kind": m.kind, "move_id": move_id.hex(),
            "witness_hash": th("p2party/ledger/v2/witness", m.witness).hex(),
            "expiry_ms": str(m.expiry), "fee": str(m.fee), "body_len": len(m.body),
            "input_ids": [unit.hex() for (unit, _, _, _) in m.inputs],
            "outputs": [{"type": t, "suite": s, "commitment": c.hex(), "target": g.hex(),
                         "amount": str(a),
                         "id": th("p2party/ledger/v2/output-id",
                                  move_id + i.to_bytes(2, "big")).hex()}
                        for i, (t, s, c, g, a) in enumerate(m.outputs)],
        }
        if want != result:
            failures.append(f"{name}: the model's result differs from the vector's")

    if failures:
        sys.exit("\n".join(f"FAIL: {failure}" for failure in failures))
    print(f"PASS: the model runs the header's {len(order)}-step check order and agrees "
          f"with all {len(document['vectors'])} vectors ({pairs} with two faults): "
          f"{accepted} accepted with the same identifiers, {signature_stage} rejected only "
          f"by their signature, every other rejection for its own reason; the chains, "
          f"{len(document['keys'])} key seeds, unit IDs and nonce hashes are the "
          f"documented derivations")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]) if len(sys.argv) > 2
         else Path(__file__).resolve().parents[2] / "include" / "demos_ledger.h")
