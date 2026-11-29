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

It decodes every wire with its own reader, every kind's extra data and
every block header included, and applies every check of
demos_ledger_check_move except the signature itself: the openings of
owner commitments and of validator IDs are recomputed here. It requires
the vector's code wherever that code comes from those checks. A vector
rejected for its signature must pass them all, as must an accepted one,
whose identifiers (move ID, witness hash, output IDs) and outputs the model
recomputes. For the accepted vectors it also recomputes the file's
derivations: the chain IDs, the key seeds, each record's unit or position
ID and the nonce hashes. Only Python's hashlib is used; there is no ML-DSA or SLH-DSA here, so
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
MAX_ENDPOINT, MAX_COMMISSION = 200, 10000
BLOCK_VERSION, PARENT, MAX_PAYLOAD, MAX_MOVES, EXEC = 2, 70, 1048576, 512, 208
# suite: (public key bytes, signature bytes, usable in a move)
SUITES = {1: (1952, 3309, True), 2: (48, 16224, True), 3: (2592, 4627, True),
          4: (64, 29792, True), 5: (1312, 2420, False)}
# kind: (min inputs, max inputs, min outputs, max outputs, max extra); kinds
# 5 to 9 are not checked.
KINDS = {1: (1, 8, 1, 16, 0), 2: (0, 0, 0, 0, 2786), 3: (0, 8, 0, 16, 5449),
         4: (0, 0, 0, 0, 16384)}
# VALIDATOR action: (min inputs, max inputs, max outputs)
ACTIONS = {1: (1, 8, 16), 2: (0, 0, 0), 3: (1, 8, 16), 4: (0, 0, 0)}
REGISTER, ROTATE, ENDPOINT, RETIRE = 1, 2, 3, 4
UNIT, POSITION, VALIDATOR, AUTHOR = 1, 2, 3, 4
ZERO = bytes(64)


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


def sha512(data):
    return hashlib.sha512(data).digest()


def validator_id(chain, suite, key_hash):
    return th("p2party/ledger/v2/validator-id", chain + bytes([suite]) + key_hash)


def documented(header):
    """The header's result codes by name, and its numbered check order as
    (number, name, results) for each step."""
    text = header.read_text()
    codes = {name: int(value) for name, value in
             re.findall(r"DEMOS_LEDGER_(?:E_)?(\w+) = (-?\d+)", text)}
    # The list's own lines, not the words quoted in the paragraph above it.
    start = re.search(r"^\s*\*\s+check order:\s*$", text, re.M)
    end = re.search(r"^\s*\*\s+end of the check order\.\s*$", text, re.M)
    if start is None or end is None or end.start() < start.end():
        sys.exit(f"FAIL: {header} has no check order")
    start, end = start.end(), end.start()
    # Each step is its numbered line and the lines under it, joined.
    lines = [re.sub(r"^\s*\*\s?", "", line) for line in text[start:end].splitlines()]
    joined = []
    for line in lines:
        if re.match(r"\s*\d+\.\s", line):
            joined.append(line.strip())
        elif joined:
            joined[-1] += " " + line.strip()
    steps = [re.match(r"(\d+)\.\s+([A-Z_]+(?:, [A-Z_]+)*) \(([a-z][a-z0-9-]*)\):", step)
             for step in joined]
    if not steps or None in steps:
        sys.exit(f"FAIL: a step of {header}'s check order has no results and name")
    steps = [step.groups() for step in steps]
    if [int(number) for number, _, _ in steps] != list(range(1, len(steps) + 1)):
        sys.exit(f"FAIL: the steps of {header}'s check order are not numbered 1 to n")
    if len({name for _, _, name in steps}) != len(steps):
        sys.exit(f"FAIL: two steps of {header}'s check order have one name")
    return codes, [(int(number), name, tuple(results.split(", ")))
                   for number, results, name in steps]


class Reader:
    """Bytes consumed from the front; a field cut short raises short."""

    def __init__(self, data, short):
        self.data, self.at, self.short = data, 0, short

    def take(self, n):
        if n > len(self.data) - self.at:
            raise Reject(self.short)
        piece = self.data[self.at:self.at + n]
        self.at += n
        return piece

    def number(self, n):
        return int.from_bytes(self.take(n), "big")

    def left(self):
        return len(self.data) - self.at


class Move(Reader):
    """What the steps have read so far."""

    def __init__(self, policy, now, auths, wire):
        super().__init__(wire, "TRUNCATED")
        self.policy, self.now, self.auths, self.wire = policy, now, auths, wire
        self.chain = bytes.fromhex(policy["chain_id"])
        self.authorizer_suite = None  # in the wire; 0 when a record gives it
        self.action = self.role = None


def suite_in_moves(suite):
    if suite not in SUITES:
        raise Reject("SUITE_UNKNOWN")
    if not SUITES[suite][2]:
        raise Reject("SUITE_NOT_LEDGER")


def take_key(r):
    suite = r.number(1)
    suite_in_moves(suite)
    return suite, r.take(SUITES[suite][0])


def s_arguments(m):
    """The vectors cannot hold a NULL pointer: nothing to check here."""


def s_policy(m):
    p = m.policy
    if (p["spend_suites"] | p["receive_suites"] | p["consensus_suites"]) & ~0xF \
            or p["kinds"] & ~0x1FF or p["amount_rule"] > 2 \
            or not 1 <= int(p["max_expiry_ms"]) <= MAX_EXPIRY:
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
    if m.kind not in KINDS:
        raise Reject("KIND_UNSUPPORTED")


def s_chain(m):
    if m.chain_id != m.chain:
        raise Reject("CHAIN")


def s_kind_inputs(m):
    low, high = KINDS[m.kind][0:2]
    if m.n_in < low:
        raise Reject("NO_INPUTS")
    if m.n_in > high:
        raise Reject("KIND_INPUTS")


def s_kind_outputs(m):
    low, high = KINDS[m.kind][2:4]
    if m.n_out < low:
        raise Reject("NO_OUTPUTS")
    if m.n_out > high:
        raise Reject("KIND_OUTPUTS")


def s_kind_extra(m):
    if m.extra_len > KINDS[m.kind][4]:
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
    m.extra = m.take(m.extra_len)


def header(data):
    """A block header within its length, field by field."""
    r = Reader(data, "EVIDENCE_HEADER")
    h = {}
    if r.number(1) != BLOCK_VERSION:
        raise Reject("EVIDENCE_HEADER")
    h["chain"], h["epoch"], h["round"], h["author"] = r.take(32), r.number(4), r.number(4), r.number(2)
    h["suite"] = r.number(1)
    suite_in_moves(h["suite"])
    r.take(8)
    parents = r.take(PARENT * r.number(2))
    keys = [(int.from_bytes(parents[i + 2:i + 6], "big"), int.from_bytes(parents[i:i + 2], "big"))
            for i in range(0, len(parents), PARENT)]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise Reject("EVIDENCE_HEADER")
    if r.number(4) > MAX_PAYLOAD:
        raise Reject("EVIDENCE_HEADER")
    r.take(64)
    if r.number(2) > MAX_MOVES:
        raise Reject("EVIDENCE_HEADER")
    h["exec"] = r.take(EXEC)
    r.take(64 + 2)
    h["body"] = data[:r.at]
    if r.left() != SUITES[h["suite"]][1]:
        raise Reject("EVIDENCE_HEADER")
    return h


def s_extra(m):
    r = Reader(m.extra, "EXTRA_LENGTH")
    if m.kind == 2:
        m.position = r.take(64)
        m.owner_suite, = r.number(1),
        suite_in_moves(m.owner_suite)
        m.owner_nonce_hash, m.owner_key = r.take(64), r.take(SUITES[m.owner_suite][0])
        m.dest_suite = r.number(1)
        suite_in_moves(m.dest_suite)
        r.take(64)
        m.authorizer_suite = m.owner_suite
    elif m.kind == 3:
        m.action = r.number(1)
        if m.action not in ACTIONS:
            raise Reject("VALIDATOR_ACTION")
        low, high, outputs = ACTIONS[m.action]
        if m.n_in < low:
            raise Reject("NO_INPUTS")
        if m.n_in > high:
            raise Reject("KIND_INPUTS")
        if m.n_out > outputs:
            raise Reject("KIND_OUTPUTS")
        if m.action == REGISTER:
            m.operator_suite, m.operator_key = take_key(r)
            r.take(4)
            m.consensus_suite, _ = take_key(r)
            m.endpoint = r.take(r.number(1))
            m.commission = r.number(2)
            m.authorizer_suite = m.operator_suite
        else:
            m.validator = r.take(64)
            if m.action == ROTATE:
                m.role = r.number(1)
                if m.role not in (0, 1):
                    raise Reject("SIGNER_ROLE")
                r.take(4)
                m.consensus_suite, _ = take_key(r)
            elif m.action == ENDPOINT:
                m.endpoint = r.take(r.number(1))
            m.authorizer_suite = 0
    elif m.kind == 4:
        m.evidence_kind = r.number(1)
        if m.evidence_kind not in (1, 2):
            raise Reject("EVIDENCE_KIND")
        m.headers = [header(r.take(r.number(4))) for _ in range(2)]
    if r.left():
        raise Reject("EXTRA_LENGTH")


def s_witness(m):
    m.body = m.wire[:m.at]
    for (_, suite, _, _) in m.inputs:
        m.take(SUITES[suite][1])
    if m.authorizer_suite:
        m.take(SUITES[m.authorizer_suite][1])
    elif m.authorizer_suite == 0:
        m.last_signature = m.take(len(m.wire) - m.at)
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


def s_extra_suites(m):
    p = m.policy
    if m.kind == 2:
        if not p["spend_suites"] & bit(m.owner_suite):
            raise Reject("SPEND_SUITE_DISABLED")
        if not p["receive_suites"] & bit(m.dest_suite):
            raise Reject("RECEIVE_SUITE_DISABLED")
    elif m.kind == 3:
        if m.action == REGISTER and not p["spend_suites"] & bit(m.operator_suite):
            raise Reject("SPEND_SUITE_DISABLED")
        if m.action in (REGISTER, ROTATE) and not p["consensus_suites"] & bit(m.consensus_suite):
            raise Reject("CONSENSUS_SUITE_DISABLED")
    elif m.kind == 4:
        if any(not p["consensus_suites"] & bit(h["suite"]) for h in m.headers):
            raise Reject("CONSENSUS_SUITE_DISABLED")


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


def endpoint_valid(e):
    if not 8 <= len(e) <= MAX_ENDPOINT or not e.startswith(b"https://"):
        return False
    if any(not 0x21 <= c <= 0x7e or c == ord("#") for c in e):
        return False
    authority = re.split(rb"[/?]", e[8:], maxsplit=1)[0]
    return authority != b"" and b"@" not in authority and not authority.startswith(b":")


def s_kind_rules(m):
    if m.kind == 3:
        if m.action in (REGISTER, ENDPOINT) and not endpoint_valid(m.endpoint):
            raise Reject("ENDPOINT")
        if m.action == REGISTER and m.commission > MAX_COMMISSION:
            raise Reject("COMMISSION")
    elif m.kind == 4:
        a, b = m.headers
        if a["chain"] != m.chain_id or b["chain"] != m.chain_id:
            raise Reject("EVIDENCE_CHAIN")
        if (a["epoch"], a["author"]) != (b["epoch"], b["author"]):
            raise Reject("EVIDENCE_AUTHOR")
        if m.evidence_kind == 1:
            if a["round"] != b["round"]:
                raise Reject("EVIDENCE_ROUND")
            if a["body"] == b["body"]:
                raise Reject("EVIDENCE_SAME_HEADER")
        else:
            if a["exec"][:8] != b["exec"][:8]:
                raise Reject("EVIDENCE_COMMIT_INDEX")
            if a["exec"][8:] == b["exec"][8:]:
                raise Reject("EVIDENCE_SAME_EXEC")


def kind_record(m):
    """1 if the move takes a record of its kind after the inputs' records."""
    return m.kind in (2, 4) or m.kind == 3 and m.action != REGISTER


def s_record_count(m):
    if len(m.auths) != len(m.inputs) + kind_record(m):
        raise Reject("AUTH_COUNT")


def key_of_suite(suite, key):
    return suite in SUITES and SUITES[suite][2] and len(key) == SUITES[suite][0]


def s_records(m):
    for auth, (unit, suite, _, _) in zip(m.auths, m.inputs):
        if auth["kind"] != UNIT or bytes.fromhex(auth["id"]) != unit or auth["suite"] != suite \
                or auth["public_key"] or auth["consensus_suite"] or auth["consensus_public_key"]:
            raise Reject("AUTH_MISMATCH")
        if not 1 <= int(auth["amount"]) <= MAX_AMOUNT:
            raise Reject("AUTH_AMOUNT")
    if not kind_record(m):
        return
    a = m.auths[-1]
    key, consensus_key = bytes.fromhex(a["public_key"]), bytes.fromhex(a["consensus_public_key"])
    if m.kind == 2:
        if a["kind"] != POSITION or bytes.fromhex(a["id"]) != m.position \
                or a["suite"] != m.owner_suite or key or a["consensus_suite"] or consensus_key:
            raise Reject("AUTH_MISMATCH")
        if not 1 <= int(a["amount"]) <= MAX_AMOUNT:
            raise Reject("AUTH_AMOUNT")
    elif m.kind == 3:
        if a["kind"] != VALIDATOR or bytes.fromhex(a["id"]) != m.validator \
                or int(a["amount"]) != 0 or not key_of_suite(a["suite"], key) \
                or not key_of_suite(a["consensus_suite"], consensus_key):
            raise Reject("AUTH_MISMATCH")
    else:
        suite = m.headers[0]["suite"]
        if a["kind"] != AUTHOR or bytes.fromhex(a["id"]) != ZERO or int(a["amount"]) != 0 \
                or a["suite"] != 0 or bytes.fromhex(a["commitment"]) != ZERO or key \
                or a["consensus_suite"] != suite or m.headers[1]["suite"] != suite \
                or not key_of_suite(suite, consensus_key):
            raise Reject("AUTH_MISMATCH")


def s_record_signature(m):
    if m.authorizer_suite != 0:
        return
    a = m.auths[-1]
    suite = a["consensus_suite"] if m.action == ROTATE and m.role == 0 else a["suite"]
    if len(m.last_signature) < SUITES[suite][1]:
        raise Reject("TRUNCATED")
    if len(m.last_signature) > SUITES[suite][1]:
        raise Reject("TRAILING")


def s_conservation(m):
    if m.inputs and sum(int(a["amount"]) for a in m.auths[:len(m.inputs)]) \
            != sum(o[4] for o in m.outputs) + m.fee:
        raise Reject("CONSERVATION")


def owner(chain, suite, nonce_hash, public_key):
    return th("p2party/ledger/v2/owner", chain + bytes([suite]) + nonce_hash + sha512(public_key))


def s_openings(m):
    for auth, (unit, suite, nonce_hash, public_key) in zip(m.auths, m.inputs):
        if owner(m.chain, suite, nonce_hash, public_key) != bytes.fromhex(auth["commitment"]):
            raise Reject("OPENING")
    if not kind_record(m):
        return
    a = m.auths[-1]
    if m.kind == 2:
        if owner(m.chain, m.owner_suite, m.owner_nonce_hash, m.owner_key) \
                != bytes.fromhex(a["commitment"]):
            raise Reject("OPENING")
    elif m.kind == 3:
        key_hash = bytes.fromhex(a["commitment"])
        if sha512(bytes.fromhex(a["public_key"])) != key_hash \
                or validator_id(m.chain, a["suite"], key_hash) != bytes.fromhex(a["id"]):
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
    (14, "kind-inputs", ("NO_INPUTS", "KIND_INPUTS"), s_kind_inputs),
    (15, "kind-outputs", ("NO_OUTPUTS", "KIND_OUTPUTS"), s_kind_outputs),
    (16, "kind-extra", ("EXTRA",), s_kind_extra),
    (17, "lists", ("TRUNCATED", "SUITE_UNKNOWN", "SUITE_NOT_LEDGER", "OUTPUT_TYPE"), s_lists),
    (18, "extra", ("EXTRA_LENGTH", "SUITE_UNKNOWN", "SUITE_NOT_LEDGER", "VALIDATOR_ACTION",
                   "NO_INPUTS", "KIND_INPUTS", "KIND_OUTPUTS", "SIGNER_ROLE", "EVIDENCE_KIND",
                   "EVIDENCE_HEADER"), s_extra),
    (19, "witness", ("TRUNCATED",), s_witness),
    (20, "trailing", ("TRAILING",), s_trailing),
    (21, "input-suites", ("SPEND_SUITE_DISABLED",), s_input_suites),
    (22, "output-suites", ("SPEND_SUITE_DISABLED", "RECEIVE_SUITE_DISABLED"), s_output_suites),
    (23, "extra-suites", ("SPEND_SUITE_DISABLED", "RECEIVE_SUITE_DISABLED",
                          "CONSENSUS_SUITE_DISABLED"), s_extra_suites),
    (24, "amounts", ("AMOUNT", "AMOUNT_RULE"), s_amounts),
    (25, "distinct-inputs", ("DUPLICATE_INPUT",), s_distinct_inputs),
    (26, "distinct-outputs", ("DUPLICATE_OUTPUT",), s_distinct_outputs),
    (27, "expiry-set", ("EXPIRY_ZERO",), s_expiry_set),
    (28, "not-expired", ("EXPIRED",), s_not_expired),
    (29, "expiry-near", ("EXPIRY_TOO_FAR",), s_expiry_near),
    (30, "kind-rules", ("ENDPOINT", "COMMISSION", "EVIDENCE_CHAIN", "EVIDENCE_AUTHOR",
                        "EVIDENCE_ROUND", "EVIDENCE_SAME_HEADER", "EVIDENCE_COMMIT_INDEX",
                        "EVIDENCE_SAME_EXEC"), s_kind_rules),
    (31, "record-count", ("AUTH_COUNT",), s_record_count),
    (32, "records", ("AUTH_MISMATCH", "AUTH_AMOUNT"), s_records),
    (33, "record-signature", ("TRUNCATED", "TRAILING"), s_record_signature),
    (34, "conservation", ("CONSERVATION",), s_conservation),
    (35, "openings", ("OPENING",), s_openings),
    (36, "signatures", ("SIGNATURE", "PROVIDER"), s_signatures),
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
            label = {UNIT: "unit", POSITION: "position"}.get(auth["kind"])
            if label and bytes.fromhex(auth["id"]) != fixture_bytes(label, auth["unit"], 64):
                failures.append(f"{name}: a record's ID is not fixture_bytes({label}, u)")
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
        if m.kind == 2 and sha512(fixture_bytes("position nonce", v["auths"][-1]["unit"], 32)) \
                != m.owner_nonce_hash:
            failures.append(f"{name}: the owner's nonce hash is not SHA-512(fixture nonce)")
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
          f"{len(document['keys'])} key seeds, unit and position IDs and nonce hashes "
          f"are the documented derivations")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]) if len(sys.argv) > 2
         else Path(__file__).resolve().parents[2] / "include" / "demos_ledger.h")
