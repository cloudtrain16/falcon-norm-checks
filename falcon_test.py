# SPDX-License-Identifier: MIT
"""Fixed-seed differential test on a fresh account-free localhost Anvil.
Two code overrides, no transaction or deployment. All inputs are synthetic.
"""

import hashlib
import json
import math
import random
import struct
import sys
import time
from collections import Counter
from pathlib import Path

from falcon_norm import TARGET, E, G, S

Q = 12289
BOUND = 34034726
ABI = bytes.fromhex("254db0af")
PACK = struct.Struct(">1536H")
ZERO = bytes(32)
ONE = bytes(31) + b"\1"


def specification(data, value=0):
    if len(data) < 3076 or data[:4] != ABI or value:
        return None
    wire = PACK.unpack_from(data, 4)
    a, t, h = wire[0:512], wire[512:1024], wire[1024:]
    if max(a) >= Q or max(h) >= Q:
        return None
    if max(t) >= Q:
        return ZERO

    def absolute_square(k):
        n = k % Q
        return min(n, Q - n) ** 2

    norm = sum(absolute_square(b - c) + absolute_square(d) for b, c, d in zip(h, a, t))
    return ONE if norm <= BOUND else ZERO


def squares(n):
    for a in range(math.isqrt(n), -1, -1):
        m = n - a * a
        for b in range(math.isqrt(m), -1, -1):
            t = m - b * b
            for c in range(math.isqrt(t), -1, -1):
                d = math.isqrt(t - c * c)
                if c * c + d * d == t:
                    assert max(a, b, c, d) <= 6144
                    return [a, b, c, d]
    raise ValueError(n)


def inputs(seed):
    R = random.Random(seed)
    template = ABI + bytes(PACK.size)

    def pack(w):
        return ABI + PACK.pack(*w)

    for n in (0, 1, 2, 3, 4, 10, 35, 36, 512, 1028, 2052, 3044, 3072, 3073, 3074, 3075):
        yield "short", template[:n], 0
    for bit in range(32):
        yield (
            "selector",
            ((1 << bit) ^ int.from_bytes(ABI, "big")).to_bytes(4, "big") + bytes(PACK.size),
            0,
        )
    yield "value", template, 1
    for n in (0, 1, 31, 32, 33, 255, 2048):
        yield "trailing", template + R.randbytes(n), 0
    for lane in range(1536):
        w = [0] * 1536
        w[lane] = Q
        yield "first-invalid-each-lane", pack(w), 0
        w[lane] = 6145
        yield "center-half-each-lane", pack(w), 0
        w[lane] = Q - 1
        yield "near-zero-each-lane", pack(w), 0
    for bad in (Q, Q + 1, 16383, 16384, 20480, 24578, 32767, 32768, 45057, 65534, 65535):
        for slot in (0, 1, 2):
            for pos in (0, 1, 15, 16, 254, 255, 256, 510, 511):
                w = [Q - 1] * 512 + [0] * 512 + [Q - 1] * 512
                w[slot * 512 + pos] = bad
                yield "range-edges", pack(w), 0
        for use in ((0, 1), (1, 2), (0, 1, 2)):
            w = [0] * 1536
            for slot in use:
                w[slot * 512 + R.randrange(512)] = bad
            yield "revert-precedes-false", pack(w), 0
    for a, t, h in [
        (0, 0, 0),
        (6144, 6144, 6144),
        (0, 6144, 6144),
        (6144, 6145, 0),
        (0, 6145, 6145),
        (Q - 1, 1, Q - 1),
        (0, Q - 1, Q - 1),
        (0, 0, 6145),
        (Q - 1, 0, 6144),
        (0, 65535, 0),
        (65535, 65535, 65535),
    ]:
        yield "dense", pack([a] * 512 + [t] * 512 + [h] * 512), 0
    for offset in (-33, -2, -1, 0, 1, 2, 33):
        terms = squares(BOUND + offset)
        assert sum(x * x for x in terms) == BOUND + offset
        for j in range(64):
            base = [R.randrange(Q) for i in range(512)]
            w = base + [0] * 512 + base
            if j < 32:
                pos = [j * 16 + (11 * i) % 16 for i in range(4)]
            elif j < 48:
                pos = [512 + (j - 32) * 16 + (7 * i) % 16 for i in range(4)]
            else:
                pos = R.sample(range(1024), 4)
            for x, i in zip(terms, pos):
                if i < 512 and j % 2 == 0:
                    i += 1024
                w[i] = (w[i] + R.choice((x, -x))) % Q
            cd = pack(w)
            assert specification(cd) == (ONE if offset <= 0 else ZERO)
            yield "boundary" + str(offset), cd + (R.randbytes(j) if j % 5 == 1 else b""), 0
    for i in range(1000):
        a = [R.randrange(Q) for _ in range(512)]
        radius = R.choice(
            (6, 237, 300, 314, 315, 316, 317, 318, 319, 320, 321, 322, 323, 324, 325, 409, 6144)
        )
        h = [(v + R.randint(-radius, radius)) % Q for v in a]
        b = [R.randint(-radius, radius) % Q for _ in a]
        w = a + b + h
        if i % 7 == 3:
            for k in range(i % 13 + 1):
                w[R.randrange(1536)] = R.randint(Q, 65535)
        yield "random-carry-boundary", pack(w), 0


def call(anvil, code, data, value):
    request = {
        "from": G.SENDER,
        "to": G.TARGET,
        "data": "0x" + data.hex(),
        "gas": hex(G.CALL_GAS),
        "value": hex(value),
    }
    override = {G.TARGET: {"code": "0x" + code.hex()}, G.SENDER: {"balance": "0xff"}}
    try:
        ret = anvil.rpc("eth_call", [request, "latest", override])
    except G.RatchetError as err:
        if "execution reverted" in str(err).lower():
            return None
        raise
    assert ret.startswith("0x") and len(ret) == 66, repr(ret)
    return bytes.fromhex(ret[2:])


def run(base):
    target = E.load_target(TARGET)
    art = json.loads(Path(base + "-artifacts.json").read_text())
    code = bytes.fromhex(art["bytecode"][2:])
    E.check_source(target["target"], art, code)
    seed = 0x5CA7A42
    counts = Counter()
    stats = Counter()
    digest = hashlib.sha256()
    start = time.monotonic()
    with G.Anvil(binary=G.binary_path()) as anvil:
        for i, (tag, data, value) in enumerate(inputs(seed)):
            expected = specification(data, value)
            ref = call(anvil, target["reference"], data, value)
            actual = call(anvil, code, data, value)
            assert expected == ref == actual, (i, tag, len(data), expected, ref, actual)
            if value == 0 and i % 47 == 0:
                out = S.run_concrete(code, data, E.target_limits(target["target"]))
                assert (out[1] if out[0] else None) == actual
                counts["model_subset"] += 1
            counts["three_way"] += 1
            counts["reverted" if actual is None else "accepted" if actual == ONE else "false"] += 1
            stats[tag] += 1
            digest.update(
                len(data).to_bytes(4, "big")
                + data
                + bytes([value])
                + (actual if actual is not None else b"revert")
            )
            if i % 1000 == 0:
                print(i, tag, round(time.monotonic() - start, 2))
    report = dict(
        counts=dict(counts),
        categories=dict(stats),
        seed=seed,
        bytecode_sha256=hashlib.sha256(code).hexdigest(),
        vectors_sha256=digest.hexdigest(),
        anvil=anvil.version,
        reference=E.ratchet_config(TARGET)["reference_hash"],
        squares={n: squares(n) for n in (BOUND - 1, BOUND, BOUND + 1)},
    )
    Path(base + "-tests.json").write_text(json.dumps(report, indent=2) + "\n")
    print(counts, digest.hexdigest())


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "falc")
