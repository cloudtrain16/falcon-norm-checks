# SPDX-License-Identifier: MIT
"""Independent lane and polynomial obligations for falcon_link.py.
This is a local mathematical argument, not an accepted protocol proof.
"""

from collections import Counter

import z3
from falcon_link import (
    COMP,
    LIMIT,
    D,
    H,
    L,
    Q,
    S,
    Z,
    check,
    compare,
    flags_cand,
    flags_ref,
    lane,
    product,
    red,
    repeat,
    reverse,
    scalar,
    word,
)


def digits(x, bits=16):
    return [z3.Extract(i + bits - 1, i, x) for i in range(0, x.size(), bits)]


def pack(xs):
    return z3.Concat(*reversed(xs))


def lane_check(cd):
    # All words in the linked ABI cover independent big-endian lane pairs.
    for i in range(96):
        w = word(cd, i)
        assert all(
            Z(z3.ZeroExt(240, u)).eq(Z(lane(cd, 16 * i + (15 - j))))
            for j, u in enumerate(digits(w))
        )
    x = word(cd, 0)
    valid = z3.And(*(z3.ULT(v, Q) for v in digits(x)))
    check("reference all 16 range bits", valid == z3.Not(z3.Or(*flags_ref(cd, [0]))))
    check(
        "packed all 16 range bits including malformed carries",
        valid == z3.Not(z3.Or(*flags_cand(cd, [0]))),
    )
    # Standalone threshold tests for the scatter of the 16 MSBs.
    mask = z3.LShR(x & H, 15)
    check("flag extraction", mask == pack([z3.LShR(v, 15) for v in digits(x)]))
    z = z3.BitVec("lane", 16)
    sq = scalar(z3.ZeroExt(240, z))
    assert z3.is_app_of(sq, z3.Z3_OP_BMUL) and sq.arg(0).eq(sq.arg(1))
    # First prove equality of each factor. Its square is below 2**26.
    check(
        "scalar absolute value",
        z3.Implies(z3.ULT(z, Q), sq.arg(0) == z3.ZeroExt(240, z3.If(z3.ULE(z, D), z, Q - z))),
    )
    assert D * D < (1 << 26)
    assert Q == 12289 and D == 6144 and Q == 2 * D + 1


def bounded_interval():
    # The reference ADDMOD input (h + (Q - a)) lies in [1,24577]. All
    # differences are possible. Enumerate differences, not Cartesian products.
    counts = []
    for diff in (True, False):
        c = 0
        low = -(Q - 1) if diff else 0
        for d in range(low, Q):
            m = (Q + d) if diff else d
            assert 0 <= m <= 2 * Q - 1 < 65536
            w = m + D
            assert D <= w <= 30721
            a = w + 20479
            b = w + 8190
            assert a < 65536 and b < 65536
            f = a >> 15
            g = (b >> 15) if diff else 0
            assert f + g == w // Q
            delta = Q * (f + g)
            assert 0 <= delta <= 24578 and delta <= w
            y = w - delta
            assert 0 <= y <= 2 * D
            assert 0 <= 2 * D - y < 65536
            r = m % Q
            absolute = min(r, Q - r)
            assert y * (2 * D - y) + absolute**2 == D * D
            c += 1
        counts.append(c)
    assert counts == [24577, 12289]
    print("center and complement identities for all differences and s2", counts)


def center_word():
    a, h = z3.BitVecs("a h", 256)

    # Map the actual packed arithmetic to one modular 16-bit operation per
    # position. Stage bounds below ensure that every full-word ADD, SUB and
    # scalar MUL in red has the same result as these isolated operations.
    def isolated(t, u=None):
        w = t + D if u is None else u + Q + D - t
        n = z3.LShR(w + 20479, 15)
        if u is not None:
            n += z3.LShR(w + 8190, 15)
        return w - Q * n

    for diff in [True, False]:
        t, u = z3.BitVecs("t u", 17)
        valid = z3.And(z3.ULT(t, Q), z3.ULT(u, Q))
        m = u + Q - t if diff else t
        w = m + D
        k = z3.LShR(w + 20479, 15)
        if diff:
            k += z3.LShR(w + 8190, 15)
        check(
            "single-lane no spill or borrow " + str(diff),
            z3.Implies(
                valid,
                z3.And(
                    z3.ULT(u + Q + D, 65536),
                    z3.UGE(u + Q, t),
                    z3.ULE(w, 30721),
                    z3.ULT(w + 20479, 65536),
                    z3.ULT(w + 8190, 65536),
                    z3.ULE(k, 2),
                    z3.ULE(Q * k, w),
                    z3.ULE(w - Q * k, 12288),
                ),
            ),
        )
        # Check that the closed lane equations implement the same centering.
        lo = z3.Extract(15, 0, m)
        r = z3.URem(lo, Q)
        expected = z3.If(z3.ULE(r, D), r + D, r + D - Q)
        check(
            "single-lane reduction " + str(diff),
            z3.Implies(valid, z3.Extract(15, 0, w - Q * k) == expected),
        )
        packed = red(a, h) if diff else red(a)
        # Bind the actual word expression to the proven sequence by syntax.
        ww = Z(h + repeat(18433, 16) - a) if diff else Z(a + repeat(6144, 16))
        f = Z(z3.LShR((ww + repeat(20479, 16)) & repeat(32768, 16), 15))
        if diff:
            f = Z(f + z3.LShR((ww + repeat(8190, 16)) & repeat(32768, 16), 15))
        compare("centering expression " + str(diff), [packed], [Z(ww - 12289 * f)])
        # Two adjacent lanes provide an additional carry test, including the
        # shared boundary and final word truncation.
        x, z = z3.BitVecs("x z", 32)
        v = z3.And(*(z3.ULT(d, Q) for d in digits(x) + digits(z)))
        rep2 = lambda n: n * 65537
        w = z + rep2(18433) - x if diff else x + rep2(D)
        n = z3.LShR((w + rep2(20479)) & rep2(32768), 15)
        if diff:
            n += z3.LShR((w + rep2(8190)) & rep2(32768), 15)
        ys = pack([isolated(t, u if diff else None) for t, u in zip(digits(x), digits(z))])
        check("adjacent lanes " + str(diff), z3.Implies(v, w - Q * n == ys))


def packing():
    y = z3.BitVec("packed_y", 256)
    r = z3.BitVec("packed_r", 256)
    pair = digits(r, 32)
    check("eight-digit reversal", reverse(r) == pack(pair[::-1]))
    for p in (0, 1):
        wanted = pack([z3.ZeroExt(16, x) for x in digits(y)[p::2]])
        check("parity split " + str(p), (z3.LShR(y, 16 * p) & L) == wanted)
    c = repeat(12288, 16) - y
    # Complement is a single subtraction across the full word. Valid digits
    # have a nonnegative difference individually, so each outgoing borrow is 0.
    z = z3.BitVec("z", 17)
    check("complement no borrow", z3.Implies(z3.ULE(z, 12288), z3.ULE(12288 - z, 12288)))
    # Exact top word of the sum of the two parity products.
    lo = lambda x: Z(x & L)
    hi = lambda x: Z(z3.LShR(x, 16) & L)
    backwards = reverse(Z(c))
    formula = Z(z3.LShR(Z(hi(y) * hi(backwards)) + Z(lo(y) * lo(backwards)), 224))
    compare("digit 7 expression", [product(y)], [formula])


def polynomial():
    # Exact coefficient expansion over the integers. A monomial key is the
    # sorted tuple of variable indices. The empty key denotes a constant.
    rows = [Counter() for _ in range(15)]
    sizes = [0] * 15
    for parity in [0, 1]:
        left = [2 * i + parity for i in range(8)]
        right = left[::-1]
        for j, i in enumerate(left):
            for k, t in enumerate(right):
                pos = j + k
                rows[pos][(i,)] += 12288
                rows[pos][tuple(sorted((i, t)))] -= 1
                sizes[pos] += 1
    assert sizes == [2, 4, 6, 8, 10, 12, 14, 16, 14, 12, 10, 8, 6, 4, 2]
    base = 1 << 32
    # Every actual coefficient is a sum of nonnegative y_i*(C-y_j).
    assert max(sizes) * 12288**2 < base
    assert sum(sizes[j] * (12288**2) * (base**j) for j in range(7)) < base**7
    assert base**8 == 1 << 256  # EVM wrap keeps coefficients through index 7
    assert base**7 == 1 << 224  # SHR 224
    checked = rows[7].copy()
    for i in range(16):
        # Add (y_i-D)^2, expanding its square by the distributive law.
        checked[(i, i)] += 1
        checked[(i,)] -= 2 * D
        checked[()] += D * D
    assert {k: v for k, v in checked.items() if v} == {(): 16 * D**2}
    assert 16 * 64 == 1024
    assert 64 * (16 * D**2) < 1 << 36
    assert COMP == 1024 * D**2 - LIMIT and 0 < LIMIT < COMP
    print(
        "polynomial complement checked, coefficient bound",
        max(sizes) * 12288**2,
        "aggregate bound",
        64 * 16 * D**2,
        "threshold",
        COMP,
    )


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    lane_check(S.Calldata())
    bounded_interval()
    center_word()
    packing()
    polynomial()
    print("ALL LOCAL ARITHMETIC CHECKS PASSED")


if __name__ == "__main__":
    main()
