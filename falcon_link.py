# SPDX-License-Identifier: MIT
"""Independent offline link from two pinned runtimes to exact, factorable formulas.

Uses the protocol engine's existing path exploration only. The comparison below
is separate from its decision procedure. This cannot generate a protocol verdict.
"""

import collections
import hashlib
import json
from pathlib import Path

import z3
from falcon_norm import TARGET, E, S

Q = 12289
D = 6144
LIMIT = 34034726
COMP = 1024 * D * D - LIMIT


def repeat(k, width):
    return sum(k << n for n in range(0, 256, width))


H = repeat(32768, 16)
K = repeat(20479, 16)
L = repeat(65535, 32)
SALT = repeat(0xCFFF, 32)
TEST = repeat(0x10000, 32)
b = lambda x: z3.BitVecVal(x, 256)
Z = lambda x: z3.simplify(x, bv_le2extract=False)


def word(cd, i):
    return z3.Concat(*[cd.var(4 + 32 * i + j) for j in range(32)])


def lane(cd, i):
    return z3.Concat(z3.BitVecVal(0, 240), cd.var(4 + 2 * i), cd.var(5 + 2 * i))


def packedflag(x):
    return Z((x | (x + K)) & H)


def refflag(x):
    lo = Z(x & L)
    hi = Z(z3.LShR(x, 16) & L)
    return Z(((lo + SALT) | (hi + SALT)) & TEST)


def scalar(u):
    v = Z(z3.If(z3.ULE(u, D), b(0), b(1)))
    r = Z((Q - u) * v + u * (1 - v))
    return Z(r * r)


def rterms(cd):
    for i in range(512):
        a, h = lane(cd, i), lane(cd, i + 1024)
        w = z3.ZeroExt(256, Q - a) + z3.ZeroExt(256, h)
        z = Z(z3.Extract(255, 0, z3.URem(w, z3.BitVecVal(Q, 512))))
        yield scalar(z)
        yield scalar(lane(cd, i + 512))


def red(a, h=None):
    if h is None:
        w = Z(a + repeat(D, 16))
    else:
        w = Z(h + repeat(D + Q, 16) - a)
    quotient = Z(z3.LShR((w + K) & H, 15))
    if h is not None:
        quotient = Z(quotient + z3.LShR((w + repeat(8190, 16)) & H, 15))
    return Z(w - Q * quotient)


def reverse(x):
    for width in (32, 64):
        mask = repeat((1 << width) - 1, 2 * width)
        x = Z(((x & mask) << width) | (z3.LShR(x, width) & mask))
    return Z((x << 128) | z3.LShR(x, 128))


def product(y):
    r = reverse(Z(repeat(12288, 16) - y))
    lo = Z((y & L) * (r & L))
    hi = Z((z3.LShR(y, 16) & L) * (z3.LShR(r, 16) & L))
    return Z(z3.LShR(hi + lo, 224))


def cterms(cd):
    for i in range(32):
        yield product(red(word(cd, i), word(cd, i + 64)))
        yield product(red(word(cd, i + 32)))


def nodes(t):
    seen = set()
    todo = [t]
    while todo:
        n = todo.pop()
        if n.get_id() in seen:
            continue
        seen.add(n.get_id())
        yield n
        todo.extend(n.children())


def uniq(t, pred):
    found = [n for n in nodes(t) if pred(n)]
    assert len(found) == 1, len(found)
    return found[0]


def commute(t):
    # Structural, conserving multiplicity. Reorder only equal-width commutative
    # arguments. No rewriting across zero extensions, truncations or conditions.
    z = z3
    return t.decl().kind() in [
        z.Z3_OP_BADD,
        z.Z3_OP_BMUL,
        z.Z3_OP_BOR,
        z.Z3_OP_BAND,
        z.Z3_OP_BXOR,
        z.Z3_OP_AND,
        z.Z3_OP_OR,
        z.Z3_OP_EQ,
    ]


class Intern:
    def __init__(self):
        self.byid = {}
        self.index = {}

    def intern(self, t):
        i = t.get_id()
        if i not in self.byid:
            vals = [self.intern(x) for x in t.children()]
            if commute(t):
                vals.sort()
            k = (t.decl().get_id(), tuple(vals))
            self.byid[i] = (t, self.index.setdefault(k, len(self.index)))
        return self.byid[i][1]

    def bag(self, ts):
        return collections.Counter(self.intern(x) for x in ts)


def low_addition_flags(t):
    # The low w bits of a modular sum are the sum of those w-bit prefixes
    # modulo 2**w. Keep every carry below the bit being tested.
    if not z3.is_eq(t):
        return t
    a, b0 = t.children()
    if not z3.is_app_of(a, z3.Z3_OP_EXTRACT):
        return t
    child = a.arg(0)
    if not z3.is_app_of(child, z3.Z3_OP_BADD):
        return t
    hi, lo = a.params()
    truncated = sum((z3.Extract(hi, 0, v) for v in child.children()), z3.BitVecVal(0, hi + 1))
    return Z(z3.Extract(hi, lo, truncated) == b0)


def compare(name, actual, expected):
    a, e = list(actual), list(expected)
    assert len(a) == len(e), (len(a), len(e))
    if collections.Counter(t.get_id() for t in a) == collections.Counter(t.get_id() for t in e):
        print(name, len(a), "exact")
        return
    if name.startswith("packed ") and name != "packed convolution":
        a = list(map(low_addition_flags, a))
        e = list(map(low_addition_flags, e))
    interner = Intern()
    t = interner.bag(a)
    u = interner.bag(e)
    print(name, len(a), "structural", sum((t & u).values()))
    if t != u:
        raise AssertionError((name, sum((t - u).values())))


def check(label, cond):
    # No time-limit result ever treated as a proof.
    solver = z3.SolverFor("QF_BV")
    solver.set(rlimit=5_000_000, timeout=10000)
    solver.add(z3.Not(cond))
    outcome = solver.check()
    assert outcome == z3.unsat, (label, outcome)
    print(label, "UNSAT")


def strip_neg(t):
    while z3.is_not(t) and z3.is_not(t.arg(0)):
        t = t.arg(0).arg(0)
    return t


def failed_bits(t):
    t = strip_neg(t)
    if z3.is_and(t):
        for x in t.children():
            yield from failed_bits(x)
    else:
        assert z3.is_not(t), t.decl()
        x = t.arg(0)
        if z3.is_or(x):
            yield from x.children()
        else:
            yield x


def bits(x, step, first):
    for i in range(first, 256, step):
        yield Z(z3.Extract(i, i, x) == 1)


def flags_ref(cd, word_range):
    for i in word_range:
        x = word(cd, i)
        for k in (x, z3.LShR(x, 16)):
            yield from bits(Z((k & L) + SALT), 32, 16)


def flags_cand(cd, word_range):
    for i in word_range:
        x = word(cd, i)
        for k in (x, Z(x + K)):
            yield from bits(k, 16, 15)


def ret_byte(o):
    assert len(o.ret) == 32
    assert all(S.byte_term(x) == 0 for x in o.ret[:-1])
    return S.byte_term(o.ret[-1])


def verify(name="falc"):
    if not __debug__ or z3.get_version_string() != "5.5.0":
        raise RuntimeError("Use ordinary Python and z3-solver 5.5.0.0")
    art = json.loads(Path(name + "-artifacts.json").read_text())
    assert art["target"] == TARGET and art["format"] == E.FORMAT
    target = E.load_target(TARGET)
    limits = E.target_limits(target["target"])
    ref = target["reference"]
    code = bytes.fromhex(art["bytecode"][2:])
    E.check_source(target["target"], art, code)
    E.check_codesize(target["target"], code, "candidate")
    assert (
        hashlib.sha256(ref).hexdigest()
        == "ee5bf43e8be8b0cb35d748a9b9d5fe4d48fdf477afb30b81e9d52209a3d945ef"
    )
    cd = S.Calldata()
    sh = S.Shared(cd)
    rp = S.execute(ref, sh, "reference", limits)
    cp = S.execute(code, sh, "candidate", limits)
    assert not sh.axioms()
    assert len(rp) == 6 and len(cp) == 3
    (r,) = [o for o in rp if o.ok]
    (c,) = [o for o in cp if o.ok]
    assert len(r.path) == 8 and len(c.path) == 2
    assert all(o.reason == "revert" for o in rp + cp if not o.ok)
    print("successful frame gas", r.gas, c.gas)
    sig = z3.Concat(*(cd.var(i) for i in range(4)))
    allowed = z3.And(z3.UGE(cd.size32, 3076), sig == 0x254DB0AF)
    check("reference ABI", z3.And(*r.path[:6]) == allowed)
    check("candidate ABI", c.path[0] == allowed)
    controls = [*range(32), *range(64, 96)]
    compare("ref a", failed_bits(r.path[6]), flags_ref(cd, range(32)))
    compare("ref h", failed_bits(r.path[7]), flags_ref(cd, range(64, 96)))
    compare("packed a,h", failed_bits(c.path[1]), flags_cand(cd, controls))
    rr = ret_byte(r)
    cc = ret_byte(c)
    rb = uniq(rr, lambda t: z3.is_app_of(t, z3.Z3_OP_BOR) and t.num_args() == 512)
    compare(
        "ref s2",
        rb.children(),
        [Z(z3.If(z3.UGE(lane(cd, i), Q), b(1), b(0))) for i in range(512, 1024)],
    )
    cb = uniq(cc, lambda t: z3.is_and(t) and t.num_args() == 16)
    compare("packed s2", failed_bits(cb), flags_cand(cd, range(32, 64)))
    rn = uniq(rr, lambda t: z3.is_app_of(t, z3.Z3_OP_BADD) and t.num_args() == 1024)
    cn = uniq(cc, lambda t: z3.is_app_of(t, z3.Z3_OP_BADD) and t.num_args() == 64)
    compare("scalar squares", rn.children(), rterms(cd))
    compare("packed convolution", cn.children(), cterms(cd))
    total = z3.BitVec("total", 256)
    flag = z3.Bool("all_s2_canonical")

    def byte(cond):
        return z3.If(cond, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))

    rret = z3.substitute(rr, (rn, total), (rb, z3.If(flag, b(0), b(1))))
    cret = z3.substitute(cc, (cn, total), (cb, flag))
    assert not any(
        z3.is_const(v) and str(v).startswith("cd_") for t in (rret, cret) for v in nodes(t)
    )
    check("reference final test", rret == byte(z3.And(flag, z3.ULE(total, LIMIT))))
    check("candidate final test", cret == byte(z3.And(flag, z3.UGE(total, COMP))))
    check(
        "bounded complement",
        z3.Implies(
            z3.ULE(total, 1024 * D * D), z3.ULE(total, LIMIT) == z3.UGE(1024 * D * D - total, COMP)
        ),
    )
    print("RUNTIME FORMULA LINKS PASS", hashlib.sha256(code).hexdigest())


if __name__ == "__main__":
    verify()
