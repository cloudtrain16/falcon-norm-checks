# SPDX-License-Identifier: MIT
"""Fixed size SWAR arithmetic for the public ETHFALCON normalization benchmark.
Only operates on packed synthetic public polynomials. No signing/keys or deployment.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.resolve() / "verifier"))
from ratchet import evm_asm as A
from ratchet import evm_gas as G
from ratchet import evm_miter as E
from ratchet import symbolic_evm as S

TARGET = "ethfalcon-normalize512-evm"
Q = 12289
D = 6144
LIMIT = 34034726
WORD = (1 << 256) - 1
EXPECTED = 1024 * D * D - LIMIT


def rep(x, bits=16):
    assert x < (1 << bits) and 256 % bits == 0
    return x * (WORD // ((1 << bits) - 1))


CONST = {
    "biasD": rep(18433),
    "biasS": rep(D),
    "t2": rep(8190),
    "v": rep(20479),
    "high": rep(0x8000),
    "twoD": rep(2 * D),
    "m32": rep((1 << 32) - 1, 64),
    "m64": rep((1 << 64) - 1, 128),
    "even": rep(65535, 32),
}
NOTICE = """// SPDX-License-Identifier: MIT
// Reference semantics from ETHFALCON @ 5d60fa17f98fc1ca5f1791d9145c5d81a18b6152.
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Fixed-size packed polynomial norm, q=12289, D=6144, limit=34034726.
// Runtime consumes every lane of all 96 words. The range flags are checked
// at the end in revert (a,h), then reject (s2) priority order.
// A valid lane gives Y=D+center(h-a) or D+center(s2) in [0,12288].
// Multiply even and odd base-2^32 digits by their reversed complements.
// Coefficient 7 equals sum(Y*(12288-Y)), hence 16*D^2 minus the norm.
// No carry to this coefficient: 16*12288^2 < 2^32. The 256-bit product
// keeps all coefficients up to and including 7. Nothing depends on the
// higher discarded coefficients. Check the sum of all 64 dot products.
// Assembly comments show minimal numeric pushes and PUSH2 label references.
"""


class Builder:
    def __init__(self):
        self.lines = []
        self.code = []
        self.stack = []
        self.fallback = []

    def note(self, text):
        self.lines.append("; " + text)

    def line(self, *items):
        tokens = []
        for item in items:
            if isinstance(item, int):
                assert 0 <= item <= WORD
                token = hex(item)
                self.stack.append(None)
            elif item in self.stack and item is not None:
                depth = len(self.stack) - self.stack.index(item)
                if depth <= 16:
                    token = "DUP%d" % depth
                else:
                    token = hex(CONST[item])
                    self.fallback.append((item, depth))
                self.stack.append(None)
            elif item.startswith("DUP"):
                depth = int(item[3:])
                assert 1 <= depth <= min(16, len(self.stack))
                token = item
                self.stack.append(None)
            elif item.startswith("SWAP"):
                depth = int(item[4:])
                assert 1 <= depth <= 16 and len(self.stack) > depth
                i = -1 - depth
                self.stack[-1], self.stack[i] = self.stack[i], self.stack[-1]
                token = item
            elif item.startswith("@") or item in ("CALLDATASIZE", "CALLVALUE"):
                token = item
                self.stack.append(None)
            elif item in ("CALLDATALOAD", "ISZERO", "NOT"):
                assert self.stack[-1] is None
                token = item
            elif item in ("ADD", "MUL", "GT", "LT", "XOR", "OR", "AND", "SUB", "SHL", "SHR", "EQ"):
                assert self.stack[-2:] == [None, None], (item, self.stack)
                self.stack.pop()
                token = item
            elif item in ("MSTORE", "RETURN", "REVERT", "JUMPI"):
                assert self.stack[-2:] == [None, None]
                del self.stack[-2:]
                token = item
            elif item == "POP":
                self.stack.pop()
                token = item
            else:
                assert item == "JUMPDEST" or item.endswith(":"), item
                token = item
            tokens.append(token)
        self.lines.append(" ".join(tokens))
        self.code.extend(tokens)

    def define(self, k, val):
        self.line(val)
        self.stack[-1] = k

    def merge(self, k, op):
        # Replace accumulator with op(old, top) without disturbing other slots.
        assert op in ("OR", "ADD")
        self.line(k, op)
        dist = len(self.stack) - self.stack.index(k) - 1
        self.line("SWAP%d" % dist, "POP")
        self.stack[-dist] = k

    def flag(self, k):
        self.line("DUP1", "DUP1", "v", "ADD", "OR")
        self.merge(k, "OR")

    def shift_mod(self, delta):
        out = self.line
        # The input is W. Select one q at q and another q at 2q, no scalar comparison.
        out("DUP1", "v", "ADD", "high", "AND", 15, "SHR")
        if delta:
            out("DUP2", "t2", "ADD", "high", "AND", 15, "SHR", "ADD")
        out(Q, "MUL", "SWAP1", "SUB")

    def reduce16(self):
        out = self.line
        out("DUP1", "twoD", "SUB")
        for width in (32, 64):
            mask = "m%d" % width
            out("DUP1", width, "SHR", mask, "AND", "SWAP1", mask, "AND", width, "SHL", "OR")
        out("DUP1", 128, "SHR", "SWAP1", 128, "SHL", "OR")
        out("DUP1", "even", "AND", "DUP3", "even", "AND", "MUL")
        out(
            "SWAP2",
            16,
            "SHR",
            "even",
            "AND",
            "SWAP1",
            16,
            "SHR",
            "even",
            "AND",
            "MUL",
            "ADD",
            224,
            "SHR",
        )
        self.merge("acc", "ADD")

    def build(self):
        out = self.line
        self.note("Pure nonpayable ABI, at least 3076 bytes, extra trailing data allowed.")
        out(
            3076,
            "CALLDATASIZE",
            "LT",
            0,
            "CALLDATALOAD",
            224,
            "SHR",
            0x254DB0AF,
            "XOR",
            "OR",
            "CALLVALUE",
            "OR",
            "@fail",
            "JUMPI",
        )
        for k, v in CONST.items():
            self.note(k)
            self.define(k, v)
        for k, v in [("bad", 0), ("badS", 0), ("acc", 0), ("p", 4)]:
            self.define(k, v)
        loop = self.stack[:]
        self.note("Persistent stack, bottom first: " + ",".join(loop))
        out("loop:", "JUMPDEST")
        self.note("a,h flags and W=18433+h-a, range 6145..30721")
        out("p", "CALLDATALOAD")
        self.flag("bad")
        out("p", 2048, "ADD", "CALLDATALOAD")
        self.flag("bad")
        out("biasD", "ADD", "SUB")
        self.shift_mod(True)
        self.note("Add complement convolution at coefficient 7")
        self.reduce16()
        assert self.stack == loop
        self.note("s2 flag and W=6144+s2, range 6144..18432")
        out("p", 1024, "ADD", "CALLDATALOAD")
        self.flag("badS")
        out("biasS", "ADD")
        self.shift_mod(False)
        self.reduce16()
        assert self.stack == loop
        self.stack[-1] = None
        out(32, "ADD", "DUP1", 1028, "XOR", "@loop", "JUMPI")
        self.stack[-1] = "p"
        assert self.stack == loop
        self.note("Invalid a or h reverts. Invalid s2 returns false. Inclusive norm bound.")
        out("bad", "high", "AND", "@fail", "JUMPI")
        out(EXPECTED - 1, "acc", "GT", "badS", "high", "AND", "ISZERO", "AND")
        out(0, "MSTORE", 32, 0, "RETURN")
        out("fail:", "JUMPDEST", 0, 0, "REVERT")
        return A.assemble(" ".join(self.code))


def artifact(builder):
    code = builder.build()
    asm = "\n".join(builder.lines)
    header = NOTICE + "\n".join("// " + l for l in builder.lines) + "\n"
    body = 'object "PackedFalconNorm" { code {\n    verbatim_0i_0o(hex"' + code.hex() + '")\n} }\n'
    compiler = dict(language="Yul", optimize=False, optimize_runs=200, via_ir=False)
    return (
        dict(
            format=E.FORMAT,
            target=TARGET,
            bytecode="0x" + code.hex(),
            source=header + body,
            compiler=compiler,
        ),
        code,
        asm,
    )


def emit(b, base):
    record, code, asm = artifact(b)
    print("bytes", len(code), "sha256", hashlib.sha256(code).hexdigest(), "fallback", b.fallback)
    loaded = E.load_target(TARGET)
    target = loaded["target"]
    print("corpus", len(loaded["valid"]), len(loaded["behavior"]))
    E.check_codesize(target, code, "candidate")
    src = E.check_source(target, record, code)
    print("compiled", src["solc"])
    Path(base + "-artifacts.json").write_text(json.dumps(record, indent=2) + "\n")
    Path(base + "-config.json").write_text(json.dumps(E.ratchet_config(TARGET), indent=2) + "\n")
    Path(base + ".asm").write_text(asm + "\n")
    Path(base + ".yul").write_text(record["source"])
    for valid, cd in [(True, x) for x in loaded["valid"]] + [
        (False, x) for x in loaded["behavior"]
    ]:
        a = S.run_concrete(code, cd, E.target_limits(target))
        b = S.run_concrete(loaded["reference"], cd, E.target_limits(target))
        assert a[0] == b[0] and (not a[0] or a[1] == b[1]), (valid, cd[:6], len(cd), a, b)
    print("model corpus passed")
    with G.Anvil(binary=G.binary_path()) as anvil:
        ref, cand = E.measure_gas(loaded, code, anvil)
    data = {
        "target": TARGET,
        "revm_tool": anvil.version,
        "bytecode_bytes": len(code),
        "sha256": hashlib.sha256(code).hexdigest(),
        "source": src,
        "reference_gas": ref,
        "candidate_gas": cand,
        "valid": len(loaded["valid"]),
        "behavior": len(loaded["behavior"]),
        "runs": 2,
        "scope": "local concrete revm and model only",
    }
    print("gas", ref, cand)
    Path(base + "-bench.json").write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    emit(Builder(), "falc")
