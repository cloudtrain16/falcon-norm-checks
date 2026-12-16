# SPDX-License-Identifier: MIT
"""Negative controls. Validate that the independent acceptance checks reject
each of six isolated, synthetic arithmetic and shape changes for the packed code.
No external use, no changes to either checkout, no changes to any verifier.
"""

import json
import tempfile
from pathlib import Path

from falcon_link import verify
from falcon_norm import A

cases = [
    ("input length", "0xc04 CALLDATASIZE", "0xc05 CALLDATASIZE", "candidate ABI"),
    ("s2 slot", "DUP1 0x400 ADD CALLDATALOAD", "DUP1 0x420 ADD CALLDATALOAD", "packed s2"),
    ("first threshold shift", "DUP11 AND 0xf SHR", "DUP11 AND 0xe SHR", "packed convolution"),
    ("q", "0x3001 MUL SWAP1 SUB", "0x3002 MUL SWAP1 SUB", "packed convolution"),
    ("reverse width", "0x40 SHL OR", "0x41 SHL OR", "packed convolution"),
    ("inclusive limit", "0x8fdf8abd9 DUP3 GT", "0x8fdf8abda DUP3 GT", "candidate final test"),
]


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    raw = Path("falc.asm").read_text()
    original = json.loads(Path("falc-artifacts.json").read_text())
    seen = []
    with tempfile.TemporaryDirectory() as work:
        for i, (tag, old, new, expected) in enumerate(cases):
            assert old in raw, tag
            mod = raw.replace(old, new, 1)
            code = A.assemble(" ".join(t for t in mod.splitlines() if not t.startswith(";")))
            expected_code = original["bytecode"][2:]
            assert code.hex() != expected_code
            assert len(code) * 2 == len(expected_code)
            art = dict(
                original,
                bytecode="0x" + code.hex(),
                source=original["source"].replace(expected_code, code.hex()).replace(old, new, 1),
            )
            pre = str(Path(work) / "case")
            Path(pre + "-artifacts.json").write_text(json.dumps(art))
            try:
                verify(pre)
            except AssertionError as mismatch:
                assert expected in str(mismatch), (tag, expected, str(mismatch))
                print("REJECTED", tag, expected)
                seen.append(tag)
            else:
                raise AssertionError(("accepted mutation", tag))
    assert len(seen) == 6
    print("all six negative controls rejected")


if __name__ == "__main__":
    main()
