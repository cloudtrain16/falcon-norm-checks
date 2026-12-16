"""Research-only comparison against proposed proof routine #282 for arithmetic examples.
The official checker is unchanged. No ledger or upstream PR submission."""

import json
import tempfile
from pathlib import Path

from falcon_negative import A, cases
from falcon_review import main as examine


def main():
    raw = Path("falc.asm").read_text()
    original = json.loads(Path("falc-artifacts.json").read_text())
    assert examine() is True
    statuses = []
    with tempfile.TemporaryDirectory() as work:
        for i, (tag, old, new, expected) in enumerate(cases[2:]):
            assert old in raw, tag
            mod = raw.replace(old, new, 1)
            code = A.assemble(" ".join(t for t in mod.splitlines() if not t.startswith(";")))
            expected_code = original["bytecode"][2:]
            assert code.hex() != expected_code and len(code) * 2 == len(expected_code)
            art = dict(
                original,
                bytecode="0x" + code.hex(),
                source=original["source"].replace(expected_code, code.hex()).replace(old, new, 1),
            )
            pre = str(Path(work) / "case")
            Path(pre + "-artifacts.json").write_text(json.dumps(art))
            ans = examine(pre)
            print(tag, ans)
            statuses.append(ans)
    assert statuses == [False] * 4
    print("original true, four arithmetic return controls declined. No full checker verdict.")


if __name__ == "__main__":
    main()
