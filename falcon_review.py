"""Research compatibility only. Exercise the unmerged #282 lemma against a local expression pair.
The registry and production toolchain are not edited. This does not produce a ratchet verdict.
"""

import hashlib
import json
import sys
import time
from pathlib import Path

import ratchet
from falcon_norm import TARGET, E, S


def main(name="falc"):
    extra = Path("review282").resolve(strict=True)
    for filename, digest in [
        ("norm_factoring.py", "08a418ddbd0059ed0ebf21c74d7ddddfba6fba42"),
        ("range_factoring.py", "106c4738af81c60b5daf6df10ee2e38dab465f93"),
    ]:
        body = (extra / filename).read_bytes()
        assert (
            hashlib.sha1(b"blob " + str(len(body)).encode() + b"\x00" + body).hexdigest() == digest
        )
    if str(extra) not in ratchet.__path__:
        ratchet.__path__.append(str(extra))
    from ratchet import norm_factoring, range_factoring

    for m in (norm_factoring, range_factoring):
        assert Path(m.__file__).resolve().parent == extra
    from ratchet.norm_factoring import NormProof

    src = E.load_target(TARGET)
    record = json.loads(Path(name + "-artifacts.json").read_text())
    code = bytes.fromhex(record["bytecode"][2:])
    E.check_source(src["target"], record, code)
    l = E.target_limits(src["target"])
    shared = S.Shared(S.Calldata())
    a = S.execute(src["reference"], shared, "reference", l)
    b = S.execute(code, shared, "candidate", l)
    (r,) = [o for o in a if o.ok]
    (c,) = [o for o in b if o.ok]
    assert not shared.sym_hashes and not shared.axioms()
    print("Runtime sha", hashlib.sha256(code).hexdigest(), r.gas, c.gas)
    now = time.monotonic()
    evidence = NormProof(r, c)
    result = evidence.prove()
    print("Unmerged #282 return-pair only", result, round(time.monotonic() - now, 3))
    return result


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "falc")
