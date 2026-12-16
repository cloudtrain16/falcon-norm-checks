# SPDX-License-Identifier: MIT
"""Rebuild in a disposable directory. No deployment, user key or public network."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REV = "c89dc58ec4ad2fa0c98caab5246488c889689392"
DIGEST = "4bfd261f5e208e602521347ead56ad1fb79e8efbde5a81dee11c28814eb36d23"


def check_files():
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        assert not Path(name).is_absolute() and ".." not in Path(name).parts
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--verifier", type=Path, help="local matching pnp.fun checkout")
    args.add_argument("--solc", type=Path)
    args.add_argument("--anvil", type=Path)
    args.add_argument("--files-only", action="store_true")
    args.add_argument(
        "--review282",
        type=Path,
        help="directory with the two reviewed, unmerged helper modules for comparison",
    )
    x = args.parse_args()
    check_files()
    print("Package checksums verified.", flush=True)
    if x.files_only:
        return
    if not all([x.verifier, x.solc, x.anvil]):
        args.error("Supply --verifier, --solc and --anvil for a run")
    if sys.version_info[:2] != (3, 12):
        args.error("Use a Python 3.12 virtual environment")
    src = x.verifier.resolve(strict=True)
    solc = x.solc.resolve(strict=True)
    anvil = x.anvil.resolve(strict=True)
    git = shutil.which("git")
    tar = shutil.which("tar")
    if not (git and tar):
        args.error("git and tar required")
    with tempfile.TemporaryDirectory() as tmp:
        cwd = Path(tmp)
        local = cwd / "verifier"
        local.mkdir()
        env = dict(
            PATH=os.defpath,
            HOME=tmp,
            TMPDIR=tmp,
            PYTHONNOUSERSITE="1",
            PYTHONDONTWRITEBYTECODE="1",
            RATCHET_SOLC=str(solc),
            RATCHET_ANVIL=str(anvil),
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0",
            GIT_NO_LAZY_FETCH="1",
        )

        def snap(*args):
            return subprocess.check_output([git, *args], cwd=src, env=env)

        assert snap("rev-parse", "HEAD").decode().strip() == REV
        subprocess.run(
            [tar, "-xf", "-"],
            input=snap("archive", "--prefix=ratchet/", REV + ":ratchet"),
            cwd=local,
            env=env,
            check=True,
        )
        for f in ROOT.glob("falcon_*.py"):
            shutil.copyfile(f, cwd / f.name)
        checks = ["norm", "test", "math", "link", "negative"]
        if x.review282:
            (cwd / "review282").mkdir()
            for f in ("norm_factoring.py", "range_factoring.py"):
                shutil.copyfile(x.review282 / f, cwd / "review282" / f)
            checks.append("extensions")
        for name in checks:
            print("Checking", name, flush=True)
            subprocess.run(
                [sys.executable, "-B", "-u", "falcon_" + name + ".py"],
                cwd=cwd,
                env=env,
                check=True,
                timeout=420,
            )
        for ext in (
            ".asm",
            ".yul",
            "-artifacts.json",
            "-config.json",
            "-tests.json",
            "-bench.json",
        ):
            name = "falc" + ext
            assert (cwd / name).read_bytes() == (ROOT / "expected" / name).read_bytes(), name
        candidate = json.loads((cwd / "falc-artifacts.json").read_text())
        data = bytes.fromhex(candidate["bytecode"][2:])
        assert len(data) == 569 and hashlib.sha256(data).hexdigest() == DIGEST
        print("PASS. Rebuilt all six outputs byte for byte. Local evidence only.")


if __name__ == "__main__":
    main()
