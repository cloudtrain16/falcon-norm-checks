# Falcon-512 normalization on the EVM

This repository is an independent, reproducible arithmetic experiment for the [ETHFALCON normalization benchmark](https://github.com/MuncleUscles/pq-ratchets/tree/607a7b897dee5dbb68e403f2aaf37068cb14bc43/baselines/ethfalcon-normalize512-evm). It contains a complete 569-byte implementation, the matching Yul input and generator, a scalar oracle and a set of small checking obligations. The experiment is confined to the fixed-size norm kernel. It implements neither a signature verifier nor a deployment.

**Measured locally on the Prague EVM** in a single successful frame. The reference consumed 301,812 gas and the packed version consumed 19,149 gas. These figures exclude transaction costs and caller overhead. [Another public proposal](https://github.com/MuncleUscles/pq-ratchets/pull/538) reports 16,508. This experiment makes no record, reward or production correctness claim.

**No official equivalence verdict.** The unchanged local diagnostic was stopped by a local 2 GiB process-group memory guard after 97 seconds. Its process status is preserved in [expected/falc-guard.json](expected/falc-guard.json). This limit was chosen for the development machine. It is not a published protocol limit. The smaller checks below use the upstream symbolic executor with a separate argument for this particular implementation. None of the protocol files are altered. No generated output is a valid proof receipt.

## Reproduce

Run `python3 -B reproduce.py --files-only` for integrity only. A complete run needs a local [pnp.fun checkout](https://github.com/MuncleUscles/pnp.fun/tree/c89dc58ec4ad2fa0c98caab5246488c889689392) at commit `c89dc58ec4ad2fa0c98caab5246488c889689392` with the `ratchet` subtree available, Python 3.12.13, z3-solver 5.5.0.0, python-sat 1.9.dev25, solc 0.8.37+commit.f401782d and Foundry Anvil 1.7.1. Git and tar are required. No package is downloaded by the runner.

```sh
/path/to/venv/bin/python -B reproduce.py \
  --verifier /path/to/pnp.fun --anvil /path/to/anvil --solc /path/to/solc
```

The runner extracts the pinned arithmetic tools into temporary storage. It compiles the supplied Yul, regenerates the runtime, and tests locally with ephemeral code overrides against a loopback-only process with zero accounts and mining disabled. It sends no transaction, uses no wallet and connects to no public RPC. The last line should say that all six generated files matched byte for byte. The memory-limited stock experiment is intentionally excluded from this run.

Runtime SHA-256 `4bfd261f5e208e602521347ead56ad1fb79e8efbde5a81dee11c28814eb36d23`. The [Yul](expected/falc.yul) includes annotated assembly, with [plain assembly](expected/falc.asm) and a [complete generator](falcon_norm.py) for inspection.

## What was checked

1. **Compile and measure.** The pinned compiler reproduced the bytecode exactly. Both [sets of 10 public cases](expected/falc-bench.json) were checked twice against both the symbolic tool's concrete interpreter and revm, including behavior outside the valid corpus.
2. **Cross-check the arithmetic.** [The differential suite](falcon_test.py) compares independent integer arithmetic against the reference and candidate on 6,453 inputs. The result was 2,095 true, 2,915 false and 1,443 reverts. It exercises every polynomial position, extra bytes, short inputs, a value-bearing local call simulation and malformed field elements. The exact norms 34,034,725, 34,034,726 and 34,034,727 give true, true and false. [Full local counts and input digest](expected/falc-tests.json).
3. **Link to the runtimes.** [The expression checker](falcon_link.py) walks all six reference and three candidate outcomes emitted by the pinned symbolic engine. Each has one success path. It checks selector and length, identifies all 1,024 reference guard bits and all 2,048 candidate tests for the two revert-checked arrays, and checks s2 separately. It compares all 1,024 scalar squares and 64 packed convolution terms with their expected expressions, including multiplicity. It proves the residual return predicates with symbolic totals and flags after checking the exact terms. A mismatch or solver timeout fails the check.
4. **Justify the decomposition.** [The arithmetic check](falcon_math.py) checks whole-word range tests and bit permutations with QF_BV, proves individual lane bounds, tests adjacent lanes and enumerates every possible difference and second-polynomial value. It expands the middle coefficient over the integers and checks the carry bounds. These per-word arguments are applied with the same constants to all 32 input words.
5. **Negative controls.** [Six synthetic changes](falcon_negative.py) to length, slot, threshold shift, modulus, reversal width and inclusive bound are rejected at the expected obligation. A change to the ABI is intentionally tested separately from changes to the norm.

The trust assumptions are the pinned executor and compiler, Z3, and the correctness of the local Python reductions and their composition. This is a reviewable mathematical argument with machine-checked parts. It is independent of the protocol's final decision procedure and does not replace that decision. There has been no audit of this code.

## Why the packed product works

Let q = 12,289 and D = 6,144. A valid 16-bit lane gives a value Y between zero and 12,288. For a difference, start with W = h + q + D − a. For s2 use W = s2 + D. Subtract q when W is at least q and subtract another q when it is at least 2q, testing the original W in both cases. This leaves Y equal to D plus the centered representative. The largest initial value is 30,721. Adding 20,479 or 8,190 to obtain threshold flags cannot overflow a 16-bit lane.

A flagged a or h reverts. A flagged s2 returns false even if the arithmetic on that invalid input would have produced a small number. The range test checks the high bit of both x and x + 20,479 in each lane. A lane that can spill during the range test already has its original high bit set. Any spill on malformed data therefore leaves the corresponding array flagged.

Separate even and odd lanes into base 2³² digits. Multiply each eight-digit vector by its reversed complement using C = 12,288, and sum the two products. The seventh coefficient, counting from zero, is the sum of Y(C − Y) across 16 lanes. Every coefficient lies between zero and 16 × 12,288² = 2,415,919,104, below 2³². A 256-bit multiply discards only coefficients above the seventh. Each term is D² minus the centered square, so the final sum must be at least 1,024 × D² − 34,034,726 = 38,620,670,938.

## Context and attribution

The [upstream ZKNOX code](https://github.com/ZKNoxHQ/ETHFALCON/tree/5d60fa17f98fc1ca5f1791d9145c5d81a18b6152) defines the benchmark semantics. The Yul retains its MIT notice. This is an independently generated implementation in a previously explored family. Related work includes [klopp78 on packed centering](https://github.com/MuncleUscles/pq-ratchets/pull/192), [M1kuW1ll on the complemented product](https://github.com/MuncleUscles/pq-ratchets/pull/207), [the shared proof discussion](https://github.com/MuncleUscles/pnp.fun/issues/280) and [acastellana's proposed factoring routine](https://github.com/MuncleUscles/pnp.fun/pull/282). The upstream reference, proposed verifier changes, Python environment and tool binaries are not bundled here.

## Optional comparison with pnp.fun PR 282

A separate run can test the proposed successful-return lemma against the exact runtime and four arithmetic controls. Supply `--review282 /path/to/extra` in addition to the complete command above. The extra directory must contain the reviewed [norm_factoring.py](https://github.com/MuncleUscles/pnp.fun/blob/8bce5cdf2f247f18e2d9f865c4b7891012a5203d/ratchet/norm_factoring.py) and [range_factoring.py](https://github.com/MuncleUscles/pnp.fun/blob/8bce5cdf2f247f18e2d9f865c4b7891012a5203d/ratchet/range_factoring.py) at head `8bce5cd`. The comparison checks the Git blob IDs before importing either file in a separate process.

The routine returned true on the original. It returned false on the four control changes to the first shift, modulus, reversal width and inclusive limit. The routine applies only to the successful return pair. It does not settle the ABI, reverting paths, or acceptance by the hosted checker. The ordinary six control tests use the separate formula checks and never call this unmerged routine.
