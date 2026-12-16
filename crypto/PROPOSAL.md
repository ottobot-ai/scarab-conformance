<!-- SPDX-License-Identifier: Apache-2.0 -->
# Proposal: an implementation-independent crypto conformance dataset for Cardano nodes

**Status: draft for discussion.** Prepared in Scarab's reports repository, to be contributed to a coordinated
conformance repository once the group agrees its shape. Nothing here is final: the format, the families and the
oracle rules are all open to change.

## 1. Why a crypto dataset

1. **A crypto verdict that differs is a fork.** If one node accepts a header, a witness or a VRF proof that
   another refuses, the two follow different chains. Normal sync never shows this, because valid chains contain
   almost no edge inputs; an adversary chooses them on purpose.
2. **"Ed25519" is not one function.** RFC 8032 leaves verifiers free to accept or refuse non-canonical encodings
   and to use either verification equation. Libraries chose differently (see the speccheck results), and Cardano
   itself uses **two** Ed25519 profiles: ed25519-donna for Byron data and strict libsodium from Shelley on. On
   the same bytes they give different verdicts, seeded here for S + L.
3. **Some of Cardano's crypto exists nowhere else.** The draft-03 VRF of the IntersectMBO libsodium fork, Sum KES
   and the E34 fixed-point leader check have no standard library. Each new implementation either ports them or
   links the reference's C code, and a port has to match it bit for bit, including properties of the reference
   that an RFC would not suggest. (Example, seeded: the release accepts a KES signature from the last leaf at any
   period from 63 up, because the leaf's period check is an `assert` that optimised builds drop.)
4. **The group's catalogue lists no implementation-independent corpus for cryptography.** Its scope table places
   VRF, KES, Ed25519, the operational certificate and the leader threshold at the *dataset* level (inputs →
   verdict and output bytes, no cluster). This proposal fills that row.

## 2. Principles

1. **Expected values come from the reference, never from a participant.** Each case names its *oracle*
   ([`dataset/oracles.json`](dataset/oracles.json)), and every oracle has a *tier*: release-native,
   release-package, source-construction or reference-harness. A case whose only source is an alternative
   implementation's answer is not admitted, however good the implementation.
2. **Keyed by release.** A case lists the reference releases its expectation is confirmed for. The native
   libraries of 11.1.3 and 11.2.4 are the same, but the Haskell crypto packages are not
   ([SURFACE.md § 0](SURFACE.md#what-the-releases-link)), so a family is claimed for a release only once observed
   there.
3. **Keyed by context.** The profile is part of the case (`context.profile`, `context.protocol`). The same bytes
   under Byron and under Shelley are two cases with two answers.
4. **Reachability is stated, not used as an excuse.** Each case says how an input can arrive:
   - `chain`: from a block, a header or a transaction;
   - `decoder`: refused by the CBOR decoder before the primitive;
   - `api`: only through a direct call, because the reference's own checks keep it off the chain;
   - `prover`: on the producing side.

   Every case is scored. Reachability tells a reader how severe a failure is, and lets the group decide later
   whether `api` cases weigh less.
5. **Every case has a reason.** A case belongs to a class in [SURFACE.md](SURFACE.md), and the class says what goes
   wrong without it. Volume alone is not a goal: one case per behaviour, plus mutations only where each one
   exercises a different check.
6. **Public data only.** No secret key appears, except published test seeds (RFC 8032, the IETF VRF draft,
   cardano-base's test vectors) and throwaway sandbox keys, each named as such.
7. **Language-neutral format.** JSON Lines, hex for bytes, decimal strings for integers that may exceed 64 bits.
   No CBOR is needed to read a case: the CBOR boundary belongs to the CBOR dataset.

## 3. The case format

One JSON object per line in `dataset/<family>/cases.jsonl` ([schema](schema/case.schema.json)):

```json
{"id": "ed25519-strict/speccheck-3", "family": "ed25519-strict", "operation": "ed25519.verify",
 "context": {"profile": "shelley-strict"},
 "input": {"public_key": "…", "signature": "…", "message": "…"},
 "expected": {"outcome": "accept"},
 "tags": ["speccheck", "speccheck-3"], "reachability": "chain",
 "oracle": "libsodium-vrf-1.0.18-release", "releases": ["11.1.3", "11.2.4"],
 "source": "scarab:fixtures/witness (published-adversarial-target-observation)"}
```

`expected.outcome` is one of:

| Outcome | Meaning | Which layer of the reference yields it |
|---|---|---|
| `accept` | The input is valid, and the expected output fields (`output`, `alpha`, `signable`, `leader`, …) are what the reference computes | the primitive or derivation |
| `reject` | The input is well-formed and refused | the primitive (the native call returned failure) |
| `malformed` | The input has the wrong shape (a length) and never reaches the primitive | the Haskell deserialiser, or on chain the CBOR decoder |

`expected.reason` (for example `output-mismatch` vs `proof-rejected`) and `expected.diagnostics` (for example the
leader check's intermediate fixed-point values) are informational and never scored. Implementations differ
legitimately in how they report, and the reference's error text is not part of the protocol.

## 4. Oracles and how a case is produced

[`scripts/import_scarab.py`](scripts/import_scarab.py) builds the seed from the reference observations held by a
Scarab commit (read with `git show COMMIT:path`, so a working tree cannot leak in). It then **re-runs every row
that libsodium decides through the release's own libsodium** (`libsodium-vrf-1.0.18`, the same build in the
11.1.3 and 11.2.4 images, checked by SHA-256) and refuses to write anything on a single disagreement. The current
seed made 4,457 such calls and all agreed. This upgrades Scarab's original evidence, which came from a source
build of the fork, to the library the releases ship.

The other oracles are weaker, and the dataset says so (`oracles.json`, `limits`):

- the KES boundary captures come from cardano-crypto-class 2.6.0.0 in a reference image, with sources
  blob-identical to 11.1.3's;
- the leader-check harness calls the ledger's `splitLn` and `taylorExpCmp` but repeats `checkLeaderNatValue`'s
  body;
- the Praos derivations are constructions read from pinned source and computed with the release's Blake2b.

Each one has an upgrade path in § 8. Model-derived data that Scarab also holds (17,332 KES mutations whose
verdicts came from a source model, not the reference) is **not imported** until re-observed on the reference. Nine VRF rows that pass a C null pointer as an argument are
left out: they test the native ABI, and no chain input or language-neutral encoding can carry a null pointer.

## 5. Implementations with several evaluators

An implementation may hold more than one evaluator for the same primitive. Scarab, for example, is gaining Scalus
as a second Plutus VM, which brings its own native crypto: libsodium, libsecp256k1 and blst through
scalus-crypto-jni, next to Scarab's JVM Ed25519, Bouncy Castle secp256k1 and blst through jblst. The dataset and
its reports treat this as a first-class case:

- Each evaluator answers in its own file: `--actual NAME=FILE` to [`scripts/verify.py`](scripts/verify.py).
- The implementation **declares the evaluator its production path uses** for each family: `--route
  FAMILY=EVALUATOR`. Only that evaluator is scored for the family, so a node cannot take the best of several.
- Every other evaluator is scored too, and reported beside the routed one.
- **Internal divergence** is listed: every case on which two evaluators of the same implementation answer
  differently. If an operator can switch evaluators by configuration, two nodes of the same implementation can
  disagree with each other, which is a fork risk of its own. Internal divergence on any `chain` case should
  block offering the switch for block validation.

A sketch of how the report records this ([schema](schema/report.schema.json)). `plutus-ed25519` stands for a
planned family of builtin cases:

```json
{"scenario": "crypto", "release": "11.2.4",
 "evaluators": ["scarab", "scalus"],
 "routes": {"ed25519-strict": "scarab", "plutus-ed25519": "scalus"},
 "summary": {"ed25519-strict": {"scored_evaluator": "scarab", "met": 2219, "cases": 2219,
             "by_evaluator": {"scarab": {"met": 2219, "total": 2219}, "scalus": {"met": 2219, "total": 2219}},
             "internal_divergence": []}},
 "results": {"scarab": {"ed25519-strict/speccheck-3": true}, "scalus": {}}}
```

The two evaluators currently differ in surface: Scalus's crypto serves only the Plutus builtins, while consensus
crypto (VRF, KES, the operational certificate) and ledger witnesses stay on one implementation. A family
therefore has a second evaluator only where one exists. The Plutus builtin families (SURFACE.md § 4) are the
first place both answer.

## 6. What a pass establishes

- **Agreement on the recorded cases, for the named release.** It does not show agreement on other inputs, other
  releases or other builds.
- **Nothing about the wiring.** An implementation can pass the primitive cases and still verify the wrong bytes
  in a block. The header and ledger datasets test that.
- **Nothing about secrecy or timing** (SURFACE.md § 8).
- **Self-reported.** As with every dataset of the group, the verifier compares answers, not binaries. An
  independent re-run on a declared build is a separate question, and one the group has open.

## 7. The seed

| Family | Cases | Outcomes | Oracle tier | Releases |
|---|--:|---|---|---|
| `ed25519-strict` | 2,219 | 1,121 accept, 1,086 reject, 12 malformed | release-native | 11.1.3, 11.2.4 |
| `ed25519-byron` | 2,788 | 2,337 accept, 439 reject, 12 malformed | release-package | 11.1.3 |
| `vrf-draft03-verify` | 2,039 | 3 accept, 2,018 reject, 18 malformed | release-native | 11.1.3, 11.2.4 |
| `vrf-draft03-proof-to-output` | 105 | 63 accept, 42 reject | release-native | 11.1.3, 11.2.4 |
| `vrf-draft03-prove` | 7 | 7 accept | release-native | 11.1.3, 11.2.4 |
| `praos-vrf-input` | 15 | 15 accept | source-construction | 11.1.3, 11.2.4 |
| `praos-vrf-certificate` | 18 | 4 accept, 14 reject | release-native | 11.1.3, 11.2.4 |
| `praos-vrf-derived` | 7 | 7 accept | source-construction | 11.1.3, 11.2.4 |
| `opcert-signature` | 28 | 4 accept, 24 reject | release-native | 11.1.3, 11.2.4 |
| `kes-sum6-verify` | 9 | 6 accept, 3 reject | release-package | 11.1.3 |
| `kes-sum6-keygen` | 6 | 6 accept | release-package | 11.1.3 |
| `leader-threshold` | 490 | 490 computed (leader true or false) | reference-harness | 11.1.3 |
| **Total** | **7,731** | | | |

[`dataset/manifest.json`](dataset/manifest.json) holds the counts, each file's SHA-256 and the Scarab commit the
seed was imported from.

## 8. Roadmap

In order, with the reason for each place:

1. **Plutus crypto builtins at the primitive level** (SURFACE.md § 4): Ed25519, ECDSA and Schnorr over
   secp256k1, the hashes, BLS12-381. The surface is open to script authors, it is where a second evaluator
   exists, and its error profile (error vs `False`) is subtle. To be coordinated with the Plutus datasets so
   that the same case is not owned twice.
2. **A Haskell oracle harness** calling the released packages directly, built per release (11.1.3, 11.2.x and
   the Leios testnet build). It would replace the leader-check harness's repeated body, re-observe Byron and KES
   for 11.2, re-observe Scarab's 17,332 model-derived KES mutations, and produce the KES level boundaries.
3. **TPraos** (Shelley to Alonzo): the seeds and the 2^512 leader range. Any node that syncs from genesis needs it.
4. **Byron signed bytes**: signing tags with protocol magic, delegation certificates, redeem witnesses, extended
   keys; the Byron genesis hash.
5. **Bootstrap witness address roots**, and script-hash and genesis-hash known answers.
6. **The nonce combinator and batch-verification pairs**.
7. **Dijkstra and Leios** at their pinned builds, once the hard-fork release is cut.

## 9. Open questions for the group

1. **Release targeting.** Which releases should expectations be confirmed for: every release in use on mainnet,
   or the latest only? This dataset keys every case by release; the CBOR dataset has had the same question.
2. **How much should `api`-reachable cases weigh?** For example, a node that bounds the VRF alpha far above the
   32 bytes the chain uses differs from the reference only on inputs the chain cannot carry.
3. **Bug-compatibility.** Where the reference's behaviour comes from a build property (the KES `assert`), should
   the dataset require the release's behaviour, or mark the case `unspecified` and raise the question upstream?
   This draft requires the release's behaviour, the only observable reference.
4. **Ownership across datasets.** Primitive-level Plutus builtin cases here, and program-level ones in the Plutus
   datasets? Hash-over-encoding questions (the script data hash, the language views) in the ledger dataset?
5. **Multiple evaluators.** Should the shared site score the routed evaluator only, as proposed, and show
   internal divergence as a separate column?
6. **Licence of the coordinated repository**, so that derived data carrying Apache-2.0 and ISC notices can move
   there.
