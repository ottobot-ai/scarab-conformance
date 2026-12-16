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
4. **No implementation-independent corpus exists for it yet.** The public catalogue of conformance areas lists
   none for cryptography. These checks need no running network: each is a function from bytes to a verdict and
   output bytes, which a dataset captures completely.

## 2. Principles

1. **Expected values come from the reference, never from a participant.** Each case names its *oracle*
   ([`dataset/oracles.json`](dataset/oracles.json)), and every oracle has a *tier*: release-native,
   release-package, source-construction or reference-harness. A case whose only source is an alternative
   implementation's answer is not admitted, however good the implementation.
2. **Keyed by release, observed apart from inferred.** A case lists the releases whose own code produced its
   expected value (`releases`), and separately the releases it is only argued for (`inferred_releases`), with the
   argument in `oracles.json`: identical sources, or identical compiled code. The two releases link different
   Haskell crypto packages ([SURFACE.md § 0](SURFACE.md#what-the-releases-link)), and even their native libsodium
   is a separate compilation from the one this seed was checked on. Scoring takes observed cases by default.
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
 "oracle": "libsodium-vrf-1.0.18-image-11.1.3", "releases": ["11.1.3"], "inferred_releases": ["11.2.4"],
 "source": "scarab:fixtures/witness (published-adversarial-target-observation)"}
```

`expected.outcome` is one of:

| Outcome | Meaning | Which layer of the reference yields it |
|---|---|---|
| `accept` | The input is valid, and the expected output fields (`output`, `alpha`, `signable`, `leader`, …) are what the reference computes. Outputs are scored only on accepted cases | the primitive or derivation |
| `reject` | The input is well-formed and refused | the primitive (the native call returned failure) |
| `malformed` | The input has the wrong shape (a length) and never reaches the primitive | the Haskell deserialiser, or on chain the CBOR decoder |

`expected.reason` (for example `output-mismatch` vs `proof-rejected`) and `expected.diagnostics` (for example the
leader check's intermediate fixed-point values) are informational and never scored. Implementations differ
legitimately in how they report, and the reference's error text is not part of the protocol.

## 4. Oracles and how a case is produced

[`scripts/import_scarab.py`](scripts/import_scarab.py) builds the seed from the reference observations held by a
Scarab commit (read with `git show COMMIT:path`, so a working tree cannot leak in). It then **re-runs every row
that libsodium decides through the libsodium that the official cardano-node 11.1.3 container image's node loads**
(checked by SHA-256), and refuses to write anything on a single disagreement. The current seed made 4,457 such
calls, and all agreed. Scarab's original evidence came from a source build of the fork, so each of these rows has
now been observed on two builds.

The release archives link libsodium statically. The 11.1.3 and 11.2.4 archive binaries carry the same compiled
libsodium (138 of 139 functions identical after masking addresses). That build is compiled separately from the
container image's library (79 of 109 functions identical; the others differ in inlining). So these rows are
*observed* for 11.1.3, through its official image, and *inferred* for 11.2.4. Calling the functions statically
linked into the archive binaries themselves would close that gap; it is in the roadmap.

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

An implementation may hold more than one evaluator for the same primitive: its own code next to a native
library, or a second Plutus VM that brings its own crypto backends. The dataset and its reports support this as a
feature. Scarab is the first user: beside its own Plutus evaluator it is re-adding
[Scalus](https://github.com/scalus3/scalus) as a second, selectable one, and Scalus brings its own native crypto
backends (libsodium, libsecp256k1, blst) for the Plutus builtins.

**The comparison is three-way, with the reference as the baseline.** The Haskell reference's expected values are
the baseline every evaluator is scored against. The evaluators of one implementation are then compared with each
other on the cases both answered. So one run shows, for each family:

- each evaluator against the reference;
- where the implementation's evaluators agree with each other, and where they do not.

How the scorer records it:

- Each evaluator answers in its own file: `--actual NAME=FILE` to [`scripts/verify.py`](scripts/verify.py).
- The implementation **declares the evaluator its production path uses** for each family: `--route
  FAMILY=EVALUATOR`. That evaluator is the implementation's score for the family, so the score is the one its
  production configuration earns. A family answered by more than one evaluator without a route is refused.
- Every other evaluator is scored too, and reported beside the routed one.
- **Internal divergence** lists every case that two evaluators of the same implementation both answered,
  differently. It shows whether the evaluators are interchangeable.

A sketch of how the report records this ([schema](schema/report.schema.json)). `plutus-ed25519` stands for a
planned family of builtin cases, and the numbers are illustrative:

```json
{"scenario": "crypto", "release": "11.1.3", "include_inferred": false,
 "evaluators": ["scarab", "scalus"],
 "routes": {"ed25519-strict": "scarab", "plutus-ed25519": "scarab"},
 "summary": {"plutus-ed25519": {"scored_evaluator": "scarab", "met": 120, "cases": 120,
             "by_evaluator": {"scarab": {"met": 120, "total": 120}, "scalus": {"met": 120, "total": 120}},
             "internal_divergence": []}},
 "results": {"scarab": {"plutus-ed25519/rfc8032-1": true}, "scalus": {"plutus-ed25519/rfc8032-1": true}}}
```

Evaluators need not cover the same surface. A second Plutus VM's crypto serves the Plutus builtins, while
consensus crypto (VRF, KES, the operational certificate) and ledger witnesses stay on the node's own
implementation. A family has a second evaluator only where one exists, so the mechanism applies first to the
Plutus builtin families (SURFACE.md § 4), the first item of the roadmap.

## 6. What a pass establishes

- **Agreement on the recorded cases, for the named release.** It does not show agreement on other inputs, other
  releases or other builds.
- **Nothing about the wiring.** An implementation can pass the primitive cases and still verify the wrong bytes
  in a block. The header and ledger datasets test that.
- **Nothing about secrecy or timing** (SURFACE.md § 8).
- **Self-reported.** As with every dataset of the group, the verifier compares answers, not binaries. An
  independent re-run on a declared build is a separate question, and one the group has open.

## 7. The seed

| Family | Cases | Outcomes | Oracle tier | Observed for | Inferred for |
|---|--:|---|---|---|---|
| `ed25519-strict` | 2,219 | 1,121 accept, 1,086 reject, 12 malformed | release-native (malformed: source) | 11.1.3 (2,207) | 11.2.4; both for the 12 malformed |
| `ed25519-byron` | 2,788 | 2,337 accept, 439 reject, 12 malformed | release-package | 11.1.3 | — |
| `vrf-draft03-verify` | 2,039 | 3 accept, 2,018 reject, 18 malformed | release-native (malformed: source) | 11.1.3 (2,021) | 11.2.4; both for the 18 malformed |
| `vrf-draft03-proof-to-output` | 105 | 63 accept, 42 reject | release-native | 11.1.3 | 11.2.4 |
| `vrf-draft03-prove` | 7 | 7 accept | release-native | 11.1.3 | 11.2.4 |
| `praos-vrf-input` | 15 | 15 accept | source-construction | — | 11.1.3, 11.2.4 |
| `praos-vrf-certificate` | 18 | 4 accept, 14 reject | source-construction | — | 11.1.3, 11.2.4 |
| `praos-vrf-derived` | 7 | 7 accept | source-construction | — | 11.1.3, 11.2.4 |
| `opcert-signature` | 28 | 4 accept, 24 reject | source-construction | — | 11.1.3, 11.2.4 |
| `kes-sum6-verify` | 9 | 6 accept, 3 reject | release-package (2.6.0.0) | — | 11.1.3 |
| `kes-sum6-keygen` | 6 | 6 accept | release-package | 11.1.3 | — |
| `leader-threshold` | 490 | 490 computed (leader true or false) | reference-harness | — | 11.1.3 |
| **Total** | **7,731** | | | | |

[`dataset/manifest.json`](dataset/manifest.json) holds the counts, each file's SHA-256 and the Scarab commit the
seed was imported from.

## 8. Roadmap

In order, with the reason for each place:

1. **Plutus crypto builtins at the primitive level** (SURFACE.md § 4): Ed25519, ECDSA and Schnorr over
   secp256k1, the hashes, BLS12-381. The surface is open to script authors, it is where a second evaluator
   exists, and its error profile (error vs `False`) is subtle. To be coordinated with the Plutus datasets so
   that the same case is not owned twice.
2. **Observed oracles for every release.** First, call the libsodium functions statically linked into each
   release archive's binary, which turns the libsodium rows' 11.2.4 inference into an observation. Then a
   Haskell oracle harness calling the released packages directly, built per release (11.1.3, 11.2.x and the
   Leios testnet build). It would replace the leader-check harness's repeated body, re-observe Byron and KES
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
2. **Should `malformed` and `reject` be told apart?** On chain a wrong length is refused by the CBOR decoder,
   and the reference never runs the primitive on it. Requiring `malformed` asks implementations to mirror where
   the reference refuses; scoring both as "refused" asks only that they refuse.
3. **How much should `api`-reachable cases weigh?** For example, a node that bounds the VRF alpha far above the
   32 bytes the chain uses differs from the reference only on inputs the chain cannot carry.
4. **Behaviour that comes from the build.** Where the reference's behaviour comes from a build property (the KES `assert`), should
   the dataset require the release's behaviour, or mark the case `unspecified` and raise the question upstream?
   This draft requires the release's behaviour, the only observable reference.
5. **Ownership across datasets.** Primitive-level Plutus builtin cases here, and program-level ones in the Plutus
   datasets? Hash-over-encoding questions (the script data hash, the language views) in the ledger dataset?
6. **Multiple evaluators.** Should the shared site score the routed evaluator only, as proposed, and show
   internal divergence as a separate column?
7. **Licence of the coordinated repository**, so that derived data carrying Apache-2.0 and ISC notices can move
   there. This directory is Apache-2.0 ([LICENSE](LICENSE)).
