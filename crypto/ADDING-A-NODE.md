<!-- SPDX-License-Identifier: Apache-2.0 -->
# Adding a node

How to run the dataset against another implementation and get a report. It takes three parts:

1. an **adapter**: a small program that reads the cases, calls the node's own code for each one and writes the
   answers;
2. a **route** for each family to the evaluator the node's production path uses, if the node has several;
3. a run of [`scripts/verify.py`](scripts/verify.py), which scores the answers.

The dataset never runs the node itself, and nothing below needs a running network.

Two adapters show the pattern, each pinned to a commit of its node and naming the function behind every operation:
[Amaru](adapters/amaru) (Rust, calling Amaru's crates) and [TurboCardano](adapters/turbocardano) (C++, compiled
against TurboCardano's library sources in a container).

## 1. The adapter

An adapter reads `dataset/<family>/cases.jsonl` for the families it answers and writes one JSON object per line,
in any order, to its answers file:

```json
{"id": "vrf-draft03-verify/v0", "outcome": "accept", "output": "5b49…"}
```

- `id` is the case's id.
- `outcome` is `accept`, `reject` or `malformed`, as the table below defines for the operation. It can also be
  `unsupported`, when the node has no code for the operation, or `error`, when the adapter failed on the case.
  Both are scored as failures, but they are reported as themselves, so a family the node does not implement shows
  as such rather than as wrong answers.
- On `accept`, the operation's output fields, with the names in the table: bytes as lowercase hex, integers as
  decimal strings, booleans as JSON booleans.
- `reason` and `diagnostics` are free and never scored: use them to say which function answered or why a case was
  refused.

**Call the node's own entry point, not a library it happens to link.** The value of the dataset is in testing
what the node runs: the function its header, block or transaction validation calls, with the length checks and
conversions in front of it. An adapter that answers through a shared library tests the library, which is
mostly the reference's own. Where the node's validation path goes through a function that does more than the
operation (a whole header check), call the narrowest function on that path that still takes the operation's
inputs, and name it in the adapter's README.

**Read the cases as data.** Each input field is hex, a decimal string, `null` or an object of those
([schema](schema/case.schema.json)). Decode it into the node's own types the way its decoder would. A length the
node's type refuses is `malformed`. The `context` object (`profile`, `protocol`) selects the variant: the
same `ed25519.verify` bytes are one case under `shelley-strict` and another under `byron-donna`.

An answer must not depend on the expected values: an adapter never reads `expected`.

### Composing public primitives

Some operations are a step inside a larger function that the node does not export on its own (the KES parent hash
inside a verification, the operational certificate's signed bytes inside a header check). An adapter may then
compute the step from the node's own public primitives, exactly as the node composes them, under one rule for every
adapter: cite the node's code that it repeats (file:line at the pinned commit) in its README, and prefer calling
the node's own builder when one exists, even if it does more. A step the node's primitives cannot express is
`unsupported`. A composed answer tests the primitive, not the node's composition, and the README says which
operations are composed so the reader can weigh them.

### Faults are not refusals

An adapter answers `reject` or `malformed` only for a refusal by the node's code: its error value, or an exception
its own production caller catches and treats as a refusal (say so in the `reason`). Anything else, from invalid hex
in a case to an exception in the adapter's own code or a crash in the node's, is `error`.

## 2. The operations

| Operation | Input | Output on `accept` | `reject` and `malformed` |
|---|---|---|---|
| `ed25519.verify` | `public_key` (32 bytes), `signature` (64), `message` (any length) | none | `reject`: the signature does not verify under `context.profile`. `malformed`: a key or signature of the wrong length |
| `vrf.draft03.verify` | `public_key` (32), `proof` (80), `alpha` (any length) | `output` (64): the proof's hash | `reject`: the proof does not verify. `malformed`: a wrong length |
| `vrf.draft03.proof_to_output` | `proof` (80) | `output` (64), computed **without** verifying | `reject`: the reference refuses to decode the proof |
| `vrf.draft03.prove` | `seed` (32), `alpha` | `public_key` (32), `proof` (80), `output` (64) | none in the seed |
| `praos.vrf_input` | `slot` (Word64), `epoch_nonce` (32 or `null` for the neutral nonce) | `alpha` (32): Blake2b-256 of the slot (8 bytes big-endian) followed by the nonce, nothing for the neutral nonce | none |
| `praos.vrf_certificate.verify` | `slot`, `epoch_nonce`, `vrf_public_key`, `proof`, `claimed_output` | `output` (64) | `reject`: the proof does not verify for the input, or its output is not `claimed_output` |
| `praos.vrf_derived_values` | `vrf_output` (64) | `leader_value` (decimal), `leader_value_bytes` (32), `nonce_value` (32) | none |
| `praos.check_leader_value` | `leader_value` (decimal), `range` (decimal: 2^256 for Praos, 2^512 for TPraos), `stake` and `active_slot_coefficient` (each `{numerator, denominator}`, decimal) | `leader` (boolean) | none: every case is `accept`, with `leader` true or false |
| `opcert.verify_signature` | `cold_verification_key` (32), `hot_kes_verification_key` (32), `counter`, `kes_period` (Word64), `signature` (64) | `signable` (48): the bytes the cold key signs | `reject`: the signature does not verify |
| `kes.sum6.verify` | `verification_key` (32), `period` (Word64), `message`, `signature` (448) | none | `reject`: the signature does not verify at that period |
| `kes.sum5.verification_key_from_seed` | `seed` (32) | `verification_key` (32) of the Sum5 key generated from the seed | none |
| `kes.sum.root_from_children` | `left` (32), `right` (32) | `verification_key` (32): Blake2b-256 of the two | none |

[SURFACE.md](SURFACE.md) says, for each operation, which edge cases the reference decides and why, and
[`oracles.json`](dataset/oracles.json) says how each expected value was obtained. The `leader-threshold` cases'
`diagnostics` hold the reference's intermediate fixed-point values, which help find where a computation departs.

## 3. Several evaluators

If the node can answer a family by more than one evaluator (its own code and a native library, or two Plutus
VMs), write one answers file per evaluator and route each family to the evaluator its production path uses
([PROPOSAL.md § 5](PROPOSAL.md#5-implementations-with-several-evaluators)):

```sh
python3 -I crypto/scripts/verify.py crypto/dataset --release 11.1.3 \
  --actual scarab=scarab.jsonl --actual scalus=scalus.jsonl \
  --route plutus-ed25519=scarab --implementation scarab --out report.json
```

## 4. Scoring and the report

```sh
python3 -I crypto/scripts/verify.py crypto/dataset --release 11.1.3 \
  --actual mynode=answers.jsonl --implementation mynode \
  --implementation-commit COMMIT --dataset-commit COMMIT --out report.json
```

The report ([schema](schema/report.schema.json)) records the release, the commits, the routes and, for each
family, the cases met with each evaluator's results. Only the cases observed on the release are scored unless
`--include-inferred` is given. Name the node's commit and the dataset's commit, so that anyone can repeat the
run.

## 5. Checklist for a thorough comparison

- **Pin the node.** Build the adapter against a named commit of the node, in a container, so that the run can be
  repeated.
- **Name the function behind each family** in the adapter's README: the module and function the node's
  validation path calls.
- **Keep `unsupported` apart from a wrong answer.** A family the node does not implement yet is not a
  disagreement.
- **Answer every case of a family it answers.** A missing answer fails.
- **Run on the release the node targets**, and say which one: the expectations are keyed by release.
