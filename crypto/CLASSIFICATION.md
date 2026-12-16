<!-- SPDX-License-Identifier: Apache-2.0 -->
# Classifying deviations

A score says which cases a node answers differently from the reference. It does not say whether the difference
matters: an Ed25519 verifier that refuses a signature only a library caller can construct is not the same finding
as one that lets a block producer split the network. This page defines a closed classification for that question,
and [`scripts/classify.py`](scripts/classify.py) implements it. The enumerations are public; findings about a
named node are usually kept private until that node's maintainers have seen them.

## Facts in, classes out

A *finding* is one group of cases that differ for one root cause in one node, analysed against that node's source
at a pinned commit. It states facts, each with its evidence:

| Field | Values | Meaning |
|---|---|---|
| `observed` | `{node, reference, field?}` with the outcomes `accept`, `reject`, `malformed`, `unsupported`, `error` | The literal pair of outcomes, and the differing output field when both accept |
| `layer` | `primitive`, `node-function`, `header`, `chain` | How much of the node the observation exercised: a library function, the node's own function that production calls, its whole header or transaction validation, or a running node |
| `evidence` | `observed`, `inferred` | Run with the command and output recorded, or read from pinned source |
| `exposure` | see below | Who can put the input on the node's production path, by the highest-exposure path found |
| `path` | `file:line` list | That path, from network or chain input to the deviating function |
| `bound`, `history`, `coverage`, `missing` | see below | Required exactly when the exposure or the outcome calls for them |
| `reference_basis` | `Normative`, `ReferenceQuirk` | Whether the reference's own answer is the protocol's, or comes from its build or a defect (`basis_note` says which) |
| `producing` | boolean | The operation only produces data the node then publishes (prove, key generation) |
| `consequence` | text | Which nodes end up where, in one sentence |

The script refuses a finding that states a derived class itself, or that lacks the evidence its exposure needs.
Everything else is derived by total tables, so two analysts who agree on the facts agree on the class.

## The enumerations

**Divergence**, from the pair of outcomes: `AcceptsInvalid` (the node accepts what the reference refuses),
`RejectsValid`, `WrongOutput` (both accept; a scored output differs), `RefusalKind` (both refuse, one says
`reject` and the other `malformed`), `Unsupported`, `Fault` (a panic, abort, uncaught exception or unbounded
resource use; an exception that the production caller catches and turns into a refusal is a refusal).

**Exposure**: `AnyPeer` (any peer or transaction submitter, no stake or keys), `SlotLeader` (a block producer, in
a header it signs in a slot it leads), `HistoricalChain` (only data already in a network's immutable history),
`LocalOperator` (only the operator's own keys, files or command line), `ApiOnly` (the node exposes the function,
but no production caller passes such input), `Bounded` (a stated bound keeps the input off every path), `Unknown`
(the finding names the missing evidence).

- A `Bounded` exposure states its **bound**: `Type`, `Protocol` (a rule refuses the input earlier on every
  network), `Genesis` (a genesis or configuration parameter keeps it out on the networks named; another genesis
  can reach it) or `Computational` (the work needed is stated).
- A `HistoricalChain` exposure states its **history**: `Present` or `Absent` with how it was checked (archive,
  interval), or `Unchecked`.
- An `Unsupported` outcome states its **coverage**: `FeatureAbsent` (the node claims the feature), `OutOfScope`
  (it does not), `NarrowType`, `NotExported` (the node has it, but not as a function a harness may call), or
  `AdapterGap` (the node exposes it and the adapter does not call it yet).

**Impact**, derived, each `established` or `conditional`:

| Divergence | Exposure | Impact |
|---|---|---|
| `AcceptsInvalid` | `AnyPeer`, `SlotLeader` | `SplitAcceptsInvalid`: the node follows a branch the reference refuses |
| `RejectsValid` | `AnyPeer`, `SlotLeader` | `SplitRejectsValid`: the node refuses the reference's chain and stalls |
| `WrongOutput` | `AnyPeer`, `SlotLeader` | `SplitState`: same blocks, different derived state |
| `Fault` | `AnyPeer`, `SlotLeader` | `Liveness` |
| `RejectsValid`, `WrongOutput`, `Fault` | `HistoricalChain` | `HistoricalSync` if `Present`; `Latent` if `Absent`; both conditional if `Unchecked` |
| `AcceptsInvalid` | `HistoricalChain` | `Latent`: history holds only valid data |
| any | `LocalOperator`, or `producing` | `SelfHarm`: only the node's own blocks or keys are refused |
| any | `ApiOnly` | `Latent` |
| any | `Bounded` | `Latent`; with a `Genesis` bound, also the split class conditionally |
| `Unsupported` | any | from coverage: `CoverageGap`, `OutOfScope`, `RepresentationLimit`, `VisibilityLimit`, `AdapterGap` |
| `RefusalKind` | any | `DiagnosticOnly` |
| any | `Unknown` | `Undetermined` |

**Cost** of a trigger: `Free` (`AnyPeer`), `Stake` (`SlotLeader`), `None`, `Unknown`.

**Severity**: `Critical` for an established split or liveness impact reachable by any peer; `High` for one that
needs a slot leader; `Medium` for an established `HistoricalSync`; `Low` for `SelfHarm`, `Latent` and
`CoverageGap`; `Unrated` while an impact is undetermined or a history is unchecked; otherwise `Info`.

**Disposition**: `DiscussUpstream` when the reference's answer is a `ReferenceQuirk` (asking the node to copy a
build artefact would be wrong); `FixAdapter` for an `AdapterGap`; `FixNode` for a rated divergence; otherwise
`Record`.

## Evolving it

The enumerations are closed on purpose: a finding that fits none of them is the signal to add a value, with its
row in every table above, in the same change as the script. The tables must stay total; the script's tests check
every combination. Questions this version leaves open, to be settled with use:

- Exposure scoped by network and era: a finding may be `Bounded` on mainnet and `SlotLeader` on a devnet. Today the
  `Genesis` bound carries that as a conditional impact.
- Several paths of different exposure to one function: the finding records the highest, and may list the others.
- A finding on a reference whose own answer is only inferred (`inferred_releases`) keeps that status in the dataset;
  the classification does not upgrade it.
