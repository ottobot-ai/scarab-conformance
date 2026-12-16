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
| `role`, `role_basis` | `BlockProducer`, `Relay`, `Follower` | What the node does with the chain it adopts at the commit analysed, and where that was established (its forging code, or its absence) |
| `applies` | `{ranges: [{low, high?, networks}], basis}` | For an `AnyPeer` or `SlotLeader` trigger: at which protocol majors, and on which kinds of network (`Mainnet`, `PublicTestnet`, `Devnet`), the divergence occurs, with the source of each bound. `high` is left out unless an end can be cited: a major the finding was not checked at is not an end |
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

**Role** of the node at the commit analysed: `BlockProducer` (it forges, so its stake extends the chain it adopts),
`Relay` (it validates and serves chain data to peers or clients, and forges nothing), `Follower` (it validates for
its own readers only, such as a wallet backend or an indexer). The role decides who a split reaches. A block
producer's split divides the network's stake. A node that forges nothing diverges alone, together with whatever
reads from it or syncs from it: its operator, its wallets, its downstream clients. The network's chain is
unaffected. The role is a fact about a release, not about the protocol: when a node starts to forge, its findings
are re-rated.

**Where and when.** A finding's `applies` ranges are set against [`networks.json`](networks.json), a dated table
of each public network's kind, first and current protocol major. The table is the only volatile input: it is
refreshed before each classification run, and the output names its date. On each network the finding is `Live`,
or `Historical`, `Future` or both, or `NotApplicable`:

- `Live`: the network's current major is in a range for its kind (a devnet, which can run any version, is `Live`
  whenever its kind is named). When the run of ranges from the current major has an upper end, the output says up
  to which major, so a finding that a known hard fork ends reads as such;
- `Historical`: the ranges cover only majors the network has passed. Its history may hold such input, so the
  finding states its **history** as a `HistoricalChain` one does. Any peer or slot-leader finding may state it
  ahead of time, so that a refresh of the table that moves a range into the past does not invalidate the file;
- `Future`: majors the network has not reached (the output says from which);
- `NotApplicable`: no range for the network's kind, or only versions outside the network's own span.

The windows give the **scope** of the finding: `Mainnet` (live there), `PublicTestnets` (live on one, not on
mainnet), `DevnetOrFuture` (live on a devnet, or at a major no network has reached), and `Past` (at majors some
network has passed), which can stand alongside the others. A finding has every scope its windows give.

**Impact**, derived, each `established` or `conditional`:

| Divergence | Exposure | Impact |
|---|---|---|
| `AcceptsInvalid` | `AnyPeer`, `SlotLeader` | a block producer: `SplitAcceptsInvalid`, the node follows a branch the reference refuses; otherwise `ViewAcceptsInvalid`, the node and its readers take that branch, and `SplitAcceptsInvalid` conditionally (if it forges) |
| `RejectsValid` | `AnyPeer`, `SlotLeader` | a block producer: `SplitRejectsValid`, the node refuses the reference's chain and stalls; otherwise `ViewRejectsValid`, the node and its readers stop following it, and `SplitRejectsValid` conditionally |
| `WrongOutput` | `AnyPeer`, `SlotLeader` | a block producer: `SplitState`, same blocks, different derived state; otherwise `ViewState`, and `SplitState` conditionally |
| `Fault` | `AnyPeer`, `SlotLeader` | `Liveness` |
| `RejectsValid`, `WrongOutput`, `Fault` | `HistoricalChain` | `HistoricalSync` if `Present`; `Latent` if `Absent`; both conditional if `Unchecked` |
| `AcceptsInvalid` | `HistoricalChain` | `Latent`: history holds only valid data |
| any | `LocalOperator`, or `producing` | `SelfHarm`: only the node's own blocks or keys are refused |
| any | `ApiOnly` | `Latent` |
| any | `Bounded` | `Latent`; with a `Genesis` bound, also the classes of the `AnyPeer` row conditionally |
| `Unsupported` | any | from coverage: `CoverageGap`, `OutOfScope`, `RepresentationLimit`, `VisibilityLimit`, `AdapterGap` |
| `RefusalKind` | any | `DiagnosticOnly` |
| any | `Unknown` | `Undetermined` |

**Cost** of a trigger: `Free` (`AnyPeer`), `Stake` (`SlotLeader`), `None`, `Unknown`.

**Severity**: for a block producer, `Critical` for an established split or liveness impact reachable by any peer and
`High` for one that needs a slot leader. For a node that forges nothing, one step lower: `High` for an established
view or liveness impact reachable by any peer, `Medium` for one that needs a slot leader. Then, for every role:
`Medium` for an established `HistoricalSync`; `Low` for `SelfHarm`, `Latent` and `CoverageGap`; `Unrated` while an
impact is undetermined or a history is unchecked; otherwise `Info`.

That severity is then scoped by where an `AnyPeer` or `SlotLeader` trigger can happen, taking the highest over the
finding's scopes: `Mainnet` keeps it; `PublicTestnets` lowers it one step; `DevnetOrFuture` caps it at `Low`;
`Past` caps it at `Medium` when such input is `Present` in a history (a node cannot sync past it), at `Low` when it
is `Absent` or the node accepts what the reference refuses (history holds only valid data), and leaves it `Unrated`
while the history is unchecked, as the `HistoricalChain` row does. A finding live on no network is `Info`.

**Disposition**: `DiscussUpstream` when the reference's answer is a `ReferenceQuirk` (asking the node to copy a
build artefact would be wrong); `FixAdapter` for an `AdapterGap`; `FixNode` for a rated divergence; otherwise
`Record`.

## Evolving it

The enumerations are closed on purpose: a finding that fits none of them is the signal to add a value, with its
row in every table above, in the same change as the script. The tables must stay total; the script's tests check
every combination. Questions this version leaves open, to be settled with use:

- A node that forges nothing still harms its readers when it diverges, and a relay can pass an invalid branch on to
  its downstream clients. The step down in severity records that the network's chain is unaffected, not that the
  divergence is harmless to the node's users.
- Exposure scoped by network and era: a finding may be `Bounded` on mainnet and `SlotLeader` on a devnet. Today the
  `Genesis` bound carries that as a conditional impact; `applies` could replace it once a bound is stated per range.
- A finding `Live` with an upper end on mainnet keeps its full severity: a known hard fork is not a fix date until it
  is scheduled. The output shows the end so a reader can weigh it.
- Several paths of different exposure to one function: the finding records the highest, and may list the others.
- A finding on a reference whose own answer is only inferred (`inferred_releases`) keeps that status in the dataset;
  the classification does not upgrade it.
