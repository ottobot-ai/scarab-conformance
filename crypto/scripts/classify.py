#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Classify deviations: what differs, who can reach it, and what follows. The classification is closed and total.

    python3 -I crypto/scripts/classify.py FINDINGS.jsonl [--markdown]

A finding is one group of cases on which a node's answer differs from the reference's, analysed by a person (or
an agent) against that node's source at a pinned commit. The scorer (`verify.py`) says which cases differ; this
script checks a file of findings, one JSON object per line, and derives for each the impact, the cost of a trigger,
the severity and the disposition. Nothing here is asserted by hand that can be derived: a finding states facts
(the literal outcomes, the layer, the exposure and its evidence), and the classes follow from them by the tables
below, which are total over the enumerations. See CLASSIFICATION.md for the meaning of each value and how to evolve
the enumerations. Findings about a named node are usually private until its maintainers have seen them; the
enumerations and this script are public.

Exit code 0: every finding is valid; 2: a finding is malformed (the message says which and why).
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from enum import Enum


class Outcome(Enum):
    ACCEPT = "accept"
    REJECT = "reject"
    MALFORMED = "malformed"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


class Layer(Enum):
    """How much of the node the observation exercised."""
    PRIMITIVE = "primitive"            # a library function below the node's own code
    NODE_FUNCTION = "node-function"    # the node's own function that production calls
    HEADER = "header"                  # the node's whole header (or transaction) validation on built input
    CHAIN = "chain"                    # a running node fed the input over the network


class Evidence(Enum):
    OBSERVED = "observed"   # run, with the command and its output recorded
    INFERRED = "inferred"   # read from pinned source, with file:line


class Divergence(Enum):
    """Derived from the literal pair of outcomes (and the differing field, for two accepts)."""
    ACCEPTS_INVALID = "AcceptsInvalid"
    REJECTS_VALID = "RejectsValid"
    WRONG_OUTPUT = "WrongOutput"
    REFUSAL_KIND = "RefusalKind"
    UNSUPPORTED = "Unsupported"
    FAULT = "Fault"


class Fault(Enum):
    PANIC = "Panic"                            # a Rust panic, a C abort or assertion, a signal
    UNCAUGHT_EXCEPTION = "UncaughtException"   # an exception no production caller catches
    RESOURCE_EXHAUSTION = "ResourceExhaustion" # time or memory beyond any bound the reference keeps


class Exposure(Enum):
    """Who can put this input on the node's production path, by the highest-exposure path found."""
    ANY_PEER = "AnyPeer"                  # any network peer or transaction submitter, no stake or keys
    SLOT_LEADER = "SlotLeader"            # a block producer, inside a header it signs in a slot it leads
    HISTORICAL_CHAIN = "HistoricalChain"  # only data already in a network's immutable history
    LOCAL_OPERATOR = "LocalOperator"      # only the operator's own keys, files or command line
    API_ONLY = "ApiOnly"                  # the node exposes the function; no production caller passes such input
    BOUNDED = "Bounded"                   # a stated bound keeps the input off every path
    UNKNOWN = "Unknown"                   # not established; the finding names the missing evidence


class Role(Enum):
    """What the node does with the chain it adopts, at the commit analysed (stated with `role_basis`)."""
    BLOCK_PRODUCER = "BlockProducer"  # it forges: its stake extends the chain it adopts
    RELAY = "Relay"                   # it validates and serves chain data to peers or clients; it forges nothing
    FOLLOWER = "Follower"             # it validates for its own readers only (a wallet backend, an indexer)


class Bound(Enum):
    TYPE = "Type"                    # the node's or the protocol's types cannot carry the input
    PROTOCOL = "Protocol"            # a protocol rule refuses it earlier, on every network
    GENESIS = "Genesis"              # a genesis or configuration parameter keeps it out on the networks named
    COMPUTATIONAL = "Computational"  # reaching it needs infeasible work (state the work)


class History(Enum):
    PRESENT = "Present"      # such data is in the named network's history (cite where)
    ABSENT = "Absent"        # checked and absent (cite the archive and the interval checked)
    UNCHECKED = "Unchecked"


class Coverage(Enum):
    """Why an answer is `unsupported`."""
    FEATURE_ABSENT = "FeatureAbsent"        # the node claims the feature and lacks this part of it
    OUT_OF_SCOPE = "OutOfScope"             # the node does not claim the era or feature
    NARROW_TYPE = "NarrowType"              # a type narrower than the reference's
    NOT_EXPORTED = "NotExported"            # the node has it, but not as a function a harness may call
    ADAPTER_GAP = "AdapterGap"              # the node exposes it; the adapter does not call it yet


class ReferenceBasis(Enum):
    NORMATIVE = "Normative"            # the reference's answer is the protocol's
    REFERENCE_QUIRK = "ReferenceQuirk" # the reference's answer comes from its build or a defect (state which)


class Impact(Enum):
    SPLIT_ACCEPTS_INVALID = "SplitAcceptsInvalid"  # the node follows a branch the reference refuses
    SPLIT_REJECTS_VALID = "SplitRejectsValid"      # the node refuses the reference's chain and stalls off it
    SPLIT_STATE = "SplitState"                     # same blocks, different derived state (nonce, leader, output)
    VIEW_ACCEPTS_INVALID = "ViewAcceptsInvalid"    # a node that forges nothing, and what reads from it, takes a
                                                   # branch the reference refuses; the network's chain is unaffected
    VIEW_REJECTS_VALID = "ViewRejectsValid"        # such a node stops following the reference's chain
    VIEW_STATE = "ViewState"                       # such a node derives a different state for its readers
    LIVENESS = "Liveness"
    HISTORICAL_SYNC = "HistoricalSync"
    SELF_HARM = "SelfHarm"
    LATENT = "Latent"
    COVERAGE_GAP = "CoverageGap"
    OUT_OF_SCOPE = "OutOfScope"
    REPRESENTATION_LIMIT = "RepresentationLimit"
    VISIBILITY_LIMIT = "VisibilityLimit"
    ADAPTER_GAP = "AdapterGap"
    DIAGNOSTIC_ONLY = "DiagnosticOnly"
    UNDETERMINED = "Undetermined"


class Status(Enum):
    ESTABLISHED = "established"   # every fact it rests on is in the finding
    CONDITIONAL = "conditional"   # holds only under the condition stated (a genesis, a history check)


class Cost(Enum):
    FREE = "Free"              # any peer, no stake
    STAKE = "Stake"            # a registered pool that leads a slot
    NONE = "None"              # no external trigger (history, the operator's own action, or unreachable)
    UNKNOWN = "Unknown"


class Severity(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"
    UNRATED = "Unrated"


class Disposition(Enum):
    FIX_NODE = "FixNode"
    DISCUSS_UPSTREAM = "DiscussUpstream"   # the reference's own answer is the question
    FIX_ADAPTER = "FixAdapter"
    RECORD = "Record"                      # nothing to fix; keep the finding


REFUSED = {Outcome.REJECT, Outcome.MALFORMED}


def divergence(node: Outcome, reference: Outcome, field: str | None) -> Divergence:
    """Total over the pairs that are deviations; a matching pair is not a finding."""
    if node is Outcome.UNSUPPORTED:
        return Divergence.UNSUPPORTED
    if node is Outcome.ERROR:
        return Divergence.FAULT
    if node is Outcome.ACCEPT and reference in REFUSED:
        return Divergence.ACCEPTS_INVALID
    if node in REFUSED and reference is Outcome.ACCEPT:
        return Divergence.REJECTS_VALID
    if node in REFUSED and reference in REFUSED and node is not reference:
        return Divergence.REFUSAL_KIND
    if node is Outcome.ACCEPT and reference is Outcome.ACCEPT and field:
        return Divergence.WRONG_OUTPUT
    raise ValueError(f"{node.value} against {reference.value} is not a deviation")


SPLIT = {Divergence.ACCEPTS_INVALID: Impact.SPLIT_ACCEPTS_INVALID,
         Divergence.REJECTS_VALID: Impact.SPLIT_REJECTS_VALID,
         Divergence.WRONG_OUTPUT: Impact.SPLIT_STATE,
         Divergence.FAULT: Impact.LIVENESS}

VIEW = {Divergence.ACCEPTS_INVALID: Impact.VIEW_ACCEPTS_INVALID,
        Divergence.REJECTS_VALID: Impact.VIEW_REJECTS_VALID,
        Divergence.WRONG_OUTPUT: Impact.VIEW_STATE,
        Divergence.FAULT: Impact.LIVENESS}

COVERAGE = {Coverage.FEATURE_ABSENT: Impact.COVERAGE_GAP, Coverage.OUT_OF_SCOPE: Impact.OUT_OF_SCOPE,
            Coverage.NARROW_TYPE: Impact.REPRESENTATION_LIMIT, Coverage.NOT_EXPORTED: Impact.VISIBILITY_LIMIT,
            Coverage.ADAPTER_GAP: Impact.ADAPTER_GAP}


@dataclass(frozen=True)
class Finding:
    id: str
    divergence: Divergence
    exposure: Exposure
    bound: Bound | None
    history: History | None
    coverage: Coverage | None
    basis: ReferenceBasis
    producing: bool   # the deviating operation only produces data (prove, keygen) the node then publishes
    role: Role = Role.BLOCK_PRODUCER


def reach(f: Finding, d: Divergence, status: Status) -> list[tuple[Impact, Status]]:
    """What a divergence on the production path does, by the node's role. A node that forges nothing diverges
    alone, with its readers; the network split it would cause as a block producer stays as a condition, so the
    finding is re-rated if the node starts to forge."""
    if f.role is Role.BLOCK_PRODUCER or d is Divergence.FAULT:
        return [(SPLIT[d], status)]
    return [(VIEW[d], status), (SPLIT[d], Status.CONDITIONAL)]


def impacts(f: Finding) -> list[tuple[Impact, Status]]:
    """The consequences, each established or conditional. Total over the enumerations."""
    d, e = f.divergence, f.exposure
    if d is Divergence.UNSUPPORTED:
        return [(COVERAGE[f.coverage], Status.ESTABLISHED)]
    if d is Divergence.REFUSAL_KIND:
        return [(Impact.DIAGNOSTIC_ONLY, Status.ESTABLISHED)]
    if f.producing:
        # Data the node makes and others check: only the node's own blocks or keys suffer.
        return [(Impact.SELF_HARM, Status.ESTABLISHED)] if e is not Exposure.UNKNOWN else \
            [(Impact.UNDETERMINED, Status.CONDITIONAL)]
    if e in (Exposure.ANY_PEER, Exposure.SLOT_LEADER):
        return reach(f, d, Status.ESTABLISHED)
    if e is Exposure.HISTORICAL_CHAIN:
        if d is Divergence.ACCEPTS_INVALID:
            return [(Impact.LATENT, Status.ESTABLISHED)]   # history holds only valid data
        return {History.PRESENT: [(Impact.HISTORICAL_SYNC, Status.ESTABLISHED)],
                History.ABSENT: [(Impact.LATENT, Status.ESTABLISHED)],
                History.UNCHECKED: [(Impact.HISTORICAL_SYNC, Status.CONDITIONAL),
                                    (Impact.LATENT, Status.CONDITIONAL)]}[f.history]
    if e is Exposure.LOCAL_OPERATOR:
        return [(Impact.SELF_HARM, Status.ESTABLISHED)]
    if e is Exposure.API_ONLY:
        return [(Impact.LATENT, Status.ESTABLISHED)]
    if e is Exposure.BOUNDED:
        if f.bound is Bound.GENESIS:   # out of reach on the networks named, reachable on another genesis
            return [(Impact.LATENT, Status.ESTABLISHED), *reach(f, d, Status.CONDITIONAL)]
        return [(Impact.LATENT, Status.ESTABLISHED)]
    return [(Impact.UNDETERMINED, Status.CONDITIONAL)]


def cost(f: Finding) -> Cost:
    return {Exposure.ANY_PEER: Cost.FREE, Exposure.SLOT_LEADER: Cost.STAKE, Exposure.UNKNOWN: Cost.UNKNOWN}.get(
        f.exposure, Cost.NONE)


def severity(f: Finding) -> Severity:
    established = {i for i, s in impacts(f) if s is Status.ESTABLISHED}
    network = {Impact.SPLIT_ACCEPTS_INVALID, Impact.SPLIT_REJECTS_VALID, Impact.SPLIT_STATE}
    node = {Impact.VIEW_ACCEPTS_INVALID, Impact.VIEW_REJECTS_VALID, Impact.VIEW_STATE, Impact.LIVENESS}
    producer = f.role is Role.BLOCK_PRODUCER
    if established & network or (producer and Impact.LIVENESS in established):
        return Severity.CRITICAL if f.exposure is Exposure.ANY_PEER else Severity.HIGH
    if established & node:   # only the node and its readers: one step lower
        return Severity.HIGH if f.exposure is Exposure.ANY_PEER else Severity.MEDIUM
    if Impact.HISTORICAL_SYNC in established:
        return Severity.MEDIUM
    if established & {Impact.SELF_HARM, Impact.LATENT, Impact.COVERAGE_GAP}:
        return Severity.LOW
    if Impact.UNDETERMINED in {i for i, _ in impacts(f)} or (
            f.exposure is Exposure.HISTORICAL_CHAIN and f.history is History.UNCHECKED):
        return Severity.UNRATED
    return Severity.INFO


def disposition(f: Finding) -> Disposition:
    if f.basis is ReferenceBasis.REFERENCE_QUIRK:
        return Disposition.DISCUSS_UPSTREAM
    if f.coverage is Coverage.ADAPTER_GAP:
        return Disposition.FIX_ADAPTER
    if severity(f) in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW) and \
            f.divergence is not Divergence.UNSUPPORTED:
        return Disposition.FIX_NODE
    return Disposition.RECORD


class Invalid(Exception):
    pass


def enum(kind, value, where):
    try:
        return kind(value)
    except ValueError:
        raise Invalid(f"{where}: {value!r} is not a {kind.__name__} ({', '.join(m.value for m in kind)})") from None


def parse(record: dict, where: str) -> Finding:
    """Facts in, classes out: a finding that states a derived class itself, or lacks the evidence its exposure
    needs, is refused."""
    for derived in ("divergence", "impact", "severity", "cost", "disposition"):
        if derived in record:
            raise Invalid(f"{where}: `{derived}` is derived, not stated")
    for key in ("id", "node", "node_commit", "cases", "observed", "layer", "evidence", "exposure",
                "reference_basis", "role", "role_basis", "consequence"):
        if key not in record:
            raise Invalid(f"{where}: missing `{key}`")
    observed = record["observed"]
    node, reference = (enum(Outcome, observed.get(k), f"{where} observed.{k}") for k in ("node", "reference"))
    try:
        d = divergence(node, reference, observed.get("field"))
    except ValueError as e:
        raise Invalid(f"{where}: {e}") from None
    enum(Layer, record["layer"], f"{where} layer")
    enum(Evidence, record["evidence"], f"{where} evidence")
    exposure = enum(Exposure, record["exposure"], f"{where} exposure")
    bound = enum(Bound, record["bound"]["kind"], f"{where} bound.kind") if "bound" in record else None
    history = enum(History, record["history"]["status"], f"{where} history.status") if "history" in record else None
    coverage = enum(Coverage, record["coverage"], f"{where} coverage") if "coverage" in record else None
    basis = enum(ReferenceBasis, record["reference_basis"], f"{where} reference_basis")
    role = enum(Role, record["role"], f"{where} role")
    if not record["role_basis"]:
        raise Invalid(f"{where}: `role_basis` says where the node's role was established")
    if (d is Divergence.UNSUPPORTED) != (coverage is not None):
        raise Invalid(f"{where}: `coverage` is given exactly when the node answered unsupported")
    if (exposure is Exposure.BOUNDED) != (bound is not None):
        raise Invalid(f"{where}: `bound` is given exactly when the exposure is Bounded")
    if bound is not None and not record["bound"].get("statement"):
        raise Invalid(f"{where}: a bound needs its `statement`")
    if (exposure is Exposure.HISTORICAL_CHAIN) != (history is not None):
        raise Invalid(f"{where}: `history` is given exactly when the exposure is HistoricalChain")
    if history in (History.PRESENT, History.ABSENT) and not record["history"].get("how"):
        raise Invalid(f"{where}: a history that was checked says `how`")
    if exposure is Exposure.UNKNOWN and not record.get("missing"):
        raise Invalid(f"{where}: an Unknown exposure names the `missing` evidence")
    if exposure not in (Exposure.UNKNOWN,) and d is not Divergence.UNSUPPORTED and not record.get("path"):
        raise Invalid(f"{where}: an exposure needs the production `path` (file:line at the commit)")
    if basis is ReferenceBasis.REFERENCE_QUIRK and not record.get("basis_note"):
        raise Invalid(f"{where}: a ReferenceQuirk says what in the reference's build or source causes it")
    if fault := record.get("fault"):
        enum(Fault, fault, f"{where} fault")
    return Finding(record["id"], d, exposure, bound, history, coverage, basis, bool(record.get("producing")), role)


def classify(record: dict, where: str) -> dict:
    f = parse(record, where)
    return {"id": f.id, "node": record["node"], "role": f.role.value, "divergence": f.divergence.value,
            "exposure": f.exposure.value,
            "impacts": [{"impact": i.value, "status": s.value} for i, s in impacts(f)],
            "cost": cost(f).value, "severity": severity(f).value, "disposition": disposition(f).value,
            "layer": record["layer"], "evidence": record["evidence"], "consequence": record["consequence"]}


def markdown(rows: list[dict]) -> str:
    out = ["| Finding | Node | Role | Divergence | Exposure | Impact | Cost | Severity | Disposition | Layer, evidence |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        impact = ", ".join(i["impact"] + ("" if i["status"] == "established" else " (if)") for i in r["impacts"])
        out.append(f"| `{r['id']}` | {r['node']} | {r['role']} | {r['divergence']} | {r['exposure']} | {impact} | {r['cost']} | "
                   f"{r['severity']} | {r['disposition']} | {r['layer']}, {r['evidence']} |")
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("findings")
    parser.add_argument("--markdown", action="store_true")
    args = parser.parse_args(argv)
    rows, seen = [], set()
    try:
        with open(args.findings, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("id") in seen:
                    raise Invalid(f"line {n}: duplicate id {record.get('id')!r}")
                seen.add(record.get("id"))
                rows.append(classify(record, f"line {n}"))
    except (Invalid, json.JSONDecodeError) as e:
        print(f"classify: {e}", file=sys.stderr)
        return 2
    print(markdown(rows) if args.markdown else "\n".join(json.dumps(r) for r in rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
