#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Classify deviations: what differs, who can reach it, and what follows. The classification is closed and total.

    python3 -I crypto/scripts/classify.py FINDINGS.jsonl [--markdown] [--networks crypto/networks.json]

A finding is one group of cases on which a node's answer differs from the reference's, analysed by a person (or
an agent) against that node's source at a pinned commit. The scorer (`verify.py`) says which cases differ; this
script checks a file of findings, one JSON object per line, and derives for each the impact, the cost of a trigger,
the severity and the disposition. Nothing here is asserted by hand that can be derived: a finding states facts
(the literal outcomes, the layer, the exposure and its evidence, and for a peer or slot-leader trigger the protocol
versions and network kinds it occurs at), and the classes follow from them by the tables
below, which are total over the enumerations. See CLASSIFICATION.md for the meaning of each value and how to evolve
the enumerations. Findings about a named node are usually private until its maintainers have seen them; the
enumerations and this script are public.

Exit code 0: every finding is valid; 2: a finding is malformed (the message says which and why).
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path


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


class NetworkKind(Enum):
    MAINNET = "Mainnet"
    PUBLIC_TESTNET = "PublicTestnet"   # preprod, preview and other long-lived public networks
    DEVNET = "Devnet"                  # a private network whose genesis and versions its operator chooses


class Window(Enum):
    """When, on one network, the divergence occurs."""
    LIVE = "Live"                    # at the network's current protocol version
    HISTORICAL = "Historical"        # only at versions the network has passed: its history may hold the input
    FUTURE = "Future"                # only at versions the network has not reached
    NOT_APPLICABLE = "NotApplicable" # at no version the network has had or will have under the ranges stated


class Scope(Enum):
    """Where a production trigger can happen today, derived from the windows."""
    MAINNET = "Mainnet"                 # live on mainnet
    PUBLIC_TESTNETS = "PublicTestnets"  # live on a public testnet only
    DEVNET_OR_FUTURE = "DevnetOrFuture" # live only on a devnet, or only at a version no public network has reached
    PAST = "Past"                       # at majors a network has passed; alongside the scopes above, or alone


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
    scopes: frozenset | None = None   # derived from `applies` and the network table; None when not given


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


@dataclass(frozen=True)
class Range:
    low: int            # the lowest protocol major the reference behaves so at
    high: int | None    # the highest, or None for every later one
    kinds: frozenset    # the NetworkKinds it holds on

    def covers(self, major: int) -> bool:
        return self.low <= major and (self.high is None or major <= self.high)


@dataclass(frozen=True)
class Network:
    name: str
    kind: NetworkKind
    first: int          # the protocol major the network started at
    current: int | None # its major now; None for a devnet, which can run any version


def windows_of(ranges: list[Range], n: Network) -> frozenset:
    """The windows of a finding on one network: Live alone, or any of Historical and Future, or NotApplicable."""
    mine = [r for r in ranges if n.kind in r.kinds]
    if mine and (n.current is None or any(r.covers(n.current) for r in mine)):
        return frozenset({Window.LIVE})
    out = set()
    if any(r.low < n.current and (r.high is None or r.high >= n.first) for r in mine):
        out.add(Window.HISTORICAL)
    if any(r.high is None or r.high > n.current for r in mine if r.low > n.current):
        out.add(Window.FUTURE)
    return frozenset(out or {Window.NOT_APPLICABLE})


def live_until(ranges: list[Range], n: Network) -> int | None:
    """The last major of an unbroken run of covered majors from the network's current one; None if it never ends."""
    mine = [r for r in ranges if n.kind in r.kinds]
    end, probe = None, n.current
    while covering := [r for r in mine if r.covers(probe)]:
        if any(r.high is None for r in covering):
            return None
        end = max(r.high for r in covering)
        probe = end + 1
    return end


def scopes(ranges: list[Range], networks: list[Network]) -> set[Scope]:
    w = {n: windows_of(ranges, n) for n in networks}
    live = lambda kind: any(Window.LIVE in v for n, v in w.items() if n.kind is kind)
    out = set()
    if live(NetworkKind.MAINNET):
        out.add(Scope.MAINNET)
    if live(NetworkKind.PUBLIC_TESTNET):
        out.add(Scope.PUBLIC_TESTNETS)
    if live(NetworkKind.DEVNET) or any(Window.FUTURE in v for v in w.values()):
        out.add(Scope.DEVNET_OR_FUTURE)
    if any(Window.HISTORICAL in v for v in w.values()):
        out.add(Scope.PAST)
    return out


def cost(f: Finding) -> Cost:
    return {Exposure.ANY_PEER: Cost.FREE, Exposure.SLOT_LEADER: Cost.STAKE, Exposure.UNKNOWN: Cost.UNKNOWN}.get(
        f.exposure, Cost.NONE)


def base_severity(f: Finding) -> Severity:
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


RANK = [Severity.INFO, Severity.LOW, Severity.UNRATED, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
STEP = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def lower(s: Severity, steps: int) -> Severity:
    return s if s not in STEP else STEP[max(0, STEP.index(s) - steps)]


def scoped(f: Finding, scope: Scope) -> Severity:
    """The severity a production trigger has where it can happen."""
    base = base_severity(f)
    if scope is Scope.MAINNET:
        return base
    if scope is Scope.PUBLIC_TESTNETS:
        return lower(base, 1)
    if scope is Scope.DEVNET_OR_FUTURE:
        return min(base, Severity.LOW, key=RANK.index)
    # Past majors: what matters is whether such input is already in a chain a node must replay.
    if f.divergence is Divergence.ACCEPTS_INVALID or f.history is History.ABSENT:
        return min(base, Severity.LOW, key=RANK.index)
    if f.history is History.PRESENT:
        return min(base, Severity.MEDIUM, key=RANK.index)
    return Severity.UNRATED


def severity(f: Finding) -> Severity:
    """The base severity, scoped by where and when a production trigger can happen. A finding without stated
    ranges, or whose exposure is not a production trigger, keeps its base severity."""
    if f.scopes is None or f.exposure not in (Exposure.ANY_PEER, Exposure.SLOT_LEADER):
        return base_severity(f)
    if not f.scopes:
        return Severity.INFO   # the divergence occurs on no network at any version stated
    return max((scoped(f, sc) for sc in f.scopes), key=RANK.index)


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


PRODUCTION = (Exposure.ANY_PEER, Exposure.SLOT_LEADER)


def load_networks(path: str) -> tuple[str, list[Network]]:
    """The network table: each network's kind, first and current protocol major, as of a date."""
    with open(path, encoding="utf-8") as f:
        table = json.load(f)
    if not table.get("as_of") or not table.get("source"):
        raise Invalid(f"{path}: the network table states `as_of` and `source`")
    nets = []
    for n in table["networks"]:
        kind = enum(NetworkKind, n["kind"], f"{path} {n.get('name')}.kind")
        current = n.get("current_major")
        if (kind is NetworkKind.DEVNET) != (current is None):
            raise Invalid(f"{path}: {n['name']}: a devnet has no current major; every other network has one")
        nets.append(Network(n["name"], kind, n["first_major"], current))
    return table["as_of"], nets


def parse_applies(record: dict, where: str) -> list[Range]:
    a = record["applies"]
    if not a.get("basis"):
        raise Invalid(f"{where}: `applies` cites its `basis` (the source of each bound)")
    ranges = []
    for i, r in enumerate(a.get("ranges") or []):
        kinds = frozenset(enum(NetworkKind, k, f"{where} applies.ranges[{i}].networks") for k in r.get("networks") or [])
        if not kinds or "low" not in r:
            raise Invalid(f"{where}: applies.ranges[{i}] names `low` and its `networks`")
        if r.get("high") is not None and r["high"] < r["low"]:
            raise Invalid(f"{where}: applies.ranges[{i}] ends before it starts")
        ranges.append(Range(r["low"], r.get("high"), kinds))
    if not ranges:
        raise Invalid(f"{where}: `applies` has at least one range")
    return ranges


def parse(record: dict, where: str, networks: list[Network]) -> Finding:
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
    production = exposure in PRODUCTION and d is not Divergence.UNSUPPORTED
    if production != ("applies" in record):
        raise Invalid(f"{where}: `applies` is given exactly when a peer or a slot leader triggers the finding")
    found = frozenset(scopes(parse_applies(record, where), networks)) if production else None
    if (exposure is Exposure.HISTORICAL_CHAIN or (found is not None and Scope.PAST in found)) and history is None:
        raise Invalid(f"{where}: a HistoricalChain exposure, or a finding at majors a network has passed, states "
                      "its `history`")
    if history is not None and not production and exposure is not Exposure.HISTORICAL_CHAIN:
        raise Invalid(f"{where}: `history` belongs to a HistoricalChain exposure or a peer or slot-leader trigger")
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
    return Finding(record["id"], d, exposure, bound, history, coverage, basis, bool(record.get("producing")), role,
                   found)


def windows(record: dict, f: Finding, networks: list[Network]) -> list[dict]:
    if f.scopes is None:
        return []
    ranges = parse_applies(record, "")
    out = []
    for n in networks:
        ws = windows_of(ranges, n)
        row = {"network": n.name, "windows": sorted(w.value for w in ws)}
        if Window.LIVE in ws and n.current is not None and (end := live_until(ranges, n)) is not None:
            row["until_major"] = end   # live now, and ends when the network passes this major
        if Window.FUTURE in ws:
            row["from_major"] = min(r.low for r in ranges if n.kind in r.kinds and r.low > n.current)
        out.append(row)
    return out


def classify(record: dict, where: str, networks: list[Network]) -> dict:
    f = parse(record, where, networks)
    return {"id": f.id, "node": record["node"], "role": f.role.value, "divergence": f.divergence.value,
            "scope": sorted(s.value for s in f.scopes) if f.scopes is not None else None,
            "history": f.history.value if f.history is not None else None,
            "windows": windows(record, f, networks),
            "exposure": f.exposure.value,
            "impacts": [{"impact": i.value, "status": s.value} for i, s in impacts(f)],
            "cost": cost(f).value, "severity": severity(f).value, "disposition": disposition(f).value,
            "layer": record["layer"], "evidence": record["evidence"], "consequence": record["consequence"]}


def markdown(rows: list[dict]) -> str:
    out = ["| Finding | Node | Role | Divergence | Exposure | Where, when | Impact | Cost | Severity | Disposition | Layer, evidence |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        impact = ", ".join(i["impact"] + ("" if i["status"] == "established" else " (if)") for i in r["impacts"])
        def one(w):
            parts = []
            for kind in w["windows"]:
                parts.append(kind + (f" to {w['until_major']}" if kind == "Live" and "until_major" in w else "")
                             + (f" from {w['from_major']}" if kind == "Future" else ""))
            return w["network"] + " " + " and ".join(parts)
        when = ", ".join(one(w) for w in r["windows"] if w["windows"] != ["NotApplicable"]) or "-"
        out.append(f"| `{r['id']}` | {r['node']} | {r['role']} | {r['divergence']} | {r['exposure']} | {when} | {impact} | {r['cost']} | "
                   f"{r['severity']} | {r['disposition']} | {r['layer']}, {r['evidence']} |")
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("findings")
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--networks", default=str(Path(__file__).resolve().parent.parent / "networks.json"),
                        help="the dated network table (default: crypto/networks.json)")
    args = parser.parse_args(argv)
    rows, seen = [], set()
    try:
        as_of, networks = load_networks(args.networks)
        with open(args.findings, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("id") in seen:
                    raise Invalid(f"line {n}: duplicate id {record.get('id')!r}")
                seen.add(record.get("id"))
                rows.append(classify(record, f"line {n}", networks))
    except (Invalid, json.JSONDecodeError) as e:
        print(f"classify: {e}", file=sys.stderr)
        return 2
    if args.markdown:
        print(f"Network table as of {as_of}.\n\n" + markdown(rows))
    else:
        print("\n".join(json.dumps(r) for r in rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
