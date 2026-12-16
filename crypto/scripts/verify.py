#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Score one implementation's answers to the crypto dataset, for one or more of its evaluators.

    python3 -I crypto/scripts/verify.py crypto/dataset --release 11.2.4 \
        --actual own=out/own.jsonl [--actual native=out/native.jsonl ...] \
        --route ed25519-strict=own [--route FAMILY=EVALUATOR ...] \
        --implementation mynode [--implementation-commit SHA] [--dataset-commit SHA] [--out report.json]

An implementation may hold several evaluators of the same primitive (its own code, a native library, a second
Plutus VM with its own crypto). Each `--actual NAME=FILE` is one evaluator's answers, one JSON object per line:

    {"id": "<case id>", "outcome": "accept" | "reject" | "malformed" | "unsupported" | "error", ...outputs}

`--route FAMILY=EVALUATOR` names the evaluator whose verdict the implementation's production path uses for that
family: that evaluator alone is scored for the family. An unrouted family is scored only if exactly one evaluator
answered it. Every other evaluator's answers are compared with the expectations and with the routed evaluator's,
and every case on which two evaluators of the same implementation disagree is listed under `internal_divergence`:
an implementation whose evaluators can be chosen by configuration can disagree with itself.

`--release` selects the reference release the expectations are taken for. By default only the cases observed on it
are scored (`releases`); `--include-inferred` adds those argued for it without observation (`inferred_releases`).
Any other case is `not_applicable` and is not counted.

A family that more than one evaluator answers must be routed, or scoring stops with exit code 2.

A case is met when the outcome is the expected one and, for an accepted case, every expected output field
(`output`, `alpha`, `signable`, `leader`, ...) is equal; hex is compared case-insensitively. `diagnostics` and
`reason` are informational and never scored. `unsupported` and `error` always fail. A missing answer fails.
An answer for an id the dataset does not hold, a malformed line, a duplicate id, or a release with no case to score
stops scoring with exit code 2.
Exit code 0: every scored case met; 1: some failed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

OUTCOMES = {"accept", "reject", "malformed", "unsupported", "error"}
UNSCORED = {"outcome", "diagnostics", "reason"}


class Refused(ValueError):
    pass


def load_dataset(root: Path) -> tuple[dict, dict[str, dict]]:
    manifest = json.loads((root / "manifest.json").read_text())
    cases: dict[str, dict] = {}
    for family, entry in manifest["families"].items():
        data = (root / entry["file"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise Refused(f"{entry['file']}: sha256 differs from the manifest")
        for line in data.decode().splitlines():
            c = json.loads(line)
            if c["id"] in cases:
                raise Refused(f"{entry['file']}: duplicate case id {c['id']}")
            cases[c["id"]] = c
    return manifest, cases


def load_actual(path: Path, known: dict[str, dict]) -> dict[str, dict]:
    answers: dict[str, dict] = {}
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError as e:
            raise Refused(f"{path}:{n}: not JSON ({e})")
        if not isinstance(a, dict) or a.get("outcome") not in OUTCOMES or not isinstance(a.get("id"), str):
            raise Refused(f"{path}:{n}: needs a string id and an outcome in {sorted(OUTCOMES)}")
        if a["id"] not in known:
            raise Refused(f"{path}:{n}: unknown case id {a['id']}")
        if a["id"] in answers:
            raise Refused(f"{path}:{n}: duplicate case id {a['id']}")
        answers[a["id"]] = a
    return answers


def norm(value):
    """Hex compares case-insensitively; every other value compares with its JSON type, so that 1 is not `true`."""
    return (type(value).__name__, value.lower() if isinstance(value, str) else value)


def judge(case: dict, answer: dict | None) -> bool | str:
    if answer is None:
        return "no answer"
    expected = case["expected"]
    if answer["outcome"] in ("unsupported", "error"):
        return f"{answer['outcome']}: {answer.get('reason', '')}".strip()
    if answer["outcome"] != expected["outcome"]:
        return f"outcome {answer['outcome']}, expected {expected['outcome']}"
    if expected["outcome"] != "accept":
        return True
    for key, value in expected.items():
        if key in UNSCORED:
            continue
        if norm(answer.get(key)) != norm(value):
            return f"{key} {answer.get(key)!r}, expected {value!r}"
    return True


def same_answer(a: dict | None, b: dict | None) -> bool:
    if a is None or b is None:
        return a is b
    keys = (set(a) | set(b)) - {"id", "reason", "diagnostics"}
    return all(norm(a.get(k)) == norm(b.get(k)) for k in keys)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", type=Path)
    ap.add_argument("--release", required=True)
    ap.add_argument("--actual", action="append", default=[], metavar="EVALUATOR=FILE", required=True)
    ap.add_argument("--route", action="append", default=[], metavar="FAMILY=EVALUATOR")
    ap.add_argument("--include-inferred", action="store_true")
    ap.add_argument("--implementation", default="actual")
    ap.add_argument("--implementation-commit")
    ap.add_argument("--dataset-commit")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    manifest, cases = load_dataset(args.dataset)
    evaluators: dict[str, dict[str, dict]] = {}
    for spec in args.actual:
        name, _, path = spec.partition("=")
        if not name or not path or name in evaluators:
            raise Refused(f"--actual {spec}: give EVALUATOR=FILE once per evaluator")
        evaluators[name] = load_actual(Path(path), cases)
    routes: dict[str, str] = {}
    for spec in args.route:
        family, _, name = spec.partition("=")
        if family not in manifest["families"] or name not in evaluators:
            raise Refused(f"--route {spec}: unknown family or evaluator")
        routes[family] = name

    def applies(c: dict) -> bool:
        return args.release in c["releases"] or (args.include_inferred and args.release in c["inferred_releases"])

    applicable = {cid: c for cid, c in cases.items() if applies(c)}
    if not applicable:
        raise Refused(f"no case is {'observed or inferred' if args.include_inferred else 'observed'} for release "
                      f"{args.release}{'' if args.include_inferred else '; --include-inferred adds the inferred ones'}")
    for family in manifest["families"]:
        answering = {n for n, a in evaluators.items()
                     if any(cid in a for cid, c in applicable.items() if c["family"] == family)}
        if len(answering) > 1 and family not in routes:
            raise Refused(f"{family} is answered by {sorted(answering)}: name its production evaluator with --route")
    results = {name: {cid: judge(c, answers.get(cid)) for cid, c in applicable.items()
                      if any(cid in a for a in evaluators.values()) or name == routes.get(c["family"])}
               for name, answers in evaluators.items()}
    summary: dict[str, dict] = {}
    for family in manifest["families"]:
        ids = [cid for cid, c in applicable.items() if c["family"] == family]
        answering = sorted(n for n, a in evaluators.items() if any(cid in a for cid in ids))
        routed = routes.get(family) or (answering[0] if len(answering) == 1 else None)
        per = {n: {"met": sum(results[n].get(cid) is True for cid in ids), "total": len(ids)} for n in answering}
        # Two evaluators diverge on a case when both answered it and the answers differ; a missing answer is
        # a failure of that evaluator, not a divergence.
        divergent = [cid for cid in ids
                     if len({json.dumps({k: norm(v) for k, v in sorted(evaluators[n][cid].items())
                                         if k not in ("id", "reason", "diagnostics")})
                             for n in answering if cid in evaluators[n]}) > 1]
        summary[family] = {"cases": len(ids), "not_applicable": manifest["families"][family]["cases"] - len(ids),
                           "scored_evaluator": routed,
                           "met": per[routed]["met"] if routed in per else 0,
                           "by_evaluator": per, "internal_divergence": divergent}
    scored = [s for s in summary.values() if s["cases"]]
    report = {
        "version": "0.1-draft", "scenario": "crypto", "release": args.release,
        "include_inferred": args.include_inferred,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "implementation": {"name": args.implementation, "commit": args.implementation_commit},
        "dataset": {"commit": args.dataset_commit, "imported_from": manifest.get("imported_from"),
                    "manifest_sha256": hashlib.sha256((args.dataset / "manifest.json").read_bytes()).hexdigest()},
        "evaluators": sorted(evaluators), "routes": routes, "summary": summary, "results": results,
    }
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(text)
    width = max(len(f) for f in summary)
    for family, s in summary.items():
        if s["cases"]:
            note = f"  ({len(s['internal_divergence'])} cases on which its evaluators disagree)" \
                if s["internal_divergence"] else ""
            print(f"{family:<{width}}  {s['met']:>5}/{s['cases']:<5} by {s['scored_evaluator']}{note}")
        else:
            print(f"{family:<{width}}  no case for {args.release}{'' if args.include_inferred else ' observed'}"
                  f" ({s['not_applicable']} not applicable)")
    failed = any(s["met"] != s["cases"] for s in scored)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        sys.exit(2)
