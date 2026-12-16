# SPDX-License-Identifier: Apache-2.0
"""The classification is total: every combination of the enumerations yields an impact, a severity and a
disposition, and a finding that states a derived class is refused."""
import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import classify as c  # noqa: E402


NETS = [c.Network("mainnet", c.NetworkKind.MAINNET, 0, 11),
        c.Network("preview", c.NetworkKind.PUBLIC_TESTNET, 6, 11),
        c.Network("devnet", c.NetworkKind.DEVNET, 0, None)]
ALL = ["Mainnet", "PublicTestnet", "Devnet"]
LIVE = {"applies": {"ranges": [{"low": 7, "high": None, "networks": ALL}], "basis": "b"}}
PAST = {"applies": {"ranges": [{"low": 2, "high": 6, "networks": ["Mainnet"]}], "basis": "b"}}


class TotalTest(unittest.TestCase):
    def test_every_combination_is_classified(self):
        for d, e, b, h, cov, basis, producing, role in itertools.product(
                c.Divergence, c.Exposure, [None, *c.Bound], [None, *c.History], [None, *c.Coverage],
                c.ReferenceBasis, [False, True], c.Role):
            if (d is c.Divergence.UNSUPPORTED) != (cov is not None):
                continue
            if (e is c.Exposure.BOUNDED) != (b is not None) or (e is c.Exposure.HISTORICAL_CHAIN) != (h is not None):
                continue
            f = c.Finding("x", d, e, b, h, cov, basis, producing, role)
            self.assertTrue(c.impacts(f))
            self.assertIsInstance(c.severity(f), c.Severity)
            self.assertIsInstance(c.disposition(f), c.Disposition)
            self.assertIsInstance(c.cost(f), c.Cost)
            for n in range(1, len(c.Scope) + 1):   # every non-empty set of scopes, for a production trigger
                for sc in itertools.combinations(c.Scope, n):
                    self.assertIsInstance(c.severity(c.replace(f, scopes=frozenset(sc))), c.Severity)

    def test_divergence_from_outcomes(self):
        O = c.Outcome
        self.assertIs(c.divergence(O.ACCEPT, O.REJECT, None), c.Divergence.ACCEPTS_INVALID)
        self.assertIs(c.divergence(O.MALFORMED, O.ACCEPT, None), c.Divergence.REJECTS_VALID)
        self.assertIs(c.divergence(O.REJECT, O.MALFORMED, None), c.Divergence.REFUSAL_KIND)
        self.assertIs(c.divergence(O.ACCEPT, O.ACCEPT, "output"), c.Divergence.WRONG_OUTPUT)
        with self.assertRaises(ValueError):
            c.divergence(O.ACCEPT, O.ACCEPT, None)

    def test_a_slot_leader_split_is_high_and_a_peer_split_critical(self):
        split = dict(divergence=c.Divergence.ACCEPTS_INVALID, bound=None, history=None, coverage=None,
                     basis=c.ReferenceBasis.NORMATIVE, producing=False)
        self.assertIs(c.severity(c.Finding("a", exposure=c.Exposure.SLOT_LEADER, **split)), c.Severity.HIGH)
        self.assertIs(c.severity(c.Finding("b", exposure=c.Exposure.ANY_PEER, **split)), c.Severity.CRITICAL)

    def test_a_node_that_forges_nothing_diverges_alone_one_step_lower(self):
        split = dict(divergence=c.Divergence.REJECTS_VALID, bound=None, history=None, coverage=None,
                     basis=c.ReferenceBasis.NORMATIVE, producing=False)
        for role in (c.Role.RELAY, c.Role.FOLLOWER):
            leader = c.Finding("a", exposure=c.Exposure.SLOT_LEADER, role=role, **split)
            self.assertIs(c.severity(leader), c.Severity.MEDIUM)
            self.assertEqual(c.impacts(leader), [(c.Impact.VIEW_REJECTS_VALID, c.Status.ESTABLISHED),
                                                 (c.Impact.SPLIT_REJECTS_VALID, c.Status.CONDITIONAL)])
            peer = c.Finding("b", exposure=c.Exposure.ANY_PEER, role=role, **split)
            self.assertIs(c.severity(peer), c.Severity.HIGH)
            self.assertIs(c.disposition(leader), c.Disposition.FIX_NODE)

    def test_a_reference_quirk_goes_upstream(self):
        f = c.Finding("k", c.Divergence.REJECTS_VALID, c.Exposure.BOUNDED, c.Bound.GENESIS, None, None,
                      c.ReferenceBasis.REFERENCE_QUIRK, False)
        self.assertIs(c.disposition(f), c.Disposition.DISCUSS_UPSTREAM)
        self.assertIn((c.Impact.SPLIT_REJECTS_VALID, c.Status.CONDITIONAL), c.impacts(f))

    def test_a_stated_class_or_missing_evidence_is_refused(self):
        base = {"id": "x", "node": "n", "node_commit": "0", "cases": [], "layer": "primitive",
                "evidence": "observed", "reference_basis": "Normative", "consequence": "",
                "role": "Relay", "role_basis": "no forging code at the commit",
                "observed": {"node": "accept", "reference": "reject"}}
        with self.assertRaises(c.Invalid):
            c.parse({**base, **LIVE, "exposure": "SlotLeader", "path": ["f:1"], "severity": "High"}, "t", NETS)
        with self.assertRaises(c.Invalid):
            c.parse({**base, **LIVE, "exposure": "SlotLeader"}, "t", NETS)
        with self.assertRaises(c.Invalid):
            c.parse({**base, "exposure": "Bounded", "path": ["f:1"], "bound": {"kind": "Genesis"}}, "t", NETS)
        with self.assertRaises(c.Invalid):
            c.parse({**base, "exposure": "Unknown"}, "t", NETS)
        with self.assertRaises(c.Invalid):
            c.parse({**{k: v for k, v in base.items() if k != "role"}, **LIVE, "exposure": "SlotLeader", "path": ["f:1"]},
                    "t", NETS)
        with self.assertRaises(c.Invalid):   # a production trigger states when and where it occurs
            c.parse({**base, "exposure": "SlotLeader", "path": ["f:1"]}, "t", NETS)
        with self.assertRaises(c.Invalid):   # and a range in the past needs the history
            c.parse({**base, **PAST, "exposure": "SlotLeader", "path": ["f:1"]}, "t", NETS)
        # a live finding may state its history ahead of a refresh that makes its range past
        self.assertIs(c.parse({**base, **LIVE, "exposure": "SlotLeader", "path": ["f:1"],
                               "history": {"status": "Unchecked"}}, "t", NETS).history, c.History.UNCHECKED)
        with self.assertRaises(c.Invalid):
            c.parse({**base, "exposure": "ApiOnly", "path": ["f:1"], "history": {"status": "Unchecked"}}, "t", NETS)
        self.assertIs(c.parse({**base, **LIVE, "exposure": "SlotLeader", "path": ["f:1"]}, "t", NETS).role, c.Role.RELAY)

    def test_windows_follow_the_network_table(self):
        W = c.Window
        r = [c.Range(7, 11, frozenset(c.NetworkKind))]
        main, test, dev = NETS
        at = lambda ranges, first, current, kind=c.NetworkKind.MAINNET: c.windows_of(ranges, c.Network("n", kind, first, current))
        self.assertEqual(c.windows_of(r, main), {W.LIVE})
        self.assertEqual(at(r, 0, 12), {W.HISTORICAL})
        self.assertEqual(at(r, 0, 6), {W.FUTURE})
        self.assertEqual(at(r, 12, 13, c.NetworkKind.PUBLIC_TESTNET), {W.NOT_APPLICABLE})
        self.assertEqual(c.windows_of(r, dev), {W.LIVE})
        testnets = [c.Range(9, 11, frozenset({c.NetworkKind.PUBLIC_TESTNET}))]
        self.assertEqual(c.windows_of(testnets, main), {W.NOT_APPLICABLE})
        self.assertEqual(c.scopes(testnets, NETS), {c.Scope.PUBLIC_TESTNETS})
        every = frozenset(c.NetworkKind)
        split = [c.Range(7, 8, every), c.Range(9, 11, frozenset({c.NetworkKind.PUBLIC_TESTNET})), c.Range(12, None, every)]
        self.assertEqual(c.windows_of(split, main), {W.HISTORICAL, W.FUTURE})   # passed, and again from 12
        self.assertIsNone(c.live_until(split, test))                             # 9-11 runs on into 12-
        self.assertEqual(c.live_until(r, main), 11)
        self.assertEqual(c.live_until([c.Range(7, 11, every), c.Range(12, 13, every)], main), 13)

    def test_severity_is_scoped_by_where_the_finding_occurs(self):
        f = c.Finding("x", c.Divergence.REJECTS_VALID, c.Exposure.SLOT_LEADER, None, None, None,
                      c.ReferenceBasis.NORMATIVE, False, c.Role.BLOCK_PRODUCER)
        at = lambda *sc, h=None: c.severity(c.replace(f, scopes=frozenset(sc), history=h))
        self.assertIs(c.severity(f), c.Severity.HIGH)                       # no ranges stated: unscoped
        wrong = lambda h: c.severity(c.replace(f, divergence=c.Divergence.WRONG_OUTPUT, history=h,
                                               scopes=frozenset({c.Scope.PAST})))
        self.assertIs(wrong(c.History.PRESENT), c.Severity.MEDIUM)         # as RejectsValid: replay cannot pass it
        invalid = c.replace(f, divergence=c.Divergence.ACCEPTS_INVALID, history=c.History.PRESENT,
                            scopes=frozenset({c.Scope.PAST}))
        self.assertIs(c.severity(invalid), c.Severity.LOW)                 # history holds only valid data
        self.assertIs(at(c.Scope.MAINNET, c.Scope.PUBLIC_TESTNETS), c.Severity.HIGH)
        self.assertIs(at(c.Scope.PUBLIC_TESTNETS), c.Severity.MEDIUM)
        self.assertIs(at(c.Scope.DEVNET_OR_FUTURE), c.Severity.LOW)
        self.assertIs(at(c.Scope.PAST, h=c.History.PRESENT), c.Severity.MEDIUM)
        self.assertIs(at(c.Scope.PAST, h=c.History.ABSENT), c.Severity.LOW)
        self.assertIs(at(c.Scope.PAST, h=c.History.UNCHECKED), c.Severity.UNRATED)
        self.assertIs(at(), c.Severity.INFO)


if __name__ == "__main__":
    unittest.main()
