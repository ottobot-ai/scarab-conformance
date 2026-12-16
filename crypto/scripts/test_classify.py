# SPDX-License-Identifier: Apache-2.0
"""The classification is total: every combination of the enumerations yields an impact, a severity and a
disposition, and a finding that states a derived class is refused."""
import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import classify as c  # noqa: E402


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
            c.parse({**base, "exposure": "SlotLeader", "path": ["f:1"], "severity": "High"}, "t")
        with self.assertRaises(c.Invalid):
            c.parse({**base, "exposure": "SlotLeader"}, "t")
        with self.assertRaises(c.Invalid):
            c.parse({**base, "exposure": "Bounded", "path": ["f:1"], "bound": {"kind": "Genesis"}}, "t")
        with self.assertRaises(c.Invalid):
            c.parse({**base, "exposure": "Unknown"}, "t")
        with self.assertRaises(c.Invalid):
            c.parse({**{k: v for k, v in base.items() if k != "role"}, "exposure": "SlotLeader", "path": ["f:1"]}, "t")
        self.assertIs(c.parse({**base, "exposure": "SlotLeader", "path": ["f:1"]}, "t").role, c.Role.RELAY)


if __name__ == "__main__":
    unittest.main()
