#!/usr/bin/env python3
"""Offline synthetic contracts: no real mailbox, firewall, network or credentials."""
import pathlib
import sys
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from genietto.planner import Proposal, Snapshot, plan
from genietto.domain_plans import CATALOGS, domain_snapshot, review, revalidate
from genietto.filter_trace import Chain, Rule, trace
from genietto.feedback import Feedback, feedback_summary, MAX_AGE

SCOPE = "1" * 64
REV = "2" * 64


def all_facts(domain):
    return {f: True for p in CATALOGS[domain] for f in p.guards}


class PlannerTests(unittest.TestCase):
    def test_domain_and_scope_isolation(self):
        snap = domain_snapshot("mailguard", SCOPE, REV, all_facts("mailguard"))
        for domain, scope, revision in (("iptm", SCOPE, REV),
                                        ("mailguard", "3"*64, REV),
                                        ("mailguard", SCOPE, "4"*64)):
            res = revalidate(snap, domain, scope, revision)
            self.assertFalse(res["ready"])
            self.assertEqual(res["reason"], "stale_or_wrong_scope")
        with self.assertRaises(ValueError):
            domain_snapshot("mailguard", SCOPE, REV, {"dns_verified": True})

    def test_exhaustive_catalog_selections(self):
        for domain, catalog in CATALOGS.items():
            facts = all_facts(domain)
            for mask in range(1 << len(catalog)):
                chosen = tuple(p.id for i, p in enumerate(catalog) if mask & (1 << i))
                result = review(domain, SCOPE, REV, facts, chosen)
                expected = bool(chosen) and all(
                    set(p.requires) <= set(chosen) and not set(p.conflicts) & set(chosen)
                    for p in catalog if p.id in chosen)
                self.assertEqual(result["ready"], expected, (domain, chosen))
                if expected:
                    self.assertEqual(set(result["order"]), set(chosen))
                    for p in catalog:
                        if p.id in chosen:
                            for dep in p.requires:
                                self.assertLess(result["order"].index(dep),
                                                result["order"].index(p.id))
                else:
                    self.assertEqual(result["order"], ())

    def test_missing_false_and_invalid_evidence(self):
        for domain, catalog in CATALOGS.items():
            for p in catalog:
                chosen = (p.id,) + p.requires
                for guard in p.guards:
                    for val in (None, False):
                        facts = all_facts(domain)
                        facts[guard] = val
                        result = review(domain, SCOPE, REV, facts, chosen)
                        self.assertFalse(result["ready"], (domain, p.id, guard, val))
                        row = next(r for r in result["rows"] if r["id"] == p.id)
                        self.assertIn(guard, row["unknown" if val is None else "failed"])
        with self.assertRaises(ValueError):
            review("iptm", SCOPE, REV, {"equivalence_proven": 1})
        with self.assertRaises(ValueError):
            review("iptm", SCOPE, REV, {}, ("invented",))
        with self.assertRaises(ValueError):
            review("iptm", SCOPE, REV, {}, ("review_dns", "review_dns"))

    def test_preselection_and_mail_veto(self):
        res = review("iptm", SCOPE, REV, all_facts("iptm"))
        self.assertEqual(res["preselected"], ("compact_wireguard",))
        self.assertFalse(res["ready"])
        for guard in ("equivalence_proven", "critical_paths_verified", "wireguard_verified"):
            facts = all_facts("iptm")
            facts.pop(guard)
            self.assertEqual(review("iptm", SCOPE, REV, facts)["preselected"], ())
        facts = all_facts("mailguard")
        selected = ("review_spam_campaign", "review_spam_move")
        self.assertTrue(review("mailguard", SCOPE, REV, facts, selected)["ready"])
        for gate in ("ham_veto_clear", "allowlist_veto_clear", "simulation_off",
                     "explicit_opt_in", "move_state_reconciled", "provider_uid_valid"):
            facts = all_facts("mailguard")
            facts[gate] = False
            res = review("mailguard", SCOPE, REV, facts, selected)
            self.assertFalse(res["ready"])
            self.assertEqual(res["preselected"], ())

    def test_cycle_and_asymmetric_conflict(self):
        s = Snapshot("iptm", SCOPE, REV, ())
        def run(proposals):
            return plan(s, proposals, ("a", "b"),
                        domain="iptm", scope=SCOPE, revision=REV)
        self.assertFalse(run((Proposal("a","g","low",requires=("b",)),
                              Proposal("b","g","low",requires=("a",))))["ready"])
        self.assertFalse(run((Proposal("a","g","low"),
                              Proposal("b","g","low",conflicts=("a",))))["ready"])
        with self.assertRaises(ValueError):
            run((Proposal("a","g","low",equivalent=True), Proposal("b","g","low")))

    def test_iptm_deduction_explains_cycles_and_shadowing(self):
        from genietto.iptm_deduction import enrich_plan

        s = Snapshot("iptm", SCOPE, REV, ())
        proposals = (
            Proposal("a", "g", "low", ("f1",), requires=("b",)),
            Proposal("b", "g", "low", ("f2",), requires=("a",)),
            Proposal("c", "g", "low", ("f3",), requires=("a",)),
        )
        result = plan(s, proposals, ("a", "b", "c"),
                      domain="iptm", scope=SCOPE, revision=REV)
        self.assertIn(("", "unresolved_dependencies"), result["errors"])
        enriched = enrich_plan(result, proposals)
        self.assertNotIn(("", "unresolved_dependencies"), enriched["errors"])
        self.assertIn(("a,b", "unresolved_dependencies"), enriched["errors"])
        rows = {r["id"]: r for r in enriched["rows"]}
        self.assertEqual(rows["a"]["shadowed"], ("b",))
        self.assertEqual(rows["b"]["shadowed"], ("a",))
        self.assertEqual(rows["c"]["shadowed"], ("a", "b"))
        for key in ("ready", "order", "preselected", "domain", "scope", "revision"):
            self.assertEqual(enriched[key], result[key])
        missing = plan(s, proposals, ("c",),
                       domain="iptm", scope=SCOPE, revision=REV)
        kept = enrich_plan(missing, proposals)
        self.assertIn(("", "unresolved_dependencies"), kept["errors"])



class FilterTraceTests(unittest.TestCase):
    def test_jump_return_and_policy(self):
        graph = (Chain("INPUT","DROP",(Rule(True,"JUMP","USER"),Rule(True,"ACCEPT"))),
                 Chain("USER","RETURN",(Rule(False,"DROP"),Rule(True,"RETURN"))))
        self.assertEqual(trace(graph,"INPUT")["verdict"], "ACCEPT")
        graph = (Chain("INPUT","DROP",(Rule(True,"JUMP","USER"),)),
                 Chain("USER","RETURN",()))
        self.assertEqual(trace(graph,"INPUT")["verdict"], "DROP")

    def test_unknown_and_cycles(self):
        for rule in (Rule(None,"ACCEPT"), Rule(True,"MARK"), Rule(True,"JUMP","MISSING")):
            graph = (Chain("INPUT","DROP",(rule,Rule(True,"ACCEPT"))),)
            self.assertEqual(trace(graph,"INPUT")["verdict"], "UNKNOWN")
        graph = (Chain("INPUT","DROP",(Rule(True,"JUMP","A"),)),
                 Chain("A","RETURN",(Rule(True,"JUMP","A"),)))
        self.assertEqual(trace(graph,"INPUT")["reason"],"cycle_or_depth_limit")
        with self.assertRaises(ValueError):
            trace((Chain("INPUT","DROP",(Rule(1,"ACCEPT"),)),),"INPUT")

    def test_first_terminal_and_unmatched_unknown_target(self):
        graph = (Chain("FORWARD","DROP",(Rule(False,"OPAQUE"),
                     Rule(True,"REJECT"),Rule(True,"ACCEPT"))),)
        self.assertEqual(trace(graph,"FORWARD")["verdict"],"REJECT")



class FeedbackTests(unittest.TestCase):
    def test_isolation_and_advisory_only(self):
        def event(n, outcome, revision=REV, domain="mailguard", scope=SCOPE, stamp=100):
            return Feedback(domain, scope, revision, ("%064x" % n), "review_spam_move", outcome, stamp)
        rows = (event(1,"confirmed"), event(2,"corrected_ham", "3"*64))
        summary = feedback_summary(rows, domain="mailguard", scope=SCOPE, revision=REV, now=101)
        self.assertTrue(summary["advisory_only"])
        self.assertTrue(summary["rows"]["review_spam_move"]["caution"])
        self.assertEqual(summary["historical"], 1)
        for invalid in ((event(1,"confirmed"),event(1,"confirmed")),
                        (event(3,"rollback"),),
                        (event(4,"confirmed",scope="4"*64),),
                        (event(5,"confirmed",domain="iptm"),)):
            with self.assertRaises(ValueError):
                feedback_summary(invalid,domain="mailguard",scope=SCOPE,revision=REV,now=101)
        summary=feedback_summary((event(6,"confirmed",stamp=0),),
                                 domain="mailguard",scope=SCOPE,revision=REV,now=MAX_AGE+1)
        self.assertEqual(summary["expired"],1)
        self.assertEqual(summary["rows"],{})

if __name__ == "__main__":
    unittest.main(verbosity=2)
