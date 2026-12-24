#!/usr/bin/env python3
"""Exercise the development adapters against the real existing runtime APIs.

Only temporary fixture database and synthetic rules; no provider/network or
gateway commands. The historical runtime files are not changed.
"""
import argparse
import atexit
import importlib.util
import json
import pathlib
import sys
import tempfile
import types
import zipfile
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]


def materialize_legacy():
    """Rebuild the retired 4.0.1/4.4.11 layout from the consolidated index."""
    index = json.loads((ROOT / 'mailguard/sources/INDEX.json').read_text())['versions']
    holder = tempfile.TemporaryDirectory(prefix='genietto-legacy-')
    atexit.register(holder.cleanup)
    base = pathlib.Path(holder.name) / 'mailguard'
    for version, relative in (('4.0.1', '4.0.1'), ('4.4.11', '4.4.11')):
        for entry in index[version]:
            data = (ROOT / 'mailguard/sources' / entry['dest']).read_bytes()
            target = base / relative / entry['source']
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    return base


LEGACY = materialize_legacy()
sys.path[:0] = [str(LEGACY / '4.4.11'), str(ROOT), str(ROOT / "extensions")]
from genietto.iptm_runtime_adapters import iptm_comparison, ComparisonSession
from genietto.runtime_adapters import mailguard_account_review
from genietto.advisory_checkpoint import AdvisoryCheckpoint
import operator_insights as iptm
import test_spam_4411 as mg_fixture

KEY = bytes(range(32))
NAT = """*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
COMMIT
"""
FILTER = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:SERVICES - [0:0]
-A INPUT -j SERVICES
-A SERVICES -p tcp --dport 443 -j ACCEPT
COMMIT
"""
PACKET = {"chain":"INPUT", "src":"192.0.2.2", "dst":"192.0.2.1",
          "proto":"tcp", "port":443, "sport":40000, "in":"bond0", "out":""}


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def iptm_tests():
    before = NAT + FILTER
    cases = (("web", "accept", PACKET),)
    kw = dict(key=KEY, gateway_id="test", local_ips=("192.0.2.1",))
    result = iptm_comparison(iptm, before, before, cases, **kw)
    check(result["scenarios"][0]["state"] == "unchanged_sample", result)
    check(not result["plan"]["preselected"], "sample cannot prove equivalence")
    after = before.replace("--dport 443 -j ACCEPT", "--dport 443 -j DROP")
    result = iptm_comparison(iptm, before, after, cases, **kw)
    check(result["scenarios"][0]["state"] == "regression", result)
    row = next(r for r in result["plan"]["rows"] if r["id"] == "compact_wireguard")
    check("critical_paths_verified" in row["failed"], "regression veto")
    unknown = before.replace("-p tcp --dport 443", "-m set --match-set TEST src")
    result = iptm_comparison(iptm, before, unknown, cases, **kw)
    check(result["scenarios"][0]["state"] == "unknown", result)
    check("192.0.2." not in json.dumps(result), "no packet address in result")
    try:
        iptm_comparison(iptm, before, before, cases*13, **kw)
    except ValueError:
        pass
    else:
        raise AssertionError("bounded scenarios")
    # Exact same advisory output, less repeated work on a changed draft.
    session = ComparisonSession()
    with patch.object(iptm, "replay_filter", wraps=iptm.replay_filter) as replay:
        first = iptm_comparison(iptm, before, after, cases, session=session, **kw)
        check(replay.call_count == 2, "initial comparison evaluates both rulesets")
        replay.reset_mock()
        second = iptm_comparison(iptm, before, after, cases, session=session, **kw)
        check(first == second and replay.call_count == 1, "baseline reuse")
        replay.reset_mock()
        fresh = iptm_comparison(iptm, before, after, cases, session=session,
                                evidence={"TEST|192.0.2.2": True}, **kw)
        check(first["scenarios"] == fresh["scenarios"] and replay.call_count == 2,
              "changed evidence invalidates cache")
        check(first["scope"] == fresh["scope"] and first["revision"] != fresh["revision"]
              and fresh["plan"]["revision"] == fresh["revision"],
              "changed evidence invalidates advisory revision")
    with tempfile.TemporaryDirectory(prefix="genietto-checkpoint-") as directory:
        with AdvisoryCheckpoint(directory, enabled=True, build_digest="a"*64) as checkpoint:
            stored = iptm_comparison(iptm, before, after, cases, checkpoint=checkpoint, **kw)
        with patch.object(iptm, "replay_filter", wraps=iptm.replay_filter) as replay:
            with AdvisoryCheckpoint(directory, enabled=True, resume=True,
                                    build_digest="a"*64) as checkpoint:
                restored = iptm_comparison(iptm, before, after, cases, checkpoint=checkpoint, **kw)
                check(checkpoint.status == "resumed", "persistent checkpoint resumed")
            check(stored == restored and replay.call_count == 0, "no repeat after exact checkpoint")
    packet = iptm.simulation_packet(dict(PACKET, confirm=True))
    with patch.object(iptm, "replay_filter", wraps=iptm.replay_filter) as replay:
        pair = iptm.simulate_pair(before, before, packet, {}, ["192.0.2.1"])
        check(pair["live"] == pair["draft"] and replay.call_count == 1,
              "identical manual rulesets evaluated once")
        replay.reset_mock()
        pair = iptm.simulate_pair(before, after, packet, {}, ["192.0.2.1"])
        check(pair["live"] != pair["draft"] and replay.call_count == 2,
              "different rulesets independently evaluated")
    for membership in ({}, {"TEST|192.0.2.2": False}):
        with patch.object(iptm, "bounded_output", return_value=("ok", before)), \
             patch.object(iptm, "read_draft", return_value=after), \
             patch.object(iptm, "current_local_ips", return_value=["192.0.2.1"]), \
             patch.object(iptm, "current_nonether", return_value=[]), \
             patch.object(iptm, "sample_ipsets", return_value=membership), \
             patch.object(iptm, "isolated_sample", side_effect=lambda d, **kw:
                          iptm.simulate_pair(d["rules"], d["draft"], d["simulate"],
                                             d["evidence"], d["local_ips"], d["nonether"])) as worker, \
             patch.object(iptm, "asave") as save:
            check(iptm.simulate_manual(dict(PACKET, confirm=True))["ok"], "manual result")
            check(worker.call_count == (2 if membership else 1),
                  "second isolated worker only for new evidence")
            saved = save.call_args.args[1]
            check(saved["ipset_probe_count"] == len(membership), "fresh evidence count")
            check(saved["draft"]["filter"]["verdict"] == "drop", "regression still visible")
    scenario = "INPUT|192.0.2.2|192.0.2.1|tcp|443|bond0|"
    report = {"started": 1234, "boot_id": "boot-a", "resume_after_boot": True,
              "filter_scenarios": {scenario: 1}}
    with patch.object(iptm, "replay_filter", wraps=iptm.replay_filter) as replay:
        def observe(expected_calls, raw=before, draft=after, evidence=None):
            replay.reset_mock()
            iptm.filter_observation(report, raw, evidence, draft)
            check(replay.call_count == expected_calls, ("observer replay count", expected_calls, replay.call_count))
        observe(2)
        check(report["draft_comparison"][0]["draft"] == "drop", "observer detects regression")
        report["filter_scenarios"][scenario] = 2
        observe(0, raw=before.replace(":INPUT DROP [0:0]", ":INPUT DROP [12:123]"))
        check(report["filter_replay"][0]["logs"] == 2 and report["filter_replay_reused"] == 2,
              "fresh counters with reused exact advisory verdict")
        membership = {"TEST|192.0.2.2": False}
        observe(2, evidence=membership)
        report = json.loads(json.dumps(report))
        report["boot_id"] = "boot-b"
        observe(0, evidence=membership)
        report["resume_after_boot"] = False
        observe(2, evidence=membership)
        report["boot_id"] = "boot-c"
        observe(2, evidence=membership)
        observe(0, evidence=membership)
        report["filter_replay"][0]["verdict"] = "drop"
        observe(2, evidence=membership)
        check(report["filter_replay"][0]["verdict"] == "accept", "damaged cached result discarded")
        report["filter_replay_checkpoint"]["created"] -= 86401
        observe(2, evidence=membership)
        observe(2, draft=unknown)
        check("filter_replay_checkpoint" not in report, "unknown never retained")
        observe(2, draft=unknown)
        observe(1, draft=before)
        observe(0, draft=before)
        check(report["filter_replay_reused"] == 1, "identical tables count only one saved replay")
    print("IPTM actual simulator: observer checkpoint, exact evidence, reboot opt-in, expiry and unknown handling")


def mail_tests(package):
    with tempfile.TemporaryDirectory(prefix="genietto2-mg-") as tmp:
        root = pathlib.Path(tmp)
        with zipfile.ZipFile(package) as z:
            manifest = json.loads(z.read("manifest.json"))
            version = manifest["version"]
            check(version in ("4.4.11", "4.4.12", "4.4.13", "4.4.14", "4.4.15", "4.4.16", "4.4.17", "4.4.18", "4.4.19", "4.4.20", "4.4.21", "4.4.22"), "expected candidate version")
            for name in ("mailguard.py", "mailguard_modules316.zip"):
                (root / name).write_bytes(z.read(name))
        # Historical test fixture hard-codes its own runtime version. Keep the
        # exact version assertion while exercising a supported candidate package.
        fixture = types.ModuleType("genietto_candidate_fixture")
        fixture.__file__ = str(LEGACY / "4.0.1" / "test_runtime_401.py")
        source = pathlib.Path(fixture.__file__).read_text(encoding='utf-8')
        anchor = "require(m.VERSION=='4.0.1','Runtime version')"
        check(source.count(anchor)==1, "fixture version anchor")
        source = source.replace(anchor, "require(m.VERSION=="+repr(version)+",'Runtime version')")
        exec(compile(source,fixture.__file__,"exec"),fixture.__dict__)
        m = fixture.load(root/"mailguard.py")
        check(m.VERSION==version, "runtime matches package manifest")
        m.cipher = lambda: object()
        m.encrypt = lambda v: "enc:v1:" + v
        m.decrypt = lambda v: v.removeprefix("enc:v1:")
        m.restricted_account = lambda a: False
        m.campaign_identity = lambda a: ("%064x" % a["id"])
        m.init()
        with m.db() as c:
            for aid in (1, 2):
                c.execute("""INSERT INTO accounts
                    (id,label,host,username,auth,secret,client_id,client_secret,folder,
                     threshold,online,history,enabled,active,rev)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (aid, "private-fixture-label", "imap.example.org", str(aid),
                     "password", "enc:v1:fixture", "", "", "Spam", 8, 1, 1, 1, aid-1, 10))
            c.execute("INSERT INTO move_intent(account,folder,validity,uid,kind,created) VALUES(1,'INBOX',1,1,'test',1)")
        def read(aid):
            with m.db() as c:
                c.execute("PRAGMA query_only=ON")
                c.execute("BEGIN")
                return mailguard_account_review(m, c, aid, key=KEY)
        a, b = read(1), read(2)
        check(a["scope"] != b["scope"], "account isolation")
        check("reconciliation_pending" in a["findings"], a)
        check("reconciliation_pending" not in b["findings"], b)
        check("simulation" in a["findings"] and "simulation" not in b["findings"], "mode")
        check("training_insufficient" in a["findings"], a)
        for result in (a, b):
            check(not result["plan"]["ready"] and not result["plan"]["preselected"], "no move authorization")
            rendered = json.dumps(result)
            check("private-fixture-label" not in rendered and "imap.example.org" not in rendered
                  and "enc:v1" not in rendered and '"Spam"' not in rendered, "no private metadata")
        with m.db() as c:
            check(c.execute("SELECT COUNT(*) FROM move_intent").fetchone()[0] == 1, "intent preserved")
            c.execute("UPDATE accounts SET rev=11 WHERE id=2")
        changed = read(2)
        check(changed["scope"] == b["scope"] and changed["revision"] != b["revision"], "stale revision")
        with m.db() as c:
            c.execute("BEGIN")
            try:
                mailguard_account_review(m, c, 1, key=KEY)
            except ValueError:
                pass
            else:
                raise AssertionError("reject writable connection")
        # The candidate package contains the private core; use the actual UI.
        page = m.learning_summary_v447(1)
        check("Genietto condiviso" in page and "Nessuna azione autorizzata" in page,
              "candidate advisory panel visible")
        check("Operazioni da riconciliare" in page, "per-account pending operation visible")
        print("MailGuard actual runtime: account isolation, pending intent, simulation, training, revision, read-only boundary and candidate panel")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--package", type=pathlib.Path, required=True)
    args = p.parse_args()
    import unittest
    from test_genietto_revision import RevisionTests
    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(RevisionTests))
    if not result.wasSuccessful():
        raise SystemExit(1)
    iptm_tests()
    mail_tests(args.package)
