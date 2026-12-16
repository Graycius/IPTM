"""Read-only runtime adapters for the Genietto 2 development branch.

Reuse the existing IPTM simulator and MailGuard learning/queue APIs rather
than introducing a second parser or a second classifier. No commands, IMAP
requests, writes, credentials, or apply/move decisions in this module.
"""
import hashlib
import hmac
import json
from .domain_plans import review
from .planner import _identifier

MAX_SCENARIOS = 12
MAX_RULESET = 524288
_VERDICTS = frozenset(("accept", "drop", "reject"))


def _token(key, domain, purpose, value):
    if type(key) is not bytes or not 32 <= len(key) <= 64:
        raise ValueError("invalid local scope key")
    data = json.dumps([domain, purpose, value], sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _int(value, minimum=0, maximum=2**63-1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid runtime counter")
    return value


def _bool(value):
    if type(value) is not bool:
        raise ValueError("invalid runtime flag")
    return value


def _verdict(value):
    return value if type(value) is str and value in _VERDICTS else "unknown"


class ComparisonSession:
    """Optional, sequential, in-memory memo for one trusted analysis workflow.

    Reuse only known baseline samples with identical rules, scope, topology,
    validated packet and freshly supplied IPSet evidence. Never persist or
    share between users/threads or across runtime reloads. No authorization.
    """
    def __init__(self):
        self.clear()

    def clear(self):
        self._runtime = None
        self._context = None
        self._samples = {}

    def _bind(self, runtime, scope, baseline_digest, evidence, local_ips, nonether):
        # Unknown evidence formats are still handled by the simulator itself,
        # but are deliberately excluded from memoization.
        if not callable(getattr(runtime, "prepare_simulation", None)) or any(
                type(k) is not str or len(k) > 80 or type(v) is not bool
                for k, v in evidence.items()):
            self.clear()
            return None
        context = (scope, baseline_digest, tuple(sorted(evidence.items())),
                   local_ips, nonether)
        if self._runtime is not runtime or self._context != context:
            self.clear()
            self._runtime = runtime
            self._context = context
        return self._samples


def _sample_key(packet):
    if type(packet) is not dict or len(packet) > 10 or any(
            type(k) is not str or len(k) > 16 or
            not (v is None or type(v) is bool or
                 (type(v) is int and 0 <= v <= 65535) or
                 (type(v) is str and len(v) <= 64))
            for k, v in packet.items()):
        return None
    # Include types: Python otherwise treats True and 1 as equal.
    return tuple(sorted((k, type(v).__name__, v) for k, v in packet.items()))


def _sample_summary(result):
    verdict = _verdict(result.get("filter", {}).get("verdict"))
    pre = result.get("pre", {}).get("verdict")
    post = result.get("post", {}).get("verdict")
    known = pre in ("unchanged", "dnat") and (
        verdict != "accept" or post in
        ("unchanged", "snat", "masquerade", "not-applicable"))
    translations = (pre, result.get("translated_dst"),
                    result.get("translated_port"), post,
                    result.get("post", {}).get("address"),
                    result.get("post", {}).get("port"))
    return verdict, known, translations


def _cacheable(summary):
    verdict, known, translations = summary
    return known and verdict != "unknown" and all(
        v is None or (type(v) is str and len(v) <= 64) or
        (type(v) is int and 0 <= v <= 65535) for v in translations)


def iptm_comparison(runtime, before, candidate, scenarios, *,
                    key, gateway_id, evidence=None, local_ips=(), nonether=(),
                    session=None, checkpoint=None):
    """Bounded comparison of existing simulator results, not equivalence.

    Inputs are server-collected rules and scenario tuples. The scenario's
    chain and interfaces are supplied; route selection, raw/mangle, IPS,
    actual conntrack and active application paths are not inferred.
    Only opaque IDs and verdict summaries leave this function.
    """
    if not _identifier(gateway_id):
        raise ValueError("invalid gateway id")
    if any(type(x) is not str or not x or len(x) > MAX_RULESET
           for x in (before, candidate)):
        raise ValueError("invalid ruleset")
    if type(scenarios) is not tuple or len(scenarios) > MAX_SCENARIOS:
        raise ValueError("scenario limit")
    if evidence is None:
        evidence = {}
    if (type(evidence) is not dict or len(evidence) > 256 or any(
            type(k) is not str or len(k) > 80 or
            (v is not None and type(v) is not bool)
            for k, v in evidence.items())):
        raise ValueError("invalid set evidence")
    if any(type(v) is not tuple or len(v) > 128
           or not all(type(x) is str and len(x) <= 64 for x in v)
           for v in (local_ips, nonether)):
        raise ValueError("invalid local topology")
    scope = _token(key, "iptm", "scope", gateway_id)
    baseline_digest = hashlib.sha256(before.encode()).hexdigest()
    candidate_digest = hashlib.sha256(candidate.encode()).hexdigest()
    # Validate the bounded scenario schema before hashing or touching a
    # checkpoint. Invalid packet syntax within this schema still yields UNKNOWN
    # through the runtime validator below.
    seen = set()
    for item in scenarios:
        if type(item) is not tuple or len(item) != 3:
            raise ValueError("invalid scenario")
        sid, expected, packet = item
        if (not _identifier(sid) or sid in seen or type(expected) is not str
                or expected not in _VERDICTS):
            raise ValueError("invalid scenario id or expectation")
        seen.add(sid)
        if _sample_key(packet) is None or set(packet) - {
                "chain", "src", "dst", "proto", "port", "sport", "in", "out", "mac"}:
            raise ValueError("invalid scenario packet")
    # The plan revision binds the complete supplied context, not only the
    # rulesets. A change to IPSet evidence, topology or scenarios invalidates
    # an earlier advisory plan even if its sampled verdicts are unchanged.
    # Scope stays stable; the new purpose invalidates legacy revision tokens.
    revision = _token(key, "iptm", "comparison-revision-v2",
                      [gateway_id, baseline_digest, candidate_digest,
                       scenarios, evidence, local_ips, nonether])
    if checkpoint is not None:
        from .advisory_checkpoint import AdvisoryCheckpoint
        if type(checkpoint) is not AdvisoryCheckpoint:
            raise ValueError("invalid checkpoint")
        checkpoint.bind(key=key, gateway_id=gateway_id,
                        before_digest=baseline_digest, candidate_digest=candidate_digest,
                        scenarios=scenarios, evidence=evidence,
                        local_ips=local_ips, nonether=nonether)
    if session is None:
        session = ComparisonSession()
    if type(session) is not ComparisonSession:
        raise ValueError("invalid comparison session")
    samples = session._bind(runtime, scope, baseline_digest, evidence, local_ips, nonether)
    rows = []
    # At most two immutable rulesets; discard prepared tables after this batch.
    # Older simulator runtimes continue through their existing API.
    prepared = {}
    prepare = getattr(runtime, "prepare_simulation", None)
    for sid, expected, packet in scenarios:
        if checkpoint is not None:
            restored = checkpoint.get(sid, expected)
            if restored is not None:
                try:
                    runtime.simulation_packet(dict(packet, confirm=True))
                except (ValueError, KeyError, TypeError, OSError):
                    pass  # normal evaluation below produces UNKNOWN
                else:
                    rows.append(restored)
                    continue
        verdicts = []
        stages = []
        translations = []
        for rules in (before, candidate):
            try:
                p = runtime.simulation_packet(dict(packet, confirm=True))
                packet_key = _sample_key(p) if samples is not None and rules == before else None
                if packet_key is not None and packet_key in samples:
                    summary = samples[packet_key]
                else:
                    if callable(prepare):
                        if rules not in prepared:
                            prepared[rules] = prepare(rules)
                        result = prepared[rules](p, evidence, local_ips, nonether)
                    else:
                        result = runtime.simulate_path(rules, p, evidence, local_ips, nonether)
                    summary = _sample_summary(result)
                    if packet_key is not None and _cacheable(summary):
                        if len(samples) >= MAX_SCENARIOS:
                            del samples[next(iter(samples))]
                        samples[packet_key] = summary
                verdict, known_sample, translation = summary
                verdicts.append(verdict)
                stages.append(known_sample)
                translations.append(translation)
            except (ValueError, KeyError, TypeError, OSError):
                verdicts.append("unknown")
                stages.append(False)
                translations.append(None)
        known = all(stages) and "unknown" not in verdicts
        if not known:
            state = "unknown"
        elif verdicts[0] == expected and verdicts[1] != expected:
            state = "regression"
        elif verdicts[1] != expected:
            state = "unexpected"
        elif translations[0] != translations[1]:
            state = "translation_changed"
        elif verdicts[0] != expected:
            state = "improvement_candidate"
        else:
            state = "unchanged_sample"
        row = {"id": sid, "expected": expected,
               "before": verdicts[0], "after": verdicts[1], "state": state}
        rows.append(row)
        if checkpoint is not None:
            checkpoint.record(row)
    states = {x["state"] for x in rows}
    facts = {}
    if states & {"regression", "unexpected", "translation_changed"}:
        facts["critical_paths_verified"] = False
    # Even all passing scenarios cannot prove actual critical paths,
    # full equivalence or availability of rollback.
    return {"scope": scope, "revision": revision, "scenarios": tuple(rows),
            "coverage": "sampled_filter_nat_only", "advisory_only": True,
            "plan": review("iptm", scope, revision, facts)}


def mailguard_account_review(runtime, conn, account_id, *, key):
    """Use one existing consistent, read-only database transaction.

    Existing learning_rows_v447 provides per-account aggregates. Never
    return its label, identity, folder, sender, raw message, or credentials.
    No global queue count is treated as evidence about a single mailbox.
    """
    aid = _int(account_id, 1)
    if not getattr(conn, "in_transaction", False):
        raise ValueError("consistent read transaction required")
    if conn.execute("PRAGMA query_only").fetchone()[0] != 1:
        raise ValueError("read-only transaction required")
    row = conn.execute("SELECT rev,enabled,active FROM accounts WHERE id=?", (aid,)).fetchone()
    if row is None:
        raise ValueError("account not found")
    rev, enabled, active = tuple(row)
    _int(rev)
    _int(enabled, 0, 1)
    _int(active, 0, 1)
    rows = runtime.learning_rows_v447(conn, aid)
    if type(rows) is not list or len(rows) != 1 or rows[0].get("id") != aid:
        raise ValueError("account evidence mismatch")
    item = rows[0]
    return mailguard_review_row(item, account_id=aid, revision=rev,
                                enabled=enabled, active=active, key=key)


def mailguard_review_row(item, *, account_id, revision, enabled, active, key):
    """Review a trusted row from one existing consistent read snapshot.

    No database, IMAP, classifier, model, action or persistence. Only the
    aggregate row is consumed. The caller must enforce snapshot ownership.
    """
    aid = _int(account_id, 1)
    rev = _int(revision)
    _int(enabled, 0, 1)
    _int(active, 0, 1)
    if type(item) is not dict or _int(item.get("id"), 1) != aid:
        raise ValueError("account evidence mismatch")
    if "revision" in item and _int(item["revision"]) != rev:
        raise ValueError("inconsistent account revision")
    known = _bool(item["known"])
    restricted = _bool(item["restricted"])
    blocked = _bool(item["blocked"])
    compatible = _bool(item["compatible"])
    ham, spam, conflicts = (_int(item[k]) for k in ("ham", "spam", "conflicts"))
    budget = _int(item["budget"], 0, 25)
    if _bool(item["enabled"]) != bool(enabled) or _bool(item["active"]) != bool(active):
        raise ValueError("inconsistent account snapshot")
    identity = item.get("identity")
    if known and (type(identity) is not str or not 1 <= len(identity) <= 128):
        raise ValueError("invalid account evidence identity")
    scope = _token(key, "mailguard", "scope", aid)
    revision = _token(key, "mailguard", "revision",
                      [aid, rev, identity if known else None, enabled, active,
                       ham, spam, conflicts, blocked, compatible, restricted, budget])
    findings = []
    def add(code):
        findings.append(code)
    if restricted:
        add("restricted_account")
    if not known:
        add("training_unknown")
    elif ham < 10 or spam < 10:
        add("training_insufficient")
    if conflicts:
        add("training_conflict")
    if blocked:
        add("reconciliation_pending")
    if not compatible:
        add("policy_incompatible")
    if not enabled:
        add("account_paused")
    if not active:
        add("simulation")
    if budget == 0:
        add("budget_unavailable")
    facts = {"simulation_off": bool(active)}
    # Negative evidence is safe to expose. Aggregate training coverage or
    # absence of a local intent NEVER clears a per-message ham/whitelist
    # veto, proves UIDVALIDITY, or authorizes a MOVE.
    if restricted or not compatible or not enabled or not budget:
        facts["explicit_opt_in"] = False
    if blocked:
        facts["move_state_reconciled"] = False
    if conflicts or (known and (ham < 10 or spam < 10)):
        facts["spam_evidence"] = False
    return {"scope": scope, "revision": revision, "advisory_only": True,
            "coverage": "per_account_aggregates_only",
            "counts": {"ham": ham if known else None, "spam": spam if known else None,
                       "conflicts": conflicts if known else None, "budget": budget},
            "findings": tuple(findings),
            "plan": review("mailguard", scope, revision, facts)}
