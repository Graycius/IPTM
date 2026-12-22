"""IPTM-only advisory revision binding over the released shared simulator.

The shared runtime adapter is intentionally unchanged so MailGuard's released
private core remains byte-identical. No second simulator or execution authority.
"""
import hashlib

from .domain_plans import CATALOGS
from .iptm_deduction import enrich_plan
from .runtime_adapters import (
    MAX_RULESET, MAX_SCENARIOS, _VERDICTS, _identifier, _sample_key, _token,
    ComparisonSession, iptm_comparison as _shared_comparison,
)


def iptm_comparison(runtime, before, candidate, scenarios, *, key, gateway_id,
                    evidence=None, local_ips=(), nonether=(), session=None,
                    checkpoint=None):
    """Bind every validated sample input to an opaque, consultative revision."""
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
    # Copy the validated scalar inputs before passing them to the shared code.
    # Use the same context for the revision, replay and checkpoint.
    evidence = dict(evidence)
    seen = set()
    snapshot = []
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
        snapshot.append((sid, expected, dict(packet)))
    snapshot = tuple(snapshot)
    revision = _token(key, "iptm", "comparison-revision-v2", [
        gateway_id, hashlib.sha256(before.encode()).hexdigest(),
        hashlib.sha256(candidate.encode()).hexdigest(), snapshot,
        evidence, local_ips, nonether])
    result = _shared_comparison(runtime, before, candidate, snapshot, key=key,
                                gateway_id=gateway_id, evidence=evidence,
                                local_ips=local_ips, nonether=nonether,
                                session=session, checkpoint=checkpoint)
    # Preserve the shared planner's facts and all negative evidence by binding
    # its result to the complete context; no changes to eligibility or authority.
    result["revision"] = revision
    result["plan"] = enrich_plan(
        dict(result["plan"], revision=revision), CATALOGS["iptm"]
    )
    return result
