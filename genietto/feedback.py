"""Bounded advisory feedback, with no I/O or cross-domain training.

The caller supplies scoped, opaque identifiers and verified outcomes.
The summary never changes a guard, grants authorization, or auto-labels mail.
"""
from dataclasses import dataclass
from .planner import _identifier, _token, _DOMAINS

MAX_EVENTS = 128
MAX_AGE = 90 * 86400
_OUTCOMES = frozenset(("accepted", "rejected", "confirmed", "rollback",
                       "failed", "corrected_ham", "corrected_spam"))


@dataclass(frozen=True)
class Feedback:
    domain: str
    scope: str
    revision: str
    event_id: str
    proposal: str
    outcome: str
    stamp: int


def feedback_summary(events, *, domain, scope, revision, now):
    """Summarize only the requested scope; report old revisions separately.

    Historical acceptance cannot prove current safety. Feedback from a
    previous revision is useful only as a review cue, never current proof.
    A rollback or ham correction produces a caution, not an action.
    """
    if (type(events) is not tuple or len(events) > MAX_EVENTS
            or type(domain) is not str or domain not in _DOMAINS
            or not _token(scope) or not _token(revision)
            or type(now) is not int or now < 0):
        raise ValueError("invalid feedback request")
    seen = set()
    rows = {}
    expired = 0
    historical = 0
    for event in events:
        if (type(event) is not Feedback or type(event.domain) is not str
                or event.domain not in _DOMAINS or not _token(event.scope)
                or not _token(event.revision) or not _token(event.event_id)
                or not _identifier(event.proposal)
                or type(event.outcome) is not str or event.outcome not in _OUTCOMES
                or type(event.stamp) is not int or not 0 <= event.stamp <= now):
            raise ValueError("invalid feedback event")
        if (event.domain, event.scope) != (domain, scope):
            raise ValueError("foreign feedback scope")
        if domain == "iptm" and event.outcome in ("corrected_ham", "corrected_spam"):
            raise ValueError("mail feedback in firewall scope")
        if domain == "mailguard" and event.outcome == "rollback":
            raise ValueError("firewall rollback in mail scope")
        if event.event_id in seen:
            raise ValueError("duplicate event")
        seen.add(event.event_id)
        if now - event.stamp > MAX_AGE:
            expired += 1
            continue
        row = rows.setdefault(event.proposal, {"current": {}, "historical": {}})
        key = "current" if event.revision == revision else "historical"
        historical += key == "historical"
        counts = row[key]
        counts[event.outcome] = counts.get(event.outcome, 0) + 1
    for row in rows.values():
        row["caution"] = any(counts.get(k, 0) > 0
                             for counts in (row["current"], row["historical"])
                             for k in ("rollback", "failed", "corrected_ham"))
    return {"rows": rows, "expired": expired, "historical": historical,
            "advisory_only": True}
