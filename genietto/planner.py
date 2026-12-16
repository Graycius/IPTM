"""Genietto 2.0 candidate: bounded, pure planning for independent domains.

No I/O, persistence, execution, privilege, model inference or automatic action.
Adapters provide trusted, scope-bound evidence; a plan is advisory, never a
firewall trial token or authorization to mutate an IMAP mailbox.
"""
from dataclasses import dataclass
import re

PLANNER_ABI = 1
MAX_PROPOSALS = 128
MAX_FACTS = 256
MAX_EDGES = 32
_ID = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_TOKEN = re.compile(r"[a-f0-9]{64}\Z")
_DOMAINS = frozenset(("iptm", "mailguard"))


@dataclass(frozen=True)
class Snapshot:
    domain: str
    scope: str
    revision: str
    facts: tuple  # immutable (fact_id, True / False / None) pairs


@dataclass(frozen=True)
class Proposal:
    id: str
    group: str
    risk: str
    guards: tuple = ()
    requires: tuple = ()
    conflicts: tuple = ()
    equivalent: bool = False


def _identifier(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _ids(values, limit=MAX_EDGES):
    if (type(values) is not tuple or len(values) > limit
            or not all(_identifier(x) for x in values)
            or len(set(values)) != len(values)):
        raise ValueError("invalid or duplicate identifiers")
    return values


def _validate_snapshot(s):
    if (type(s) is not Snapshot or type(s.domain) is not str
            or s.domain not in _DOMAINS or not _token(s.scope)
            or not _token(s.revision) or type(s.facts) is not tuple
            or len(s.facts) > MAX_FACTS):
        raise ValueError("invalid snapshot")
    facts = {}
    for pair in s.facts:
        if (type(pair) is not tuple or len(pair) != 2
                or not _identifier(pair[0])
                or (pair[1] is not None and type(pair[1]) is not bool)
                or pair[0] in facts):
            raise ValueError("invalid fact")
        facts[pair[0]] = pair[1]
    return facts


def plan(snapshot, proposals, selected=(), *, domain, scope, revision):
    """Assess explicit selection against one immutable evidence revision.

    Unknown and false facts both prevent readiness; they remain distinct in
    the explanation. Dependencies are never silently selected. A successful
    result only means the supplied planning constraints are satisfied.
    """
    facts = _validate_snapshot(snapshot)
    if (domain, scope, revision) != (snapshot.domain, snapshot.scope,
                                    snapshot.revision):
        return {"ready": False, "reason": "stale_or_wrong_scope",
                "rows": (), "order": (), "preselected": ()}
    if type(proposals) is not tuple or len(proposals) > MAX_PROPOSALS:
        raise ValueError("invalid proposal count")
    ids = {}
    for p in proposals:
        if (type(p) is not Proposal or not _identifier(p.id)
                or not _identifier(p.group) or p.id in ids
                or p.risk not in ("low", "medium", "high")
                or type(p.equivalent) is not bool):
            raise ValueError("invalid proposal")
        for field in (p.guards, p.requires, p.conflicts):
            _ids(field)
        if p.id in p.requires or p.id in p.conflicts:
            raise ValueError("self dependency or conflict")
        if p.equivalent and (p.risk != "low" or "equivalence_proven" not in p.guards):
            raise ValueError("equivalence requires an explicit proof gate")
        ids[p.id] = p
    for p in proposals:
        if any(x not in ids for x in p.requires + p.conflicts):
            raise ValueError("unknown proposal reference")
    selected = set(_ids(selected, MAX_PROPOSALS))
    if not selected <= ids.keys():
        raise ValueError("unknown selection")
    blocked = {}
    rows = []
    for key in sorted(ids):
        p = ids[key]
        missing = tuple(sorted(x for x in p.guards if facts.get(x) is None))
        failed = tuple(sorted(x for x in p.guards if facts.get(x) is False))
        blocked[key] = bool(missing or failed)
        rows.append({"id": key, "group": p.group, "risk": p.risk,
                     "unknown": missing, "failed": failed,
                     "eligible": not blocked[key], "selected": key in selected})
    # Index only selected conflict pairs; mark all conflict endpoints for
    # conservative preselections. Store each pair once, even if symmetric.
    conflict_endpoints = set()
    conflicts = {}
    for p in proposals:
        for other in p.conflicts:
            conflict_endpoints.add(p.id)
            conflict_endpoints.add(other)
            if p.id not in selected or other not in selected:
                continue
            if p.id < other:
                conflicts.setdefault(p.id, []).append(other)
            elif p.id not in ids[other].conflicts:
                conflicts.setdefault(other, []).append(p.id)
    preselected = []
    # Only independently proved low-risk choices, with no possible conflict
    # or unselected dependency. No auto-selection of policy-changing actions.
    for key in sorted(ids):
        p = ids[key]
        if (domain == "iptm" and p.equivalent and not blocked[key]
                and not p.requires and key not in conflict_endpoints):
            preselected.append(key)
    errors = []
    # Count missing dependencies too: they must never become ready.
    remaining = {}
    dependents = {}
    selected_keys = sorted(selected)
    for key in selected_keys:
        if blocked[key]:
            errors.append((key, "guard_not_satisfied"))
        requires = ids[key].requires
        remaining[key] = len(requires)
        for dep in sorted(set(requires) - selected):
            errors.append((key, "requires:" + dep))
        for dep in requires:
            if dep in selected:
                dependents.setdefault(dep, []).append(key)
        for other in sorted(conflicts.get(key, ())):
            errors.append((key, "conflict:" + other))
    # Layered Kahn ordering preserves the original deterministic batch order.
    # Each dependency edge is visited once; missing dependencies stay blocked.
    order = []
    batch = [key for key in selected_keys if remaining[key] == 0]
    while batch:
        order.extend(batch)
        next_batch = []
        for key in batch:
            for dependent in dependents.get(key, ()):
                remaining[dependent] -= 1
                if remaining[dependent] == 0:
                    next_batch.append(dependent)
        batch = sorted(next_batch)
    if len(order) != len(selected):
        errors.append(("", "unresolved_dependencies"))
    ready = bool(selected) and not errors
    return {"ready": ready, "reason": "constraints_met" if ready else "not_ready",
            "rows": tuple(rows), "order": tuple(order) if ready else (),
            "errors": tuple(errors), "preselected": tuple(preselected),
            "domain": domain, "scope": scope, "revision": revision}
