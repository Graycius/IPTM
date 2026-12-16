"""Read-only domain adapters for Genietto planner v1.

These candidates are not executable instructions. Evidence must be gathered
by the respective product, never by the browser or a generative model.
"""
from .planner import Proposal, Snapshot, plan

_IPTM_COMMON = ("snapshot_current", "manual_rules_preserved",
                "critical_paths_verified", "rollback_available")
_IPTM = (
    Proposal("compact_wireguard", "firewall", "low",
             _IPTM_COMMON + ("equivalence_proven", "wireguard_verified"),
             equivalent=True),
    Proposal("review_dns", "dns", "medium",
             _IPTM_COMMON + ("dns_verified", "iot_verified")),
    Proposal("review_antispoof", "security", "high",
             _IPTM_COMMON + ("topology_verified", "wireguard_verified",
                             "iot_verified", "management_verified")),
    Proposal("review_qos", "performance", "medium",
             _IPTM_COMMON + ("qos_baseline_available", "interfaces_verified")),
)
_MAIL_COMMON = ("snapshot_current", "account_revision_current",
                "provider_uid_valid", "queue_state_known")
_MAIL = (
    Proposal("review_spam_campaign", "classification", "medium",
             _MAIL_COMMON + ("spam_evidence", "ham_veto_clear",
                             "allowlist_veto_clear")),
    Proposal("review_spam_move", "operations", "high",
             _MAIL_COMMON + ("explicit_opt_in", "simulation_off",
                             "spam_evidence", "ham_veto_clear",
                             "allowlist_veto_clear", "move_state_reconciled",
                             "destination_verified"),
             requires=("review_spam_campaign",),
             conflicts=("review_restore",)),
    Proposal("review_restore", "operations", "medium",
             _MAIL_COMMON + ("explicit_opt_in", "move_state_reconciled",
                             "destination_verified"),
             conflicts=("review_spam_move",)),
    Proposal("review_training", "learning", "medium",
             _MAIL_COMMON + ("explicit_label", "training_identity_verified")),
    Proposal("review_queue_latency", "performance", "low",
             ("snapshot_current", "account_revision_current",
              "queue_state_known", "latency_baseline_available")),
)

CATALOGS = {"iptm": _IPTM, "mailguard": _MAIL}

# Domain-specific fact sets. Snapshot includes only bounded boolean/unknown
# values, never messages, credentials, raw addresses or firewall rules.
def domain_snapshot(domain, scope, revision, facts):
    if type(domain) is not str or domain not in CATALOGS or type(facts) is not dict:
        raise ValueError("invalid domain evidence")
    allowed = frozenset(f for p in CATALOGS[domain] for f in p.guards)
    if not facts.keys() <= allowed:
        raise ValueError("unexpected evidence field")
    return Snapshot(domain, scope, revision, tuple(sorted(facts.items())))


def review(domain, scope, revision, facts, selected=()):
    snapshot = domain_snapshot(domain, scope, revision, facts)
    return plan(snapshot, CATALOGS[domain], selected,
                domain=domain, scope=scope, revision=revision)


def revalidate(snapshot, domain, scope, revision, selected=()):
    """Reject stale or cross-account/domain evidence before review.

    The domain runtime must still revalidate all real state in its own
    privileged trial/IMAP transaction. No authorization is returned here.
    """
    if type(domain) is not str or domain not in CATALOGS:
        raise ValueError("invalid domain")
    return plan(snapshot, CATALOGS[domain], selected,
                domain=domain, scope=scope, revision=revision)
