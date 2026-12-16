"""Conservative filter-chain trace for an already normalized snapshot.

The adapter must supply per-packet predicate results (True/False/None);
this is not an iptables parser, NAT simulator or kernel-equivalence proof.
Unknown predicates and targets stop analysis instead of guessing.
"""
from dataclasses import dataclass
import re

_MAX_CHAINS = 128
_MAX_RULES = 4096
_MAX_STEPS = 4096
_MAX_DEPTH = 32
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")


@dataclass(frozen=True)
class Rule:
    match: object
    target: str
    chain: str = ""


@dataclass(frozen=True)
class Chain:
    name: str
    policy: str
    rules: tuple


def trace(chains, entry):
    if (type(chains) is not tuple or len(chains) > _MAX_CHAINS
            or type(entry) is not str):
        raise ValueError("invalid graph")
    graph = {}
    count = 0
    for chain in chains:
        if (type(chain) is not Chain or type(chain.name) is not str
                or not _NAME.fullmatch(chain.name) or chain.name in graph
                or chain.policy not in ("ACCEPT", "DROP", "RETURN")
                or type(chain.rules) is not tuple):
            raise ValueError("invalid chain")
        count += len(chain.rules)
        if count > _MAX_RULES:
            raise ValueError("rule limit")
        for rule in chain.rules:
            if (type(rule) is not Rule
                    or (rule.match is not None and type(rule.match) is not bool)
                    or type(rule.target) is not str
                    or type(rule.chain) is not str
                    or len(rule.target) > 64 or len(rule.chain) > 64):
                raise ValueError("invalid rule")
        graph[chain.name] = chain
    if entry not in graph or graph[entry].policy == "RETURN":
        raise ValueError("invalid entry")
    stack = [(entry, 0)]
    visited = []
    def result(verdict, reason):
        return {"verdict": verdict, "reason": reason, "trace": tuple(visited),
                "scope": "normalized_filter_only"}
    while stack:
        if len(visited) >= _MAX_STEPS:
            return result("UNKNOWN", "step_limit")
        name, pos = stack[-1]
        chain = graph[name]
        if pos >= len(chain.rules):
            visited.append((name, pos, "policy"))
            if chain.policy != "RETURN":
                return result(chain.policy, "chain_policy")
            stack.pop()
            continue
        rule = chain.rules[pos]
        stack[-1] = (name, pos + 1)
        if rule.match is False:
            visited.append((name, pos, "skip"))
            continue
        if rule.match is None:
            visited.append((name, pos, "unknown_predicate"))
            return result("UNKNOWN", "unknown_predicate")
        visited.append((name, pos, rule.target))
        if rule.target in ("ACCEPT", "DROP", "REJECT"):
            return result(rule.target, "terminal_rule")
        if rule.target == "RETURN":
            if len(stack) == 1:
                return result(chain.policy, "entry_return")
            stack.pop()
        elif rule.target == "JUMP":
            if rule.chain not in graph or graph[rule.chain].policy != "RETURN":
                return result("UNKNOWN", "unknown_or_builtin_jump")
            if len(stack) >= _MAX_DEPTH or any(n == rule.chain for n, _ in stack):
                return result("UNKNOWN", "cycle_or_depth_limit")
            stack.append((rule.chain, 0))
        else:
            # Even LOG/MARK are not assumed transparent: counters, side
            # effects, stateful matches, GOTO and external targets are opaque.
            return result("UNKNOWN", "unsupported_target")
    return result("UNKNOWN", "no_verdict")
