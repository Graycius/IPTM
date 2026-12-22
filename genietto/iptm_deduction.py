"""IPTM-only explanations over an already computed Genietto plan.

The shared planner and the MailGuard private core stay byte-identical: this
module only annotates a returned plan. It never changes eligibility, order,
selection or authority.
"""


def _components(nodes, edges):
    """Sorted strongly connected components that contain a cycle."""
    index, low, on_stack, stack, result, counter = {}, {}, set(), [], [], [0]
    for root in sorted(nodes):
        if root in index:
            continue
        work = [(root, iter(sorted(edges.get(root, ()))))]
        index[root] = low[root] = counter[0]
        counter[0] += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in nodes:
                    continue
                if child not in index:
                    index[child] = low[child] = counter[0]
                    counter[0] += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(edges.get(child, ())))))
                    advanced = True
                    break
                if child in on_stack:
                    low[node] = min(low[node], index[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1 or node in edges.get(node, ()):
                    result.append(tuple(sorted(component)))
    return tuple(sorted(result))


def enrich_plan(plan_result, proposals):
    """Add shadowed dependencies and name cyclic components in errors.

    ``proposals`` is the exact catalog used for the plan. Unknown rows or a
    malformed result are returned unchanged: this is an explanation layer,
    never a new decision path.
    """
    if type(plan_result) is not dict:
        return plan_result
    rows = plan_result.get("rows")
    if type(rows) is not tuple:
        return plan_result
    by_id = {p.id: p for p in proposals}
    if any(type(r) is not dict or r.get("id") not in by_id for r in rows):
        return plan_result
    requires = {
        key: tuple(dep for dep in p.requires if dep in by_id)
        for key, p in by_id.items()
    }
    blocked = {r["id"] for r in rows if r.get("eligible") is False}
    explained = []
    for row in rows:
        seen, pending = set(), list(requires[row["id"]])
        while pending:
            dep = pending.pop()
            if dep in seen:
                continue
            seen.add(dep)
            pending.extend(requires[dep])
        shadowed = tuple(sorted((seen & blocked) - {row["id"]}))
        explained.append(dict(row, shadowed=shadowed))
    errors = tuple(plan_result.get("errors", ()))
    generic = ("", "unresolved_dependencies")
    selected = {r["id"] for r in rows if r.get("selected") is True}
    cycles = _components(selected, {key: requires[key] for key in selected})
    if cycles:
        errors = tuple(e for e in errors if e != generic) + tuple(
            (",".join(component), "unresolved_dependencies") for component in cycles
        )
    return dict(plan_result, rows=tuple(explained), errors=errors)
