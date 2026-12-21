"""Pure advisory checklist. Only declared evidence identifiers leave the adapter."""


def advisory_steps(checks):
    """Keep unknown evidence separate from contradictions. Never grant authority."""
    steps = []
    seen = set()
    for source, value, instruction in checks:
        if source in seen or len(seen) >= 16:
            raise ValueError('duplicate or excessive evidence')
        seen.add(source)
        if value is True:
            continue
        steps.append({'source': source, 'state': 'review' if value is False else 'unknown',
                      'instruction': instruction})
    return {'advisory_only': True, 'steps': steps, 'complete': bool(seen) and not steps}
