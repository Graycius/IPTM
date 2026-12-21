"""Read-only triage on an existing, per-account learning snapshot."""


def mailguard_advice(row, advisory_steps):
    if row.get('restricted') is not False or row.get('known') is not True:
        return advisory_steps((('learning.known', None, 'Verifica la disponibilità delle evidenze della casella.'),))

    def count(name, minimum):
        n = row.get(name)
        return n >= minimum if type(n) is int and n >= 0 else None

    conflicts = count('conflicts', 1)
    return advisory_steps((
        ('learning.blocked', not row['blocked'] if type(row.get('blocked')) is bool else None,
         'Riconcilia prima le operazioni in sospeso.'),
        ('learning.conflicts', not conflicts if conflicts is not None else None,
         'Riesamina le etichette discordanti. Conserva il veto non spam.'),
        ('learning.ham', count('ham', 10), 'Conferma esempi non spam distinti prima di valutare il filtro.'),
        ('learning.spam', count('spam', 10), 'Conferma esempi spam distinti, poi verifica in simulazione.'),
    ))
