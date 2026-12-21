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


def thread_review_panel(row, advice):
    """Offer a browser-only review, without copying identifiers or message data."""
    if row.get('restricted') is not False or row.get('known') is not True:
        return ''
    checks = [step['source'] for step in advice['steps']]
    if row.get('enabled') is not True:
        checks.append('learning.enabled')
    if row.get('compatible') is not True:
        checks.append('learning.compatible')
    # Only canonical evidence identifiers can be placed in the HTML attribute.
    if not set(checks) <= {'learning.blocked', 'learning.conflicts', 'learning.ham',
                           'learning.spam', 'learning.enabled', 'learning.compatible'}:
        return ''
    return '''<details hidden data-thread-review="''' + ' '.join(checks) + '''">
    <summary>Genietto · Riesamina una conversazione in locale</summary>
    <p>Usa solo estratti anonimizzati, senza indirizzi, dati bancari, credenziali o link reali.
    Il testo resta in questa scheda. La sintesi per argomenti usa parole chiave italiane e inglesi:
    può sbagliare e non verifica il mittente.</p>
    <label>Un messaggio per riga, in ordine cronologico (massimo 20)
    <textarea rows="4" maxlength="8000" autocomplete="off" spellcheck="false"
      autocorrect="off" autocapitalize="off" translate="no"></textarea></label>
    <label><input type="checkbox"> Ho verificato la richiesta tramite un contatto indipendente.</label>
    <div class="toolbar"><button type="button" data-analyze>Sintetizza e simula</button>
    <button type="button" data-clear>Azzera</button></div>
    <div role="status" aria-live="polite"></div>
    <button type="button" data-audit hidden>Scarica verifica JSON senza testo né identificativi</button>
    </details>'''
