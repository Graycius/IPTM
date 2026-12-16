"""Read-only per-page presentation of the shared Genietto planner."""
import secrets
from .runtime_adapters import mailguard_review_row

_LABELS={
    'review_spam_campaign':'Rivedi evidenze antispam',
    'review_spam_move':'Rivedi spostamento spam',
    'review_restore':'Rivedi ripristino',
    'review_training':'Rivedi addestramento',
    'review_queue_latency':'Rivedi latenza della coda',
}
_FINDINGS={
    'restricted_account':'Casella esclusa dal motore condiviso',
    'training_unknown':'Evidenze di addestramento non disponibili',
    'training_insufficient':'Esempi confermati insufficienti',
    'training_conflict':'Esempi discordanti',
    'reconciliation_pending':'Operazioni da riconciliare',
    'policy_incompatible':'Politica non compatibile',
    'account_paused':'Casella in pausa',
    'simulation':'Modalità simulazione',
    'budget_unavailable':'Budget aggiuntivo non disponibile',
}


def page_key():
    # Ephemeral per page. No key persistence or cross-account cache.
    return secrets.token_bytes(32)


def render_review(row, key, escape):
    try:
        if type(row['enabled']) is not bool or type(row['active']) is not bool:
            raise ValueError('invalid state')
        review=mailguard_review_row(row,account_id=row['id'],revision=row['revision'],
                                   enabled=int(row['enabled']),active=int(row['active']),key=key)
        plan=review['plan']
        if not review['advisory_only'] or plan['ready'] or plan['preselected']:
            raise ValueError('unexpected advisory result')
        findings=[_FINDINGS[x] for x in review['findings']]
        entries=[]
        for p in plan['rows']:
            label=_LABELS[p['id']]
            status=('Condizioni non soddisfatte: '+str(len(p['failed']))+'; '
                    'evidenze mancanti: '+str(len(p['unknown'])))
            entries.append('<li>'+escape(label)+' — '+escape(status)+'</li>')
    except (ValueError, KeyError, TypeError, OSError):
        return '<p>Genietto condiviso: evidenze non verificabili; protezione ordinaria invariata.</p>'
    body='<details><summary>Genietto condiviso · analisi consultiva</summary>'
    if findings:body+='<ul>'+''.join('<li>'+escape(x)+'</li>' for x in findings)+'</ul>'
    else:body+='<p>Nessun impedimento aggregato rilevato; verifiche per messaggio ancora necessarie.</p>'
    return body+'<ul>'+''.join(entries)+'</ul><p>Nessuna azione autorizzata. I controlli IMAP e i veti per messaggio restano obbligatori.</p></details>'
