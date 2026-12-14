#!/usr/bin/env python3
"""Read-only local recovery inventory; no remote calls or automatic replay."""
import collections,json,sqlite3
from pathlib import Path
DB=Path('/var/lib/iptm-mailguard/mailguard.sqlite3')
with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True) as c:
    c.row_factory=sqlite3.Row
    out=collections.Counter()
    details=[]
    for r in c.execute("SELECT id,kind,payload FROM manual_tasks WHERE state='Da verificare' ORDER BY id"):
        label='Dati non validi'
        try:
            p=json.loads(r['payload'])
            if r['kind']!='quarantine':
                label='Addestramento/riesame: verifica manuale'
            else:
                q=c.execute('SELECT * FROM quarantine WHERE id=?',(p['identity'][0],)).fetchone()
                a=c.execute('SELECT * FROM accounts WHERE id=?',(p['identity'][1],)).fetchone()
                if not q or not a:label='Record non disponibile'
                elif [q[k] for k in ('id','account','folder','validity','uid')]!=p['identity'] or [a[k] for k in ('host','username','auth','folder')]!=p['account_identity']:label='Identità/configurazione cambiata'
                elif c.execute('SELECT 1 FROM move_intent WHERE account=?',(q['account'],)).fetchone() or c.execute('SELECT 1 FROM learn_intent WHERE account=?',(q['account'],)).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=?',(q['account'],)).fetchone():label='Intenti/esiti di mutazione aperti'
                elif q['state']=='Disponibile' and q['folder']==a['folder']:
                    label='Da verificare sul server IMAP; già addestrato' if q['trained'] else 'Da verificare sul server IMAP; localmente disponibile'
                elif q['state'].startswith('Ripristinato'):label='Già registrato come ripristinato; non ripetere'
                else:label='Stato locale '+q['state']
        except (ValueError,TypeError,KeyError,IndexError):pass
        out[label]+=1;details.append((r['id'],label))
    print('=== ESITI MANUALI INCERTI ===')
    for label,n in sorted(out.items()):print(n,'|',label)
    print('=== UID DI DESTINAZIONE NON NOTI ===')
    for r in c.execute("SELECT account,COUNT(*) n FROM quarantine WHERE state='Ripristinato · UID non noto' GROUP BY account"):print('Casella ID',r['account'],':',r['n'])
    print('=== ID TASK DA ESAMINARE ===')
    for ident,label in details:print(ident,'|',label)
    print('Sola lettura. Non prova la presenza remota e non autorizza retry automatici.')
