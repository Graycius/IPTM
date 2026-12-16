#!/usr/bin/env python3
"""Materialize the verified 7.0.30 native release from the Genietto branch."""
import hashlib,json,pathlib,re
ROOT=pathlib.Path(__file__).resolve().parents[1]
M=ROOT/'native-manifest.json'
m=json.loads(M.read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
assert m['version'] in ('7.0.29','7.0.30') and len(m['sha256'])==129
data={n:(ROOT/n).read_bytes() for n in m['sha256']}
for n,b in data.items():
    if sha(b)!=m['sha256'][n]:raise ValueError('Source drift: '+n)
if m['version']=='7.0.29':
    for n,b in data.items():
        if n.endswith(('.py','.php','.js','.css','.md','.txt')) or n=='runtime/iptm-helper':
            data[n]=re.sub(rb'(?<![0-9.])7\.0\.29(?![0-9])',b'7.0.30',b)
    # A resumed session is a new consecutive-evidence segment.
    p='extensions/operator_insights.py'
    old=b"    r.pop('native_trend',None)\n    for row in r.get('native_devices',{}).values():row['streak']=0"
    new=old+b"\n    for row in r.get('native_intelligence',{}).get('signals',{}).values():row['streak']=0"
    assert data[p].count(old)==1
    data[p]=data[p].replace(old,new)
    # Forecasts on terminal reports are explicitly historical projections.
    old=b'Proiezione condizionale: circa {minutes} min, se la tendenza continua (6 campioni).'
    assert data[p].count(old)==1
    data[p]=data[p].replace(old,b"Proiezione riferita al campione piu recente: circa {minutes} min, se la tendenza continua (6 campioni).")
    data['CHANGELOG.md']=(b'## 7.0.30 - Genietto: intelligenza nativa\n\n- Apprendimento incrementale, correlazioni, memoria locale facoltativa, feedback, proiezioni condizionali e profili dispositivi; nessuna modifica automatica del firewall.\n\n'+data['CHANGELOG.md'])
    for n,b in data.items():
        if sha(b)!=m['sha256'][n]:(ROOT/n).write_bytes(b)
    m['version']='7.0.30';m['sha256']={n:sha(b) for n,b in data.items()}
    M.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
