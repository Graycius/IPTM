#!/usr/bin/env python3
"""Materialize the next IPTM candidate; refuse unexpected source or manifest drift."""
import hashlib
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError("Unexpected source anchor: " + old[:120])
    return s.replace(old, new, 1)

mf = ROOT / "native-manifest.json"
m = json.loads(mf.read_bytes())
if m["version"] != "7.0.32" or len(m["sha256"]) != 129:
    raise ValueError("Expected IPTM 7.0.32")
data = {name: (ROOT / name).read_bytes() for name in m["sha256"]}
for name, raw in data.items():
    if sha(raw) != m["sha256"][name]:
        raise ValueError("Manifest drift: " + name)

def edit(name, old, new):
    data[name] = once(data[name].decode("utf-8"), old, new).encode("utf-8")

p = "extensions/operator_insights.py"
edit(p, "def observe():\n", '''def native_resource_guard(report, metrics):
    """Explicit, session-scoped protection of the observer only."""
    if report.get('protect_resources') is not True:
        return False
    mb = metrics.get('available_mb')
    streak = report.get('critical_memory_streak', 0)
    if type(streak) is not int or not 0 <= streak <= 3:
        streak = 0
    streak = min(3, streak + 1) if type(mb) is int and 0 <= mb < 128 else 0
    report['critical_memory_streak'] = streak
    return streak >= 3


def native_auto_memory(report):
    """Save only the existing aggregate-only memory format, with explicit opt-in."""
    if report.get('auto_memory') is not True or report.get('status') != 'complete':
        return False
    token = native_memory_token(report)
    if not token or not native_memory_outcomes(report):
        return False
    asave('native-memory.json', native_memory_record(
        aload('native-memory.json'), report, {'action': 'save', 'token': token}))
    return True


def observe():
''')
edit(p, "    r.pop('native_trend',None)\n", "    r.pop('native_trend',None)\n    r['critical_memory_streak']=0\n")
edit(p, "            m=metrics();r['samples']+=1;flows=None;mapping={};native_flow=None;native_backlog=None",
'''            m=metrics()
            if native_resource_guard(r,m):
                r.update(status='stopped',resume_after_boot=False,
                         diagnostic='Protezione risorse: osservazione arrestata dopo tre campioni consecutivi sotto 128 MiB disponibili. Riavvio automatico disabilitato.')
                break
            r['samples']+=1;flows=None;mapping={};native_flow=None;native_backlog=None''')
edit(p, "        r['status']='complete' if report_has_evidence(r) else 'error'",
"        if r['status']!='stopped':r['status']='complete' if report_has_evidence(r) else 'error'")
edit(p, "    checkpoint();r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)\n\n\ndef external_summary",
'''    checkpoint();r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)
    try:native_auto_memory(r)
    except (OSError,ValueError):
        r['memory_auto_error']=True
        asave('report.json',r)


def external_summary''')
edit(p, "if set(d) not in ({'hours','areas'},{'hours','areas','resume_after_boot'}) or type(d.get('resume_after_boot',False)) is not bool",
"if not {'hours','areas'}<=set(d) or not set(d)<={'hours','areas','resume_after_boot','auto_memory','protect_resources'} or any(type(d.get(k,False)) is not bool for k in ('resume_after_boot','auto_memory','protect_resources'))")
edit(p, "resume_schema=RESUME_SCHEMA,resume_after_boot=auto,boot_id=advisor_boot_id()",
"resume_schema=RESUME_SCHEMA,resume_after_boot=auto,auto_memory=d.get('auto_memory',False),protect_resources=d.get('protect_resources',False),boot_id=advisor_boot_id()")
p = "actions/diagnostics.php"
edit(p, """            if(isset($_POST['resume_after_boot'])&&$_POST['resume_after_boot']!=='1')throw new InvalidArgumentException('Opzione ripresa non valida.');
            $payload=['hours'=>(int)$_POST['hours'],'areas'=>array_values($_POST['areas']),'resume_after_boot'=>($_POST['resume_after_boot']??null)==='1'];""",
"""            foreach(['resume_after_boot','auto_memory','protect_resources'] as $k)if(array_key_exists($k,$_POST)&&$_POST[$k]!=='1')throw new InvalidArgumentException('Opzione osservazione non valida.');
            $payload=['hours'=>(int)$_POST['hours'],'areas'=>array_values($_POST['areas']),'resume_after_boot'=>($_POST['resume_after_boot']??null)==='1','auto_memory'=>($_POST['auto_memory']??null)==='1','protect_resources'=>($_POST['protect_resources']??null)==='1'];""")
p = "modules/32_diagnostics_pages.php"
edit(p, "Facoltativo: conserva i campioni e il tempo residuo. Il tempo a sistema spento non conta. Non riavvia richieste IA esterne.</p><p>Una nuova raccolta",
"""Facoltativo: conserva i campioni e il tempo residuo. Il tempo a sistema spento non conta. Non riavvia richieste IA esterne.</p><label><input type="checkbox" name="auto_memory" value="1"> Memorizza automaticamente i risultati Genietto</label><p class="mut">Solo rapporti completati e statistiche aggregate, senza IP, MAC o log.</p><label><input type="checkbox" name="protect_resources" value="1"> Proteggi le risorse del gateway</label><p class="mut">Interrompe soltanto questa osservazione dopo tre campioni consecutivi sotto 128 MiB di RAM disponibile. Non modifica firewall, servizi o QoS.</p><p>Una nuova raccolta""")
edit(p, "    if($status==='interrupted'&&$checkpoint", """    if($checkpoint)echo '<p>Memoria automatica: '.(($r['auto_memory']??false)===true?'abilitata':'disabilitata').' · Protezione risorse: '.(($r['protect_resources']??false)===true?'abilitata':'disabilitata').'</p>';
    if(!empty($r['memory_auto_error']))echo '<p class="msg warn" role="status">Salvataggio automatico non riuscito. Il rapporto resta disponibile; usa Memorizza risultati.</p>';
    if($status==='interrupted'&&$checkpoint""")
edit(p, "Installa un motore, aggiungi un modello, poi avvialo. Questa pagina è disponibile anche usando IPTM nativo o un servizio esterno.",
"Facoltativo: Genietto funziona senza modelli. Per usare un modello locale: 1. Installa il motore Atom. 2. Aggiungi un modello. 3. Avvialo. Disponibile anche con Genietto nativo o un servizio esterno.")
for name, raw in list(data.items()):
    if name != "CHANGELOG.md" and (name.endswith((".py",".php",".js",".css",".md",".txt")) or name == "runtime/iptm-helper"):
        data[name] = re.sub(rb"(?<![0-9.])7\.0\.32(?![0-9])", b"7.0.33", raw)
data["CHANGELOG.md"] = ("## 7.0.33 — Genietto, candidato\n\n"
    "- Memoria aggregata automatica a fine osservazione, solo con consenso per sessione.\n"
    "- Protezione facoltativa dell'osservatore sotto pressione RAM critica; nessuna modifica a firewall o servizi.\n"
    "- Ripresa dopo boot invariata e separatamente autorizzata; guida locale semplificata.\n\n").encode() + data["CHANGELOG.md"]
for name, raw in data.items():
    if name.endswith(".py"):
        compile(raw, name, "exec")
for name, raw in data.items():
    if sha(raw) != m["sha256"][name]:
        (ROOT / name).write_bytes(raw)
m["version"] = "7.0.33"
m["sha256"] = {name: sha(raw) for name, raw in data.items()}
mf.write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
for old, new in (("installer/build_setup_7032.py","installer/build_setup_7033.py"),
                 ("security/build_native_7032.py","security/build_native_7033.py")):
    s = (ROOT / old).read_text().replace("7.0.32","7.0.33").replace("build_setup_7032","build_setup_7033").replace("v7.0.31:extensions/","v7.0.32:extensions/")
    (ROOT / new).write_text(s)
