#!/usr/bin/env python3
"""Materialize the reviewed 7.0.29 patch from the exact 7.0.28 native manifest."""
import hashlib, json, pathlib, re
ROOT=pathlib.Path(__file__).resolve().parents[1]
OLD='7.0.28'; NEW='7.0.29'
M=ROOT/'native-manifest.json'
def sha(b):return hashlib.sha256(b).hexdigest()
def replace(s,a,b):
    if s.count(a)!=1:raise RuntimeError('Unexpected patch anchor: '+a[:120])
    return s.replace(a,b)
def patch():
    m=json.loads(M.read_bytes())
    if m['version']!=OLD or len(m['sha256'])!=129:raise RuntimeError('Expected native 7.0.28')
    data={n:(ROOT/n).read_bytes() for n in m['sha256']}
    for n,b in data.items():
        if sha(b)!=m['sha256'][n]:raise RuntimeError('Source drift: '+n)
    for n in data:
        if n.endswith(('.py','.php','.js','.css','.md','.txt')) or n=='runtime/iptm-helper':
            # Avoid modifying unrelated numeric substrings (e.g. addresses).
            data[n]=re.sub(rb'(?<![0-9.])7\.0\.28(?![0-9])',NEW.encode(),data[n])
    p='extensions/operator_insights.py';s=data[p].decode()
    s=replace(s,'def observe():\n', '''RESUME_SCHEMA=1
RESUME_TIMER='iptm-advisor-resume.timer'
RESUME_SERVICE='iptm-advisor-resume.service'

def advisor_boot_id():
    value=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value):raise ValueError('Identificativo boot non valido')
    return value

def resume_remaining(r):
    hours=r.get('hours')
    seconds=r.get('observed_seconds')
    if r.get('resume_schema')!=RESUME_SCHEMA or type(hours)!=int or hours not in DURATIONS or type(seconds)!=int or not 0<=seconds<=hours*3600:return 0
    return hours*3600-seconds

def resume_eligible(r,boot,automatic):
    if r.get('status') not in ('queued','running','interrupted') or resume_remaining(r)<=0:return False
    if automatic and (r.get('resume_after_boot') is not True or r.get('boot_id')==boot):return False
    return True

def ensure_resume_timer():
    # Fixed root-owned unit, stable helper path across supported updates.
    base=Path('/etc/systemd/system')
    service=("[Unit]\\nDescription=IPTM resume opted-in observation after boot\\n"
             "Wants=network-online.target\\nAfter=network-online.target iptm-update-recover.service\\n"
             "[Service]\\nType=oneshot\\nExecStart=/usr/local/sbin/iptm-helper advisor boot-resume\\n"
             "StandardInput=null\\nTimeoutStartSec=45\\nUMask=0077\\n")
    timer=("[Unit]\\nDescription=IPTM optional observation recovery at boot\\n"
           "[Timer]\\nOnBootSec=120s\\nAccuracySec=15s\\nUnit="+RESUME_SERVICE+"\\n"
           "[Install]\\nWantedBy=timers.target\\n")
    for name,content in ((RESUME_SERVICE,service),(RESUME_TIMER,timer)):
        path=base/name;raw=content.encode()
        if os.path.lexists(path):
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022 or path.read_bytes()!=raw:
                raise ValueError('Unità ripresa già presente ma non riconosciuta')
        else:durable_replace(path,raw,mode=0o644,create_only=True)
    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=8,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    # Only enable for future boots; never start the timer immediately.
    subprocess.run(['/usr/bin/systemctl','enable',RESUME_TIMER],check=True,timeout=8,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def resume_observation(r,automatic=False):
    boot=advisor_boot_id()
    if not resume_eligible(r,boot,automatic):
        if automatic:return {'ok':True,'resumed':False}
        raise ValueError('Nessuna osservazione interrotta con checkpoint compatibile')
    if os.path.lexists('/var/lib/iptm-update-recovery/pending.json'):
        raise ValueError('Aggiornamento pendente: ripresa non consentita')
    require_no_browser_upload()
    if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT,DOWNLOAD_UNIT)):
        raise ValueError('Altra attività Advisor in corso')
    r.update(status='queued',boot_id=boot,resumes=int(r.get('resumes',0))+1,updated=int(time.time()))
    r.pop('diagnostic',None)
    asave('report.json',r)
    try:alaunch('iptm-advisor','observe',resume_remaining(r)+120)
    except Exception:
        r.update(status='error',diagnostic='Ripresa non riuscita; nessun tentativo automatico ripetuto.')
        asave('report.json',r);raise
    return {'ok':True,'resumed':True}

def observe():
''')
    s=replace(s,"    r=aload('report.json');r['status']='running';asave('report.json',r)\n    deadline=time.monotonic()+r['hours']*3600;last=int(time.time())-1;eve_last=r['started'];mean=0.0;m2=0.0;valid=0",
'''    r=aload('report.json')
    remaining=resume_remaining(r)
    if r.get('status')!='queued' or remaining<=0:raise ValueError('Checkpoint osservazione non valido')
    r['status']='running';asave('report.json',r)
    base=r['observed_seconds'];segment_start=time.monotonic()
    deadline=segment_start+remaining;last=int(time.time())-1;eve_last=int(time.time()) if r.get('resumes',0) else r['started']
    valid,mean,m2=r.get('flow_statistics',[0,0.0,0.0])
    def checkpoint():
        r['observed_seconds']=min(r['hours']*3600,base+max(0,int(time.monotonic()-segment_start)))
        r['flow_statistics']=[valid,mean,m2]
''')
    s=replace(s,"            r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)\n            time.sleep", "            checkpoint();r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)\n            time.sleep")
    s=replace(s,"    r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)\n\n\ndef external_summary", "    checkpoint();r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)\n\n\ndef external_summary")
    s=replace(s,"        if op=='key':", """        if op=='boot-resume':
            if arequest()!={}:raise ValueError('Richiesta boot non valida')
            return resume_observation(aload('report.json'),automatic=True)
        if op=='key':""")
    s=replace(s,"        if op in ('start','infer','test','local-prepare'", "        if op in ('start','resume','infer','test','local-prepare'")
    s=replace(s,"        if op=='stop':", """        if op=='resume':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            return resume_observation(aload('report.json'))
        if op=='stop':""")
    s=replace(s,"if set(d)!= {'hours','areas'} or type(d['hours'])", "if set(d) not in ({'hours','areas'},{'hours','areas','resume_after_boot'}) or type(d.get('resume_after_boot',False)) is not bool or type(d['hours'])")
    s=replace(s,"            r.update(status='queued',started=int(time.time()),hours=d['hours'],areas=list(dict.fromkeys(d['areas'])),blocks={},vpn_destinations={},recommendations=[])",
'''            auto=d.get('resume_after_boot',False)
            if auto:ensure_resume_timer()
            r.update(status='queued',started=int(time.time()),hours=d['hours'],areas=list(dict.fromkeys(d['areas'])),blocks={},vpn_destinations={},recommendations=[],resume_schema=RESUME_SCHEMA,resume_after_boot=auto,boot_id=advisor_boot_id(),observed_seconds=0,resumes=0,flow_statistics=[0,0.0,0.0])''')
    # Never make manual stop contingent on the worker still being active.
    s=replace(s,"if r.get('status') in ('running','queued'):r['status']='stopped';r['recommendations']=arecommend(r);asave('report.json',r)",
              "if r.get('status') in ('running','queued','interrupted'):r['status']='stopped';r['resume_after_boot']=False;r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)")
    data[p]=s.encode()
    p='runtime/iptm-helper';s=data[p].decode()
    s=replace(s,'^(status|configure|start|stop|clear|infer|test|key|','^(status|configure|start|resume|boot-resume|stop|clear|infer|test|key|')
    data[p]=s.encode()
    p='actions/diagnostics.php';s=data[p].decode()
    s=replace(s,"['start','stop','clear','configure'","['start','resume','stop','clear','configure'")
    s=replace(s,"$payload=['hours'=>(int)$_POST['hours'],'areas'=>array_values($_POST['areas'])];",
'''if(isset($_POST['resume_after_boot'])&&$_POST['resume_after_boot']!=='1')throw new InvalidArgumentException('Opzione ripresa non valida.');
            $payload=['hours'=>(int)$_POST['hours'],'areas'=>array_values($_POST['areas']),'resume_after_boot'=>($_POST['resume_after_boot']??null)==='1'];
        }elseif($op==='resume'){
            if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma richiesta.');
            $payload=['confirm'=>true];''')
    data[p]=s.encode()
    p='modules/32_diagnostics_pages.php';s=data[p].decode()
    s=replace(s,"    if($active){$pct=min(99,max(0,(int)(100*(time()-(int)($r['started']??time()))/max(3600,(int)($r['hours']??1)*3600))));",
'''    $checkpoint=($r['resume_schema']??null)===1 && isset($r['observed_seconds']) && is_int($r['observed_seconds']);
    if($checkpoint){$remaining=max(0,(int)($r['hours']??0)*3600-$r['observed_seconds']);echo '<p><strong>Tempo residuo:</strong> '.(int)ceil($remaining/60).' min · <strong>Riprese:</strong> '.(int)($r['resumes']??0).' · <strong>Ripresa al boot:</strong> '.(!empty($r['resume_after_boot'])?'abilitata':'disabilitata').'</p>';}
    if($status==='interrupted'&&$checkpoint&&$remaining>0&&!$aiActive&&!$downloadActive&&!$uploadPending&&empty($j['local']['active'])){
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'resume']);echo '<label><input name="confirm" value="1" type="checkbox" required> Conserva i campioni e riprendi per il tempo residuo.</label>';iptm_view_submit('Riprendi analisi interrotta');
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'stop']);iptm_view_submit('Arresta definitivamente e conserva campioni','d');
    }
    if($active){$elapsed=$checkpoint?$r['observed_seconds']:max(0,time()-(int)($r['started']??time()));$pct=min(99,max(0,(int)(100*$elapsed/max(3600,(int)($r['hours']??1)*3600))));''')
    s=replace(s,"echo '</fieldset><p>Una nuova raccolta sostituisce",'''echo '</fieldset><label><input type="checkbox" name="resume_after_boot" value="1"> Riprendi automaticamente dopo il riavvio del sistema</label><p class="mut">Facoltativo: conserva i campioni e il tempo residuo. Il tempo a sistema spento non conta. Non riavvia richieste IA esterne.</p><p>Una nuova raccolta sostituisce''')
    data[p]=s.encode()
    data['CHANGELOG.md']=(b'## 7.0.29 - Ripresa facoltativa osservazione dopo il boot\n\n- Checkpoint temporali e statistici, ripresa manuale o automatica autorizzata per sessione; nessuna richiesta IA automatica.\n\n'+data['CHANGELOG.md'])
    for n,b in data.items():
        if sha(b)!=m['sha256'][n]:(ROOT/n).write_bytes(b)
    m['version']=NEW;m['sha256']={n:sha(b) for n,b in data.items()}
    M.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':patch()
