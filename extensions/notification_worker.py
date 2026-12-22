#!/usr/bin/env python3
"""Bounded, unprivileged notification delivery. No proxy or redirects; DNS pinned to public IP."""
import contextlib, hashlib, fcntl, http.client, ipaddress, json, os, pathlib, re, secrets, signal, socket, ssl, stat, sys, time, urllib.parse
MAX_JOBS=64
MAX_AGE=86400

def public_ip(value):
    addr=ipaddress.ip_address(value)
    if addr.version==6 and (addr not in ipaddress.ip_network('2000::/3') or addr.ipv4_mapped or addr.sixtofour or addr.teredo): return False
    return addr.is_global and not addr.is_multicast and not addr.is_reserved and not addr.is_link_local

def target(url, resolver=socket.getaddrinfo):
    if not isinstance(url,str) or len(url)>512 or re.search(r'[\x00-\x20\x7f\\]',url): raise ValueError('URL non valida')
    u=urllib.parse.urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None or u.fragment or u.port not in (None,443): raise ValueError('Solo HTTPS pubblico porta 443')
    host=u.hostname.encode('idna').decode('ascii')
    if '%' in host or not re.fullmatch(r'[A-Za-z0-9.:-]+',host): raise ValueError('Host non valido')
    ips=list(dict.fromkeys(x[4][0] for x in resolver(host,443,type=socket.SOCK_STREAM)))
    if not ips or not all(public_ip(ip) for ip in ips): raise ValueError('Destinazione non pubblica')
    return host,ips[0],(u.path or '/')+('?' + u.query if u.query else '')

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,ip):
        super().__init__(host,443,timeout=4,context=ssl.create_default_context()); self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,443),self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException: raw.close(); raise

def send(url,fields):
    old=signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError()))
    signal.alarm(6)
    try:
        host,ip,path=target(url); conn=PinnedHTTPS(host,ip)
        try:
            body=urllib.parse.urlencode(fields).encode('ascii')
            conn.request('POST',path,body,{'Content-Type':'application/x-www-form-urlencoded','User-Agent':'IPTM-notify'})
            response=conn.getresponse()
            return 200<=response.status<300
        finally: conn.close()
    except (OSError,ValueError,http.client.HTTPException,UnicodeError): return False
    finally: signal.alarm(0); signal.signal(signal.SIGALRM,old)

def safe_read(path,limit=16384):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as fp:
        st=os.fstat(fp.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or st.st_mode&0o077 or st.st_size>limit: raise ValueError('File non protetto')
        raw=fp.read(limit+1)
        if len(raw)>limit: raise ValueError('File eccessivo')
        return raw

def config(data):
    raw=safe_read(data/'notify.env').decode('utf-8'); result={}
    for line in raw.splitlines():
        m=re.fullmatch(r"(TG_TOKEN|TG_CHAT|WEBHOOK)='([^'\x00-\x1f]*)'",line)
        if not m or m[1] in result: raise ValueError('Configurazione non valida')
        result[m[1]]=m[2]
    return dict(tg_token=result.get('TG_TOKEN',''),tg_chat=result.get('TG_CHAT',''),webhook=result.get('WEBHOOK',''))

def deliver(c,msg,channels=None):
    out={}; token=c.get('tg_token',''); chat=c.get('tg_chat',''); wh=c.get('webhook','')
    if token or chat:
        if channels is None or 'Telegram' in channels:
            out['Telegram']=bool(isinstance(token,str) and isinstance(chat,str) and re.fullmatch(r'\d{5,12}:[A-Za-z0-9_-]{30,50}',token) and re.fullmatch(r'-?\d{3,20}',chat) and send('https://api.telegram.org/bot'+token+'/sendMessage',{'chat_id':chat,'text':msg}))
    if wh and (channels is None or 'Webhook' in channels): out['Webhook']=send(wh,{'message':msg})
    return out

def queue_dir(data):
    d=data/'notification-queue'; d.mkdir(mode=0o700,exist_ok=True)
    for p in (data,d):
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o022 or (p==d and st.st_mode&0o077): raise ValueError('Directory coda non protetta')
    return d

def put(path,job):
    temp=path.parent/('.tmp-'+secrets.token_hex(16))
    try:
        fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as f: json.dump(job,f,ensure_ascii=True); f.flush(); os.fsync(f.fileno())
        os.replace(temp,path)
        dfd=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError): temp.unlink()

# Independent producer/consumer counters, written under their existing locks.
# Operational telemetry only: a crash between a queue change and a counter
# update can lose a count; never use these counters for delivery decisions.
COUNTERS = {'enqueue': ('queued','full'),
            'worker': ('delivered','invalid','cancelled','expired','retry')}

def record(d,owner,event):
    try:
        allowed=COUNTERS[owner]
        if event not in allowed: raise ValueError('Contatore non valido')
        path=d/(owner+'-stats.state')
        try: old=json.loads(safe_read(path,4096))
        except FileNotFoundError: old={}
        if not isinstance(old,dict) or any(k not in allowed or type(v) is not int or not 0<=v<=2**53-1 for k,v in old.items()):
            raise ValueError('Statistiche non valide')
        old[event]=min(2**53-1,old.get(event,0)+1)
        put(path,old)
    except (OSError,ValueError,TypeError):
        print('IPTM notifica: statistiche non aggiornate',file=sys.stderr)

def validate_job(job,now):
    if not isinstance(job,dict) or not isinstance(job.get('message'),str) or len(job['message'])>2048:
        raise ValueError('Job non valido')
    if not all(type(job.get(k)) is int for k in ('created','next','attempt')) or not 0<=job['attempt']<=5 or not 0<job['created']<=now+60 or not job['created']<=job['next']<=job['created']+MAX_AGE+3600:
        raise ValueError('Tempi job non validi')
    if not isinstance(job.get('config_sha'),str) or not re.fullmatch(r'[0-9a-f]{64}',job['config_sha']):
        raise ValueError('Impronta job non valida')
    if job.get('kind') not in (None,*AUTO_KINDS):raise ValueError('Tipo job non valido')
    channels=job.get('channels')
    if channels is not None and (not isinstance(channels,list) or not channels or len(channels)>2 or any(not isinstance(x,str) or x not in ('Telegram','Webhook') for x in channels) or len(set(channels))!=len(channels)):
        raise ValueError('Canali job non validi')
    return job


# Opt-in incident notifications, independent of dashboard requests.
# Use the same thresholds and discontinuity rules as the PHP local report.
INCIDENT_KIND='ct_incident'
MONITOR_KIND='monitor_health'
MONITOR_STATE='monitor-health.state'
AUTO_KINDS=(INCIDENT_KIND,MONITOR_KIND)
INCIDENT_STATE='ct-incident.state'

def incident_events(samples, now):
    if not isinstance(samples,list) or len(samples)>288:
        raise ValueError('invalid samples')
    state='unknown'; high=low=0; last=None; events=[]
    for s in samples:
        if not isinstance(s,dict) or type(s.get('at')) is not int or s['at']<=0 or (last and s['at']<=last['at']) or not isinstance(s.get('boot'),str):
            raise ValueError('invalid sample')
        ct=s.get('ct'); cap=s.get('max')
        ratio=100*ct/cap if type(ct) is int and 0<=ct<2**63 and type(cap) is int and 0<cap<2**63 else None
        gap=not last or s['boot']!=last['boot'] or s['at']-last['at']>900 or cap!=last.get('max')
        if gap or ratio is None:
            if state=='pressure':
                events.append((s['at'],'interrupted',None))
            state='unknown'; high=low=0
        if ratio is not None:
            if ratio>=85:
                high+=1;low=0
                if high>=2 and state!='pressure':
                    state='pressure';events.append((s['at'],'pressure',ratio))
            elif ratio<=70:
                low+=1;high=0
                if low>=2 and state!='normal':
                    if state=='pressure':events.append((s['at'],'normal',ratio))
                    state='normal'
            else:high=low=0
        last=s
    if not last or now-last['at']>900 or last['at']>now+60:
        return []
    return events

def incident_enabled(data, c, kind=INCIDENT_KIND):
    # Require explicit consent and agreement of both saved config sources.
    # A partially completed save cannot redirect an incident to old credentials.
    try:
        s=json.loads(safe_read(data/'settings.json',2097152))
        n=s.get('notify') if isinstance(s,dict) else None
        if not isinstance(n,dict) or not isinstance(n.get('ev'),list) or kind not in AUTO_KINDS or kind not in n['ev']:
            return False
        return bool(c.get('tg_token') or c.get('webhook')) and all(isinstance(n.get(k,''),str) and n.get(k,'')==c.get(k,'') for k in ('tg_token','tg_chat','webhook'))
    except (OSError,ValueError,TypeError):
        return False

def incident_prepare(data,d,c,now):
    # Called under the existing drain lock. No historical replay at activation,
    # after destination changes, or after an unreadable history.
    path=d/INCIDENT_STATE
    if not incident_enabled(data,c):
        path.unlink(missing_ok=True)
        return
    fp=hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()
    try:
        cursor=json.loads(safe_read(path,4096))
        if not isinstance(cursor,dict) or set(cursor)!={'fingerprint','after'} or type(cursor['after']) is not int or not 0<cursor['after']<=now+60:
            raise ValueError('invalid incident cursor')
    except FileNotFoundError:
        cursor=None
    if cursor is None or cursor['fingerprint']!=fp:
        put(path,{'fingerprint':fp,'after':now})
        return
    try:
        events=incident_events(json.loads(safe_read(data/'aggregate-observations.json',2097152)),now)
    except FileNotFoundError:
        return
    for at,event,ratio in events:
        if at<=cursor['after'] or at>now+60:continue
        # Do not backfill old events following a worker outage.
        if now-at>900:
            cursor['after']=at;continue
        if event=='interrupted':
            msg='IPTM: monitoraggio conntrack interrotto; stato non determinato.'
        elif event=='pressure':
            msg=f'IPTM: pressione conntrack osservata ({ratio:.1f}%).'
        else:
            msg=f'IPTM: occupazione conntrack rientrata ({ratio:.1f}%).'
        # Record cursor after durable enqueue; a crash between these writes
        # can duplicate a notification, but does not silently lose a queued event.
        if not enqueue(data,msg,kind=INCIDENT_KIND,expected=fp):
            break
        cursor['after']=at
        put(path,cursor)
    put(path,cursor)


def monitor_observation(data,now):
    try:
        samples=json.loads(safe_read(data/'aggregate-observations.json',2097152))
        if not isinstance(samples,list) or not samples or len(samples)>288:
            return False
        previous=0
        for row in samples:
            if not isinstance(row,dict) or type(row.get('at')) is not int or row['at']<=previous:
                return False
            previous=row['at']
        s=samples[-1]
        boot=safe_boot()
        return (boot is not None and s.get('boot')==boot and
                -60<=now-s['at']<=900 and type(s.get('ct')) is int and s['ct']>=0 and
                type(s.get('max')) is int and s['max']>0)
    except (OSError,ValueError,TypeError):
        return False

def safe_boot():
    try:
        with open('/proc/sys/kernel/random/boot_id','r',encoding='ascii') as f:
            value=f.read(80).strip()
        return value if re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value) else None
    except (OSError,ValueError):
        return None

def monitor_step(old, healthy, now):
    # Confirm a sustained condition, not multiple worker invocations in one minute.
    result=dict(old); wanted='healthy' if healthy else 'unavailable'
    if result['candidate']!=wanted:
        result.update(candidate=wanted,since=now)
    event=None
    if result['status']!=wanted and now-result['since']>=300:
        if wanted=='unavailable':
            event='unavailable'
        elif result['status']=='unavailable':
            event='restored'
        result['status']=wanted
    return result,event

def monitor_prepare(data,d,c,now):
    path=d/MONITOR_STATE
    if not incident_enabled(data,c,MONITOR_KIND):
        path.unlink(missing_ok=True)
        return
    fp=hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()
    try:
        old=json.loads(safe_read(path,4096))
        if (not isinstance(old,dict) or set(old)!={'fingerprint','status','candidate','since','last'} or
            old['status'] not in ('unknown','healthy','unavailable') or
            old['candidate'] not in ('unknown','healthy','unavailable') or
            not all(type(old[k]) is int for k in ('since','last')) or
            not 0<old['since']<=old['last']<=now+60):
            raise ValueError('invalid monitor cursor')
    except FileNotFoundError:
        old=None
    # After an extended worker gap or clock reversal discard continuity evidence,
    # retaining the last notified state only for the same destination.
    if old is None or old['fingerprint']!=fp:
        old={'fingerprint':fp,'status':'unknown','candidate':'unknown','since':now,'last':now}
    elif now<old['last'] or now-old['last']>900:
        old.update(candidate='unknown',since=now,last=now)
    new,event=monitor_step(old,monitor_observation(data,now),now)
    new['last']=now
    if event:
        msg=('IPTM: campioni conntrack assenti, obsoleti o non validi; monitoraggio non disponibile.'
             if event=='unavailable' else
             'IPTM: acquisizione conntrack nuovamente disponibile; verificare lo stato di occupazione.')
        if not enqueue(data,msg,kind=MONITOR_KIND,expected=fp):
            # Preserve candidate duration for retry, not a false delivered state.
            new['status']=old['status']
    put(path,new)

def enqueue(data,msg,*,kind=None,expected=None):
    c=config(data) if (data/'notify.env').exists() else {}
    if not c.get('tg_token') and not c.get('webhook'): return kind is None
    if kind not in (None,*AUTO_KINDS): raise ValueError('invalid event type')
    if kind in AUTO_KINDS and not incident_enabled(data,c,kind): return False
    fingerprint=hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()
    if expected is not None and expected!=fingerprint:return False
    d=queue_dir(data)
    fd=os.open(d/'enqueue.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'rb') as lock:
        st=os.fstat(lock.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1: raise ValueError('Lock non protetto')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sum(1 for _ in d.glob('*.json'))>=MAX_JOBS:
            record(d,'enqueue','full'); return False
        now=int(time.time())
        job={'created':now,'next':now,'attempt':0,'message':msg[:2048],'config_sha':fingerprint}
        if kind is not None:job['kind']=kind
        put(d/(f'{now:012d}-'+secrets.token_hex(16)+'.json'),job); record(d,'enqueue','queued'); return True

def drain(data,delivery=deliver):
    d=queue_dir(data); now=int(time.time())
    fd=os.open(d/'worker.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'rb') as lock:
        st=os.fstat(lock.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1: raise ValueError('Lock worker non protetto')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        c=config(data) if (data/'notify.env').exists() else {}
        fingerprint=hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()
        try:incident_prepare(data,d,c,now)
        except (OSError,ValueError,TypeError):
            print('IPTM notifica: monitoraggio incidenti non disponibile',file=sys.stderr)
        try:monitor_prepare(data,d,c,now)
        except (OSError,ValueError,TypeError):
            print('IPTM notifica: controllo disponibilita monitor non riuscito',file=sys.stderr)
        processed=0
        for path in sorted(d.glob('*.json'))[:MAX_JOBS]:
            try:
                job=validate_job(json.loads(safe_read(path)),now)
            except (OSError,ValueError,TypeError,KeyError):
                path.unlink(missing_ok=True); record(d,'worker','invalid'); print('IPTM notifica: job non valido eliminato',file=sys.stderr); continue
            if job.get('kind') in AUTO_KINDS and not incident_enabled(data,c,job['kind']):
                path.unlink();record(d,'worker','cancelled');continue
            if job.get('config_sha')!=fingerprint:
                path.unlink(); record(d,'worker','cancelled'); print('IPTM notifica: destinazione cambiata, job annullato',file=sys.stderr); continue
            if now-job['created']>MAX_AGE or job['attempt']>=5:
                path.unlink(); record(d,'worker','expired'); print('IPTM notifica: job scaduto',file=sys.stderr); continue
            if job['next']>now or processed>=4: continue
            result=delivery(c,job['message'],job.get('channels')); processed+=1
            failed=[k for k,v in result.items() if not v]
            if not result:
                path.unlink(); record(d,'worker','cancelled'); continue
            if not failed: path.unlink(); record(d,'worker','delivered'); continue
            job.update(channels=failed,attempt=job['attempt']+1,next=now+min(3600,60*2**job['attempt'])); put(path,job); record(d,'worker','retry')
            print('IPTM notifica: invio fallito, nuovo tentativo',file=sys.stderr)
        return processed

# BEGIN ADVISORY STEPS (generated by tools/sync_wave.py)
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
# END ADVISORY STEPS

# BEGIN IPTM ADVICE (generated by tools/sync_wave.py)
"""Local saved configuration only; never infer active kernel policy from the draft."""


def iptm_advice(settings, advisory_steps):
    def flag(name):
        value = settings.get(name)
        if type(value) in (str, bool, int) and value in (0, 1, "0", "1"):
            return bool(int(value))
        return None

    networks = settings.get("mgmt_nets")
    protected = flag("lockout_on")
    drop = flag("final_drop")
    access = None
    if drop is False:
        access = True
    elif drop is True:
        if protected is False or (isinstance(networks, str) and not networks.strip()):
            access = False
        elif protected and isinstance(networks, str):
            access = True
    checks = (
        (
            "settings.final_drop+lockout_on+mgmt_nets",
            access,
            "Prima del blocco finale verifica anti-lockout e reti di gestione. Conserva una console di recupero.",
        ),
        (
            "settings.spi",
            flag("spi"),
            "Verifica il tracciamento delle connessioni e il traffico di risposta.",
        ),
        (
            "settings.lockout_on",
            protected,
            "Controlla la protezione degli accessi amministrativi.",
        ),
        (
            "settings.ssh_limit",
            flag("ssh_limit"),
            "Verifica i limiti SSH e le eventuali protezioni esterne.",
        ),
        (
            "settings.portscan",
            flag("portscan"),
            "Valuta il rilevamento delle scansioni e i falsi positivi.",
        ),
    )
    result = advisory_steps(checks)
    states = [step["state"] for step in result["steps"]]
    result["coverage"] = {
        "evidence": len(checks),
        "clear": len(checks) - len(states),
        "review": states.count("review"),
        "unknown": states.count("unknown"),
    }
    return result
# END IPTM ADVICE

# BEGIN GENIETTO CHECK (generated by tools/sync_wave.py)
"""Canonical fragment embedded in the installed, unprivileged notification worker."""


def genietto_check(data):
    directory = data.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != os.geteuid()
        or directory.st_mode & 0o077
    ):
        raise ValueError("Directory dati non protetta")
    result = {"schema": 1, "checked_at": int(time.time()), "available": False}
    try:
        raw = safe_read(data / "settings.json", 2097152)
        settings = json.loads(raw)
        if not isinstance(settings, dict) or not settings:
            raise ValueError("Impostazioni non disponibili")
        advice = iptm_advice(settings, advisory_steps)
        result.update(
            available=True, revision=hashlib.sha256(raw).hexdigest(), **advice
        )
        # Compare only fixed evidence identifiers with the previous report:
        # a new or escalated item is a regression cue, never an action.
        previous = {}
        try:
            old = json.loads(safe_read(data / "genietto-state.json", 65536))
            if (
                isinstance(old, dict)
                and old.get("schema") == 1
                and isinstance(old.get("steps"), list)
            ):
                previous = {
                    step.get("source"): step.get("state")
                    for step in old["steps"]
                    if isinstance(step, dict) and isinstance(step.get("source"), str)
                }
        except (OSError, ValueError, RecursionError):
            previous = {}
        severity = {"unknown": 1, "review": 2}
        current = {step["source"]: step["state"] for step in result["steps"]}
        result["regressions"] = sorted(
            source
            for source, state in current.items()
            if severity[state] > severity.get(previous.get(source), 0)
        )
        result["resolved"] = sorted(
            source for source in previous if source not in current
        )
    except (OSError, ValueError, RecursionError):
        # Replace a previous good assessment even if the new snapshot is unreadable.
        pass
    put(data / "genietto-state.json", result)
# END GENIETTO CHECK

def main():
    if os.geteuid()==0: raise ValueError('Worker non deve operare come root')
    cmd=sys.argv[1]
    if cmd=='test':
        raw=sys.stdin.buffer.read(16385)
        if len(raw)>16384: raise ValueError('Richiesta eccessiva')
        obj=json.loads(raw); print(json.dumps(deliver(obj['config'],obj['message']))); return
    data=pathlib.Path(sys.argv[2]);
    if cmd=='enqueue':
        if not enqueue(data,sys.stdin.buffer.read(8192).decode('utf-8','replace')): raise ValueError('Coda piena')
    elif cmd=='genietto-check':
        genietto_check(data)
    elif cmd=='drain':
        # A rollback to a pre-worker release must not continue delivering queued events.
        with open('/usr/local/sbin/iptm-helper','rb') as current: header=current.read(512)
        version=pathlib.Path(__file__).parent.parent.name
        if not re.search(rb'^# iptm-helper v'+re.escape(version.encode())+rb'\s',header,re.M): return
        drain(data)
    else: raise ValueError('Comando non riconosciuto')
if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,TypeError,IndexError): print('IPTM notifica: operazione non riuscita',file=sys.stderr); sys.exit(1)
