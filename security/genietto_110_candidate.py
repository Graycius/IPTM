"""Genietto native intelligence core: deterministic, dependency-free strategies.

Domain adapters own all storage, feature extraction, thresholds and actions.
The core accepts only supplied evidence; no I/O, network, model or privileges.
"""
import math as _genietto_math
import re as _genietto_re

GENIETTO_CORE_ABI=1
GENIETTO_CORE_VERSION='1.1.0'


def genietto_sufficient(valid, hits, minimum, required, veto=False):
    """Common evidence gate: missing/invalid evidence and veto mean abstain."""
    return (veto is False and all(type(x) is int for x in (valid,hits,minimum,required))
            and 0<=hits<=valid and valid>=minimum>=1 and hits>=required>=1)


def genietto_track(row,value):
    """A missing observation breaks continuity without becoming negative evidence."""
    if type(value) is not bool:
        row['streak']=0
        return
    row['valid']+=1
    if value:
        row['hits']+=1
        row['streak']+=1
        row['longest']=max(row['longest'],row['streak'])
    else:row['streak']=0


def genietto_baseline(row,value,floor,*,upper_only=False,variance_key='variance',held_key='held'):
    """Incremental bounded moments; hold outliers rather than learn them."""
    def numeric(x,lo,hi):
        return type(x) in (int,float) and lo<=x<=hi and _genietto_math.isfinite(x)
    if not numeric(value,0,10**9) or not numeric(floor,0,10**9):return None
    if not isinstance(row,dict):return None
    n=row.get('n');mean=row.get('mean');variance=row.get(variance_key)
    if type(n) is not int or not 0<=n<=10**9 or not numeric(mean,0,10**9) or not numeric(variance,0,10**18):return None
    if held_key is not None and (type(row.get(held_key)) is not int or row[held_key]<0):return None
    delta=value-mean
    spike=n>=10 and (delta if upper_only else abs(delta))>max(floor,4*_genietto_math.sqrt(max(0,row[variance_key])))
    if spike:
        if held_key is not None:row[held_key]+=1
        return True
    alpha=1/(n+1) if n<20 else .05
    row.update(n=min(n+1,1000000000),mean=mean+alpha*delta)
    row[variance_key]=(1-alpha)*(row[variance_key]+alpha*delta*delta)
    return False


def genietto_evidence_level(row,min_streak=3):
    valid,hits,longest=(row.get(k,0) for k in ('valid','hits','longest'))
    if type(longest) is not int or not genietto_sufficient(valid,hits,5,min_streak) or not min_streak<=longest<=hits:return None
    return 'media' if hits>=5 and hits/valid>=.4 else 'bassa'


def genietto_neighbors(rows,counts,sketch,digest,ttl,*,now=None):
    """Conservative supervised strategy on supplied keyed sketches.
    No storage, self-training, probability claim or action. A nearby ham vetoes.
    """
    if not isinstance(counts,dict) or any(type(counts.get(k)) is not int or not 10<=counts[k]<=1000 for k in ('ham','spam')):return None
    if type(sketch) is not int or not 0<=sketch<2**64 or not isinstance(digest,str) or not digest or type(ttl) is not int or not 0<ttl<=366*86400:return None
    if not isinstance(rows,(list,tuple)) or not 0<len(rows)<=1000:return None
    if now is not None and (type(now) is not int or now<0):return None
    nearby=set();digests=set();labels={}
    for row in rows:
        try:
            value,label,identity,created=(row[k] for k in ('sketch','classification','digest','created'))
        except (KeyError,IndexError,TypeError):return None
        if not isinstance(value,str) or not _genietto_re.fullmatch('[a-f0-9]{16}',value) or label not in ('ham','spam') or not isinstance(identity,str) or type(created) is not int or created<0:return None
        if not identity or len(identity)>128 or (now is not None and not now-ttl<=created<=now):return None
        if identity in labels and labels[identity]!=label:return None
        labels[identity]=label
        distance=(int(value,16)^sketch).bit_count()
        if label=='ham' and (distance<=8 or identity==digest):return None
        if label=='spam' and distance<=3 and identity!=digest and identity not in digests and value not in nearby:
            nearby.add(value);digests.add(identity)
    if rows and genietto_sufficient(len(rows),len(nearby),3,3):
        return {'neighbors':len(nearby),'ham_examples':counts['ham'],'spam_examples':counts['spam'],
                'valid_until':min(r['created'] for r in rows)+ttl}
    return None

def genietto_history_priority(sessions,observed,useful,not_useful):
    """Advisory recurring-evidence flag; not a confidence or action decision."""
    if any(type(x) is not int for x in (sessions,observed,useful,not_useful)):return False
    if not 3<=sessions<=32 or not 0<=observed<=sessions or min(useful,not_useful)<0 or useful+not_useful>observed:return False
    if not_useful>=2 and not_useful>=useful:return False
    return observed>=3 and observed*5>=sessions*3
