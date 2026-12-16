"""Genietto native intelligence core: deterministic, dependency-free strategies.

Domain adapters own all storage, feature extraction, thresholds and actions.
The core accepts only supplied evidence; no I/O, network, model or privileges.
"""
import math as _genietto_math
import re as _genietto_re

GENIETTO_CORE_ABI=1
GENIETTO_CORE_VERSION='1.0.0'


def genietto_sufficient(valid, hits, minimum, required, veto=False):
    """Common evidence gate: missing/invalid evidence and veto mean abstain."""
    return (not veto and all(type(x) is int for x in (valid,hits,minimum,required))
            and 0<=hits<=valid and valid>=minimum>=1 and hits>=required>=1)


def genietto_track(row,value):
    """A missing observation breaks continuity without becoming negative evidence."""
    if value is None:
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
    if value is None:return None
    n=row['n'];mean=row['mean'];delta=value-mean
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


def genietto_neighbors(rows,counts,sketch,digest,ttl):
    """Conservative supervised strategy on supplied keyed sketches.
    No storage, self-training, probability claim or action. A nearby ham vetoes.
    """
    if counts.get('ham',0)<10 or counts.get('spam',0)<10:return None
    nearby=set()
    for row in rows:
        if not _genietto_re.fullmatch('[a-f0-9]{16}',row['sketch']):return None
        distance=(int(row['sketch'],16)^sketch).bit_count()
        if row['classification']=='ham' and distance<=8:return None
        if row['classification']=='spam' and distance<=3 and row['digest']!=digest:
            nearby.add(row['sketch'])
    if rows and genietto_sufficient(len(rows),len(nearby),3,3):
        return {'neighbors':len(nearby),'ham_examples':counts['ham'],'spam_examples':counts['spam'],
                'valid_until':min(r['created'] for r in rows)+ttl}
    return None
