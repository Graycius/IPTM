def psi_v400(kind,mode):
    if (kind,mode) not in (('cpu','some'),('io','full'),('memory','full')):
        return None
    try:
        with (C.Path('/proc/pressure')/kind).open() as f:
            data=f.read(4096)
        row=next(l for l in data.splitlines() if l.startswith(mode+' '))
        value=float(next(v[6:] for v in row.split() if v.startswith('avg10=')))
        return value if C.math.isfinite(value) and 0<=value<=100 else None
    except (OSError,ValueError,StopIteration):
        return None

def resource_limits_v400(available,total,pressure,cpu,io):
    workers,batch,prefetch=C.resource_limits_v320(available,total,pressure)
    reasons=[]
    if workers==0:reasons.append('RAM insufficiente')
    elif available<524288 or pressure>=2:reasons.append('Pressione memoria')
    elif total<=3145728:reasons.append('Profilo host leggero')
    if cpu is not None and cpu>=25:
        workers=min(workers,1);batch=min(batch,8);prefetch=False
        reasons.append('Contesa CPU')
    if io is not None and io>=5:
        workers=min(workers,1);batch=min(batch,8);prefetch=False
        reasons.append('Attesa I/O')
    return workers,batch,prefetch,', '.join(reasons) or 'Risorse disponibili'
