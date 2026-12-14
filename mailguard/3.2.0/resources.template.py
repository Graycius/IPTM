def resource_profile_v320():
    # Bound new background work, never kill an in-flight IMAP mutation.
    available=C.available_kib()
    total=0
    swap_used=0
    pressure=0.0
    try:
        values={}
        for line in C.Path('/proc/meminfo').read_text().splitlines():
            k,v=line.split(':',1)
            if k in ('MemTotal','SwapTotal','SwapFree'):
                values[k]=int(v.split()[0])
        total=values.get('MemTotal',0)
        swap_used=max(0,values.get('SwapTotal',0)-values.get('SwapFree',0))
    except (OSError,ValueError,IndexError):
        pass
    try:
        full=next(l for l in C.Path('/proc/pressure/memory').read_text().splitlines() if l.startswith('full '))
        pressure=float(next(x.split('=',1)[1] for x in full.split() if x.startswith('avg10=')))
        if not C.math.isfinite(pressure):pressure=0.0
    except (OSError,ValueError,IndexError,StopIteration):
        pass
    used,limit=C.cgroup_usage()
    if used is not None and limit is not None:
        available=min(available,max(0,(limit-used)//1024))
    workers,batch,prefetch=C.resource_limits_v320(available,total,pressure)
    return {'available':available,'swap_used':swap_used,'pressure':pressure,'workers':workers,'batch':batch,'prefetch':prefetch}

def resource_limits_v320(available,total,pressure):
    if available<131072:
        return (0,1,False)
    if available<524288 or pressure>=2:
        return (1,8,False)
    if available<1048576 or total<=3145728:
        return (2,24,available>=786432 and pressure<1)
    return (4,64,True)

def restore_status_v320(enabled,active,block=False):
    return ('Ripristino lotto verificato' if block else 'Ripristino verificato')+(': filtro gia in pausa, resta in pausa' if not enabled else ': simulazione ripristinata' if not active else ': filtro attivo ripristinato')
