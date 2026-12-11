"""Read-only Windows PC/SC inventory; no APDU, PIN, or card reset."""
import os, ctypes
from ctypes import wintypes as W
from pathlib import Path
class ReaderState(ctypes.Structure):
    _fields_=[('szReader',W.LPCWSTR),('pvUserData',ctypes.c_void_p),('dwCurrentState',W.DWORD),('dwEventState',W.DWORD),('cbAtr',W.DWORD),('rgbAtr',ctypes.c_ubyte*36)]
def readers():
    if os.name!='nt': return {'readers':[],'note':'PC/SC Windows only'}
    dll=ctypes.WinDLL(str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'/'winscard.dll'))
    ctx=ctypes.c_size_t()
    establish=dll.SCardEstablishContext; establish.argtypes=[W.DWORD,ctypes.c_void_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_size_t)]; establish.restype=W.LONG
    release=dll.SCardReleaseContext; release.argtypes=[ctypes.c_size_t]; release.restype=W.LONG
    listing=dll.SCardListReadersW; listing.argtypes=[ctypes.c_size_t,W.LPCWSTR,W.LPWSTR,ctypes.POINTER(W.DWORD)]; listing.restype=W.LONG
    state=dll.SCardGetStatusChangeW; state.argtypes=[ctypes.c_size_t,W.DWORD,ctypes.POINTER(ReaderState),W.DWORD]; state.restype=W.LONG
    rc=establish(0,None,None,ctypes.byref(ctx))
    if rc: return {'readers':[],'note':'PC/SC '+hex(rc&0xffffffff)}
    try:
        n=W.DWORD()
        rc=listing(ctx,None,None,ctypes.byref(n))
        if rc or n.value<2 or n.value>65536: return {'readers':[],'note':'Nessun lettore o PC/SC '+hex(rc&0xffffffff)}
        buf=ctypes.create_unicode_buffer(n.value)
        rc=listing(ctx,None,buf,ctypes.byref(n))
        if rc: return {'readers':[],'note':'PC/SC '+hex(rc&0xffffffff)}
        names=[x for x in buf[:n.value].split('\0') if x]
        if not names: return {'readers':[],'note':'Nessun lettore'}
        states=(ReaderState*len(names))()
        for i,name in enumerate(names): states[i].szReader=name; states[i].dwCurrentState=0
        rc=state(ctx,0,states,len(names))
        if rc: return {'readers':[],'note':'PC/SC '+hex(rc&0xffffffff)}
        return {'readers':[{'reader':name,'present':bool(s.dwEventState&0x20),'atr':bytes(s.rgbAtr[:min(s.cbAtr,36)]).hex().upper(),'flags':int(s.dwEventState)} for name,s in zip(names,states)],'note':''}
    finally: release(ctx)
def recommend(rows,inventory):
    """Select only from actual enumerated eligible certificates, not guessed ATR names."""
    groups={}
    for row in rows:
        key=row['cert']['fingerprint']
        groups.setdefault(key,[]).append(row)
    result=[]
    present=[r for r in inventory.get('readers',[]) if r.get('present')]
    for group in groups.values():
        for row in group:
            slot=str(row.get('reader','')).strip().casefold()
            matches=[r for r in present if slot and r['reader'].strip().casefold()==slot]
            row['matched_reader']=matches[0]['reader'] if len(matches)==1 else ''
            row['atr']=matches[0]['atr'] if len(matches)==1 else ''
            row['alternatives']=len(group)
        group.sort(key=lambda r:(not bool(r['matched_reader']),Path(r['module']).name.lower()=='opensc-pkcs11.dll',r['module'].casefold()))
        result.extend(group)
    # Multiple drivers for the same certificate remain visible; no silent choice.
    return result
