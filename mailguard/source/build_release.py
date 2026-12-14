#!/usr/bin/env python3
"""Build the exact 3.0.6 Native Update. No root code, credentials or system changes."""
import hashlib,json,sys,zipfile
from pathlib import Path
import update_format
HERE=Path(__file__).resolve().parent
OUT=Path(sys.argv[1]) if len(sys.argv)>1 else HERE/'dist'
OUT.mkdir(parents=True,exist_ok=True)
VERSION='3.0.6'; BASE='2.8.4'
code=(HERE/'mailguard.py').read_bytes()
manifest={'format':'mailguard-native','schema':2,'version':VERSION,'sha256':{'mailguard.py':hashlib.sha256(code).hexdigest()}}
zip_path=OUT/'IPTM_MailGuard_Rspamd_3.0.6_UPDATE_DA_2.8.4.zip'
with zipfile.ZipFile(zip_path,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for name,data in [('manifest.json',json.dumps(manifest,separators=(',',':'),sort_keys=True).encode()),('mailguard.py',code)]:
        i=zipfile.ZipInfo(name,date_time=(2026,12,14,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,data,compresslevel=9)
raw=zip_path.read_bytes();assert update_format.parse(raw,hashlib.sha256(raw).hexdigest(),BASE)==(VERSION,code)
with zipfile.ZipFile(zip_path) as z:assert z.testzip() is None
print(hashlib.sha256(raw).hexdigest(),zip_path.name,zip_path.stat().st_size)
