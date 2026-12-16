#!/usr/bin/env python3
"""Correct the three serious axe findings on the materialized 7.0.34 candidate."""
import hashlib,json,pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
mf=ROOT/'native-manifest.json';m=json.loads(mf.read_bytes())
assert m['version']=='7.0.34'
for n,h in m['sha256'].items():assert hashlib.sha256((ROOT/n).read_bytes()).hexdigest()==h,n
p=ROOT/'assets/app.css';s=p.read_text()
a='.b-ACCEPT{background:#16a34a;}'
assert s.count(a)==1
s=s.replace(a,'.b-ACCEPT{background:#166534;}')
marker='/* WCAG 2.2 candidate fixes: rule status, advisor links and confirmation target size. */'
assert marker not in s
s+='\n'+marker+'''
body.iptm-console .iptm-page-body a[href^="#advisor-"]:not(.btn){text-decoration:underline!important;text-underline-offset:.15em}
@media(max-width:767px){
 body.iptm-console .iptm-page-body label>input[type=checkbox][name=confirm][required]{box-sizing:border-box;width:24px;min-width:24px;height:24px;min-height:24px;flex-shrink:0;vertical-align:middle}
}
'''
p.write_text(s)
m['sha256']['assets/app.css']=hashlib.sha256(p.read_bytes()).hexdigest()
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
