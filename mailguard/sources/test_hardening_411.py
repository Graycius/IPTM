#!/usr/bin/env python3
"""Exercise real imaplib response semantics and the actual installed policy/runtime."""
import argparse, imaplib, json, os, sys, tempfile, types, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'4.0.1'))
legacy=types.ModuleType('legacy403')
legacy.__file__=str(ROOT/'4.0.1'/'test_runtime_401.py')
exec(compile(Path(legacy.__file__).read_text().replace('4.0.1','4.1.1'),legacy.__file__,'exec'),legacy.__dict__)
def check(v,msg):
    if not v: raise AssertionError(msg)
def reject(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('Expected rejection')
def exercise(path):
    m=legacy.load(path)
    # Use actual stdlib response behavior, not a fake response() returning a constant.
    client=object.__new__(imaplib.IMAP4)
    client.debug=0;client.state='SELECTED';client.untagged_responses={'UIDVALIDITY':[b'17'],'UIDNEXT':[b'22']}
    check(m.response_int(client,'UIDVALIDITY')==17,'UID validity first read')
    check(m.response_int(client,'UIDVALIDITY')==17,'UID validity repeat')
    check(client.untagged_responses['UIDVALIDITY']==[b'17'],'non-consuming')
    check(m.response_int(client,'UIDNEXT')==22,'UIDNEXT ordinary response')
    reject(lambda:m.response_int(client,'UIDNEXT'))
    client.untagged_responses['UIDVALIDITY']=[b'17',b'18']
    reject(lambda:m.response_int(client,'UIDVALIDITY'))
    client.untagged_responses['UIDVALIDITY']=[b'4294967296']
    reject(lambda:m.response_int(client,'UIDVALIDITY'))
    client.untagged_responses['UIDVALIDITY']=[b'19'];client.state='AUTH'
    reject(lambda:m.response_int(client,'UIDVALIDITY'))
    client.state='SELECTED';client.untagged_responses={}
    reject(lambda:m.response_int(client,'UIDVALIDITY'))
    client.untagged_responses={'UIDVALIDITY':[b'20']}
    check(m.response_int(client,'UIDVALIDITY')==20,'new SELECT metadata')
    # Preserve user-authorized malware policy; ordinary protected false positives remain protected.
    a={'threshold':8};policy={'malware':1,'require_av':0,'phishing':4,'trust_off':False}
    details={'engine':'rspamd','signals':['CLAMAV_FOUND'],'symbols':[],'antivirus':'found'}
    check(m.policy_decision(a,1,details,policy,True)[0],'malware overrides protected')
    check(not m.policy_decision(a,1,details,dict(policy,malware=0),True)[0],'explicit malware policy respected')
    ph={'engine':'rspamd','signals':[],'symbols':['PHISHING'],'antivirus':'clean'}
    check(m.policy_decision(a,5,ph,policy,True)[0],'configured phishing threshold')
    check(not m.policy_decision(a,5,ph,dict(policy,phishing=None),True)[0],'no implicit phishing policy')
    check(not m.policy_decision(a,10,{'engine':'rspamd','signals':[],'symbols':[],'antivirus':'clean'},policy,True)[0],'ordinary false positive')
    check(not m.policy_decision(a,10,None,policy,True)[0],'unverified analysis safe')
    check(m.policy_decision(a,1,{'engine':'rspamd','signals':['EXPLICIT_BLOCK'],'symbols':[],'antivirus':'clean'},policy,True)[0],'explicit blacklist overrides old false positive')
    check(not m.policy_decision(a,1,{'engine':'rspamd','signals':['EXPLICIT_BLOCK','INCOMPLETE'],'symbols':[],'antivirus':'clean'},policy,True)[0],'incomplete remains safe')
    # Unicode SEARCH with actual literal contract (two search calls, union, bounded result).
    class Search:
        utf8_enabled=False
        literal=None
        def select(self,name,readonly=False):return 'OK',[b'0']
        def response(self,key):return key,[b'17']
        def uid(self,cmd,*args):
            check(cmd=='SEARCH','empty search never fetches')
            check(args in [('CHARSET','UTF-8','FROM'),('CHARSET','UTF-8','SUBJECT')],'literal search syntax')
            check(self.literal=='caffè'.encode(),'UTF8 literal')
            return 'OK',[b'']
    s=Search()
    check(m.junk_search_headers_v402(s,'Spam',1,'caffè')==(0,17,[]),'Unicode no results')
    check(s.literal is None,'literal reset')
    print(path.parent.name+': real stdlib metadata and policy precedence, Unicode literal verified',flush=True)
def main():
    p=argparse.ArgumentParser();p.add_argument('--package',type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mg403-test-') as td:
        with zipfile.ZipFile(a.package) as z:code=z.read('mailguard.py');mods=z.read('mailguard_modules316.zip')
        for mode in ('monolithic','modular'):
            root=Path(td)/mode;root.mkdir();path=root/'mailguard.py';path.write_bytes(code)
            if mode=='modular':(root/'mailguard_modules316.zip').write_bytes(mods)
            exercise(path)
if __name__=='__main__':main()
