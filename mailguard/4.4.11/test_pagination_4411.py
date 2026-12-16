#!/usr/bin/env python3
"""Regression tests for bounded 100–1000 row pagination on the native runtime."""
import argparse, tempfile, zipfile, re
from pathlib import Path
import test_runtime_4411 as fixture

def check(ok, message):
    if not ok: raise AssertionError(message)

def reject(fn):
    try: fn()
    except ValueError: return
    raise AssertionError('Expected validation failure')

class Provider:
    def __init__(self):
        self.calls=[]
    def select(self,folder,readonly=False):
        check(readonly,'read-only selection required')
        return 'OK',[b'1205']
    def response(self,name):
        return name,[b'17']
    def fetch(self,span,fields):
        first,last=map(int,span.split(':'))
        check(last-first+1<=50,'bounded FETCH')
        check('BODY.PEEK[HEADER.FIELDS' in fields,'headers only')
        self.calls.append((first,last))
        return 'OK',[(f'{n} (UID {n} RFC822.SIZE 500'.encode(),b'From: sender@example.org\r\nSubject: fixture\r\n\r\n') for n in range(first,last+1)]

def main(package):
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        with zipfile.ZipFile(package) as z:
            for n in ('mailguard.py','mailguard_modules316.zip'):
                (root/n).write_bytes(z.read(n))
        m=fixture.load(root/'mailguard.py')
        with m.db() as c:
            c.execute('CREATE TABLE IF NOT EXISTS engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
        s={}
        check(m.page_size(s,{},'training')==100,'default')
        for n in range(100,1001,100):
            check(m.page_size(s,{'per_page':[str(n)]},'training')==n,'accepted step')
        check(m.page_size({}, {},'training')==1000,'persisted across sessions')
        check(m.page_size({}, {},'quarantine')==100,'independent table')
        for raw in ('0','99','101','999','1001','-100','abc','１００'):
            reject(lambda: m.page_size({}, {'per_page':[raw]}, 'training'))
        options=m.page_size_select(1000)
        check(len(re.findall(r'<option ',options))==10,'ten choices')
        check('value="1000" selected' in options,'selected size')
        p=Provider()
        total,validity,rows=m.browse_headers(p,'INBOX',1,1000)
        check(total==1205 and validity==17,'provider identity')
        check(len(rows)==1000 and rows[0][1]==1205 and rows[-1][1]==206,'page one')
        check(len(p.calls)==20,'twenty bounded commands')
        total,validity,rows=m.browse_headers(p,'INBOX',2,1000)
        check(len(rows)==205 and rows[0][1]==205 and rows[-1][1]==1,'last partial page')
        check(m.browse_headers(p,'INBOX',3,1000)[2]==[],'past end')
        print('Pagination regression OK')
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--package',type=Path,required=True)
    main(parser.parse_args().package)
