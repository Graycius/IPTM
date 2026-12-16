#!/usr/bin/env python3
"""Regression checks for the reported repository source sites; no production IO."""
import ast, pathlib, re, ssl, types, urllib.parse, unittest, sys
from unittest.mock import Mock
ROOT=pathlib.Path(__file__).resolve().parents[1]
def source(path):
    return (ROOT/path).read_text()
def extract(path,names,namespace=None):
    tree=ast.parse(source(path));nodes=[]
    for name in names:
        found=[n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name==name]
        assert len(found)==1,(path,name)
        nodes.append(found[0])
    ns=dict(namespace or {})
    exec(compile(ast.Module(body=nodes,type_ignores=[]),path,'exec'),ns)
    return ns
class CodeQLRemediation(unittest.TestCase):
    def test_source_compiles(self):
        for p in ('mailguard/source/mailguard.py','mailguard/3.1.7/source/mailguard.py','mailguard/3.1.7/source/mailguard_modules316/u15_http.py','mailguard/3.1.7/source/mailguard_modules316/u18_oauth_wizard.py','mailguard/source/update_worker.py','mailguard/source/rspamd_password.py','mailguard/source/migrate.py','extensions/pihole_credentials.py','extensions/root_privileges.py','discovery/src/relay.py'):
            with self.subTest(p=p):compile(source(p),p,'exec')
    def test_email_and_header(self):
        for p in ('mailguard/source/mailguard.py','mailguard/3.1.7/source/mailguard.py'):
            f=extract(p,['valid_email_address_v324','safe_location_v324','safe_session_cookie_v324'],{'urllib':urllib})
            self.assertTrue(f['valid_email_address_v324']('a+b@example.org'))
            for v in ('a'*1000000,'a@@b','a@','a@b\n','a\0@b'):
                self.assertFalse(f['valid_email_address_v324'](v))
            self.assertEqual(f['safe_location_v324']('/quarantine?q=a+b%26c'),'/quarantine?q=a+b%26c')
            for v in ('//evil.example','/operations\r\nX-Test: yes','/\\evil.example','https://evil.example','/operations?x=\0'):
                with self.assertRaises(ValueError):f['safe_location_v324'](v)
            with self.assertRaises(ValueError):f['safe_session_cookie_v324']('abc\r\nX-Test: yes')
    def test_reply_wire_headers(self):
        for p in ('mailguard/source/mailguard.py','mailguard/3.1.7/source/mailguard.py'):
            f=extract(p,['safe_location_v324','safe_session_cookie_v324','reply'],{'urllib':urllib})
            h=Mock()
            h.server.web={'scheme':'https'}
            f['reply'](h,303,location='/operations?q=%0D%0AX-Test%3A+yes',cookie='fixture123')
            for call in h.send_header.call_args_list:
                name,value=call.args
                self.assertNotIn('\r',value)
                self.assertNotIn('\n',value)
            self.assertIn(('Location','/operations?q=%0D%0AX-Test%3A+yes'),[call.args for call in h.send_header.call_args_list])
            h.reset_mock()
            for kw in ({'location':'/operations\r\nX-Test: yes'},{'cookie':'abc\r\nX-Test: yes'}):
                with self.assertRaises(ValueError):f['reply'](h,303,**kw)
                h.send_response.assert_not_called()
    def test_explicit_tls_and_http(self):
        for p,count in [('mailguard/source/update_worker.py',1),('mailguard/source/rspamd_password.py',1),('mailguard/source/migrate.py',2)]:
            s=source(p)
            self.assertEqual(s.count('ctx.minimum_version = ssl.TLSVersion.TLSv1_2'),count)
            self.assertGreaterEqual(s.count('contextlib.nullcontext(raw)'),count)
            self.assertEqual(s.count('ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)'),count)
            self.assertEqual(s.count('ctx.verify_mode=ssl.CERT_REQUIRED'),count)
            self.assertEqual(s.count('ctx.check_hostname=True'),count)
            self.assertEqual(s.count('ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)'),count)
        c=ssl.create_default_context();c.minimum_version=ssl.TLSVersion.TLSv1_2
        self.assertEqual(c.minimum_version,ssl.TLSVersion.TLSv1_2)
        self.assertTrue(c.check_hostname)
        self.assertEqual(c.verify_mode,ssl.CERT_REQUIRED)
    def test_no_wildcard_probe(self):
        s=source('mailguard/source/migrate.py')
        self.assertNotIn("sock.bind(('0.0.0.0',port))",s)
        self.assertIn('sock.bind((address,port))',s)
    def test_pihole_public_response(self):
        f=extract('extensions/pihole_credentials.py',['public_status'],{'SecretError':ValueError})['public_status']
        self.assertEqual(f({'ok':True,'stored':True,'password':'SECRET','updated_at':42}),{'ok':True,'stored':True,'updated_at':42})
        self.assertEqual(f({'ok':True,'stored':False,'updated_at':42}),{'ok':True,'stored':False})
        with self.assertRaises(ValueError):f({'ok':True,'stored':'SECRET'})
    def test_pihole_cli_independent_status(self):
        import contextlib, io, json
        save=Mock(return_value={'password':'NEVER OUTPUT'})
        status=Mock(return_value={'ok':True,'stored':True,'updated_at':42})
        f=extract('extensions/pihole_credentials.py',['public_status','cli'],{'SecretError':ValueError,'json':json,'coordinated_main':save,'coordinated_status':status})['cli']
        for action,wanted in [('save',{'ok':True,'stored':True}),('clear',{'ok':True,'stored':False}),('status',{'ok':True,'stored':True,'updated_at':42})]:
            buf=io.StringIO()
            with contextlib.redirect_stdout(buf):f(action)
            self.assertEqual(json.loads(buf.getvalue()),wanted)
            self.assertNotIn('NEVER OUTPUT',buf.getvalue())
        self.assertEqual(save.call_count,2)
        status.assert_called_once_with()
    def test_root_report_redaction(self):
        f=extract('extensions/root_privileges.py',['public_audit_report'],{'HELPER':'/usr/local/sbin/iptm-helper','MAX_RULES':500,'MAX_WARNINGS':50,'AuditError':ValueError,'re':re})['public_audit_report']
        report={'ok':True,'readonly':True,'scan_complete':True,'effective_privileges_verified':False,'ready_for_replacement':False,'files_scanned':1,'rules_found':1,'warning_count':1,'syntax':'valid','warnings':['SECRET TEXT'],'rules':[{'source':'sudoers','line':1,'has_nopasswd':True,'mentions_helper':True,'needs_review':True,'command':'SECRET COMMAND'}],'password':'SECRET'}
        out=f(report)
        self.assertNotIn('SECRET',str(out))
        self.assertEqual(out['rules'][0]['source'],'sudoers')
        self.assertEqual(out['rules'][0]['line'],1)
        self.assertTrue(out['rules'][0]['has_nopasswd'])
if __name__=='__main__':unittest.main(verbosity=2)
