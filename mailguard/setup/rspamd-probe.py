import contextlib,http.client,json,math,socket
class U(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(self.timeout); self.sock.connect('/run/iptm-rspamd/scan.sock')
with contextlib.closing(U('localhost',timeout=75)) as c:
 c.request('POST','/checkv2',body=b'From: probe@example.invalid\r\nTo: local@example.invalid\r\nSubject: MailGuard IMAP readiness test\r\n\r\nLocal synthetic message.\r\n',headers={'Content-Type':'application/octet-stream','Connection':'close'})
 r=c.getresponse(); raw=r.read(1048577)
 if r.status!=200 or len(raw)>1048576: raise RuntimeError('HTTP '+str(r.status))
 v=json.loads(raw); s=v.get('score'); sy=v.get('symbols')
 if isinstance(s,bool) or not isinstance(s,(int,float)) or not math.isfinite(s) or not isinstance(sy,dict) or v.get('is_skipped') or v.get('action') in ('soft reject','greylist'): raise RuntimeError('Analisi incompleta')
 if 'MAILGUARD_IMAP_CONTEXT' not in sy: raise RuntimeError('Policy IMAP Lua non caricata')
 if any(k.startswith(('R_SPF_','DMARC_','ARC_SIGNED','WHITELIST_SPF','WHITELIST_DMARC','BLACKLIST_SPF','BLACKLIST_DMARC')) for k in sy): raise RuntimeError('Simbolo SMTP inatteso nella scansione IMAP')
 print('Rspamd: scansione completa; policy IMAP verificata.')
