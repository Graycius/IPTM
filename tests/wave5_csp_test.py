"""Verify that the shipped scripts run under the actual MailGuard response policy."""
import ast
import base64
import hashlib
import http.server
import io
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace

root = Path(__file__).resolve().parents[1]
modules = root / 'mailguard/4.4.19/src/mailguard_modules316'
ctx = SimpleNamespace(BaseHTTPRequestHandler=http.server.BaseHTTPRequestHandler,
                      ThreadingHTTPServer=http.server.ThreadingHTTPServer,
                      hashlib=hashlib, base64=base64)
tree = ast.parse((modules / 'u19_training.py').read_bytes())
scripts = {}
for node in next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'bind').body:
    if not isinstance(node, (ast.Assign, ast.AugAssign)):
        continue
    target = node.targets[0] if isinstance(node, ast.Assign) else node.target
    name = ast.unparse(target)
    if name in ('_mg_context316.TRAINING_SCRIPT430', 'LEGACY_SCRIPT_V321'):
        scripts[name] = scripts.get(name, '') + ast.literal_eval(node.value)
ctx.TRAINING_SCRIPT430 = scripts['_mg_context316.TRAINING_SCRIPT430']
runpy.run_path(str(modules / 'u15_http.py'))['bind'](ctx)
handler = object.__new__(ctx.Handler)
headers = {}
handler.send_response = lambda status: None
handler.send_header = headers.__setitem__
handler.end_headers = lambda: None
handler.wfile = io.BytesIO()
handler.reply(200)
policy = headers['Content-Security-Policy']
directives = {parts[0]: parts[1:] for raw in policy.split(';') if (parts := raw.split())}
allowed = directives['script-src']
if len(scripts) != 2 or not all(item.startswith("'sha256-") for item in allowed):
    raise AssertionError('Unexpected MailGuard script policy')
for name, text in scripts.items():
    raw = text.encode('utf-8')
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii')
    if "'sha256-" + digest + "'" not in allowed:
        raise AssertionError('CSP mismatch: ' + name)
    subprocess.run(['node', '--check', '-'], input=raw, check=True)
print('MailGuard: both inline scripts match the response CSP')
