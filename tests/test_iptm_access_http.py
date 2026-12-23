"""HTTP API integration in a temporary PHP site. No gateway, firewall or external I/O."""
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time

from bs4 import BeautifulSoup
import requests

ROOT=Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix='iptm-access-',dir='/tmp') as tmp:
        root=Path(tmp)
        root.chmod(0o755)
        data,web,app,sessions=[root/name for name in ('data','web','app','sessions')]
        for folder in (data,web,app,sessions):folder.mkdir()
        user=pwd.getpwnam('www-data')
        for folder in (data,sessions):
            folder.chmod(0o700)
            os.chown(folder,user.pw_uid,user.pw_gid)
        for name in ('actions','modules','assets'):shutil.copytree(ROOT/name,app/name)
        config=root/'web.json'
        config.write_text(json.dumps(dict(DATA_DIR=str(data),RULES_FILE=str(root/'rules.v4'),ALLOWED_NETS=['127.0.0.0/8'],
                                          HELPER='/usr/bin/false',BIN_SUDO='/usr/bin/false',BIN_IP='/usr/bin/false')))
        (root/'rules.v4').write_text('*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n')
        boot=app/'modules/00_bootstrap.php'
        boot.write_text(boot.read_text().replace('/etc/iptables-manager.web.json',str(config)))
        script=web/'iptables-manager.php'
        script.write_text((ROOT/'loader/iptables-manager.php').read_text().replace('/usr/local/lib/iptables-manager/web/releases/7.1.11',str(app)))
        router=root/'transport.php'
        router.write_text("<?php if (isset($_GET['secure_fixture'])) $_SERVER['HTTPS']='on'; return false;")
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            addr='127.0.0.1:'+str(sock.getsockname()[1])
        base='http://'+addr+'/'+script.name
        server=subprocess.Popen(['runuser','-u','www-data','--','php','-d','session.save_path='+str(sessions),
            '-d','open_basedir='+str(root),'-d','display_errors=0','-d','allow_url_fopen=0',
            '-d','disable_functions=exec,shell_exec,system,passthru,popen,pcntl_exec,curl_exec,fsockopen,stream_socket_client,mail',
            '-S',addr,'-t',str(web),str(router)],start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            s=requests.Session()
            s.trust_env=False
            for _ in range(50):
                try:
                    if s.get(base+'?iptm_health=1',timeout=.5).status_code==200:break
                except requests.RequestException:time.sleep(.1)
            else:raise RuntimeError('PHP did not start')
            # Probe real PHP as the web user before setup: no migration, token or session.
            def probe(expected):
                files = {p: p.read_bytes() for p in data.iterdir() if p.is_file()}
                response = s.get(base + "?iptm_health=1", timeout=5)
                assert response.status_code == expected, response.status_code
                assert files == {
                    p: p.read_bytes() for p in data.iterdir() if p.is_file()
                }
                assert not list(sessions.iterdir())
                assert "hash" not in response.text and str(data) not in response.text

            probe(200)
            settings = data / "settings.json"
            settings.write_bytes(b"{")
            settings.chmod(0o644)
            probe(503)
            settings.write_bytes(b'{"wan_if":"eth1"}')
            probe(503)  # Saved settings require an authentication store.
            users = data / "users.json"
            users.write_bytes(b'{"admin":{"role":"admin","hash":"invalid"}}')
            users.chmod(0o644)
            probe(503)
            users.unlink()
            legacy = data / "auth.json"
            digest = subprocess.check_output(
                [
                    "php",
                    "-r",
                    'echo password_hash(bin2hex(random_bytes(16)),PASSWORD_DEFAULT);',
                ]
            )
            legacy.write_text(json.dumps({"hash": digest.decode()}))
            legacy.chmod(0o644)
            probe(200)
            settings.write_bytes(b'{"settings_schema":999}')
            probe(503)
            settings.unlink()
            legacy.unlink()
            for name in ("settings-v6.json", "settings.state"):
                item=data/name
                item.write_bytes(b"factory_reset\n" if name=="settings.state" else b"{}")
                probe(503)
                item.unlink()

            def unavailable(response):
                assert response.status_code == 503, response.status_code
                assert "no-store" in response.headers["Cache-Control"]
                assert "Dati IPTM non disponibili" in response.text
                for private in (
                    str(data),
                    "chown",
                    "chmod",
                    "JSON malformato",
                    "Dettaglio:",
                    "users.json",
                ):
                    assert private not in response.text

            setup_token = data / "setup-token.txt"
            for path, content in (
                (settings, b"{"),
                (users, b"{"),
                (legacy, b"{"),
                (settings, b'{"settings_schema":46}'),
            ):
                path.write_bytes(content)
                path.chmod(0o644)
                unavailable(s.get(base, timeout=5))
                assert not setup_token.exists()
                path.unlink()
            def screen(params=None):
                r=s.get(base,params=params,timeout=10)
                r.raise_for_status()
                return BeautifulSoup(r.text,'html.parser')
            def submit(element,**params):
                inputs=element.find_parent('form').select('input[type=hidden][name]')
                r=s.post(base,data={**{i['name']:i.get('value','') for i in inputs},**params},timeout=15)
                r.raise_for_status()
                return BeautifulSoup(r.text,'html.parser')
            page=screen()
            password=secrets.token_urlsafe(27)
            csrf = page.select_one("input[name=csrf]")["value"]
            original_token = setup_token.read_bytes()
            users.write_bytes(b"{")
            for action in ("setup", "login"):
                unavailable(
                    s.post(
                        base,
                        data={"csrf": csrf, "action": action},
                        timeout=5,
                        allow_redirects=False,
                    )
                )
            assert (
                setup_token.read_bytes() == original_token
                and users.read_bytes() == b"{"
            )
            users.unlink()
            settings.write_bytes(b'{"settings_schema":46}')
            unavailable(
                s.post(
                    base,
                    data={
                        "csrf": csrf,
                        "action": "setup",
                        "token": original_token.strip(),
                        "pw": password,
                        "pw2": password,
                    },
                    timeout=5,
                    allow_redirects=False,
                )
            )
            assert not users.exists()
            settings.unlink()
            page=submit(page.select_one('input[name=token]'),token=(data/'setup-token.txt').read_text().strip(),pw=password,pw2=password)
            counters = data / 'fails.json'
            counters.write_bytes(b'{')
            counters.chmod(0o644)
            unavailable(s.post(base, data={'csrf': page.select_one('input[name=csrf]')['value'],
                                          'action': 'login', 'pw': password}, timeout=5, allow_redirects=False))
            assert counters.read_bytes() == b'{'
            counters.unlink()
            page=submit(page.select_one('input[name=pw]'),pw=password)
            assert page.select_one('#app-layout')
            notice = data / "post-update-reset.flag"
            notice.write_text("reset=20261223-080000 version=7.1.10\n")
            assert "Origine del reset non verificata" in screen().get_text()
            notice.write_text(
                "reason=factory_reset reset=20261223-080000 version=7.1.11\n"
            )
            assert "Reset da zero eseguito" in screen().get_text()
            notice.write_text("reason=factory_reset reset=20261223-080000 version=7.1.11 id=20261223-080000-abcdef12\n")
            assert "Reset da zero eseguito" in screen().get_text()
            notice.write_text("reason=factory_reset reset=20261223-080000 version=7.1.11 id=invalid\n")
            assert "Origine del reset non verificata" in screen().get_text()
            notice.unlink()
            # Simulate the PHP CGI flag. Real TLS handshakes run in trixie_wave1.py.
            response=s.get(base+'?secure_fixture=1',timeout=10)
            cookie=response.headers['Set-Cookie']
            assert '__Host-iptmgr=' in cookie and 'secure' in cookie.lower() and 'httponly' in cookie.lower()
            assert 'Accedi a IPTM' in response.text
            page=screen({'p':'admin'})
            issued=submit(page.select_one('button[value=api_token_gen]'),action='api_token_gen')
            token=issued.select_one('#issued-api-token').text
            assert len(token)==64 and token not in (data/'settings.json').read_text()
            assert all(token.encode() not in f.read_bytes() for f in sessions.iterdir() if f.is_file())
            page=screen({'p':'admin'})
            assert token not in str(page) and 'credentials_file:' in str(page)
            for headers,expected in [({},401),({'Authorization':'Bearer '+token},200),({'X-API-Token':token},200),
                                     ({'Authorization':'Bearer other','X-API-Token':token},401)]:
                r=s.get(base+'?api=status',headers=headers,timeout=10)
                assert r.status_code==expected and token not in r.text and 'no-store' in r.headers['Cache-Control']
            assert s.get(base+'?api=metrics&token=example',timeout=10).status_code==401
            submit(page.select_one('input[name=api_token]'),api_token='',api_revoke='1')
            assert s.get(base+'?api=metrics',headers={'Authorization':'Bearer '+token},timeout=10).status_code==401
            print('PASS: HTTP login, separate HTTPS cookie, one-time token display, header authentication and revocation')
        finally:
            if server.poll() is None:os.killpg(server.pid,signal.SIGTERM)
            server.wait(timeout=10)


if __name__=='__main__':main()
