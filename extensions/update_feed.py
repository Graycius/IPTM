"""Shared feed client. Embedded verbatim in both independently deployed workers."""
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import re
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.parse


class FeedError(ValueError):
    pass


def feed_json(raw):
    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise FeedError('Campo JSON duplicato')
        return data

    def invalid(_):
        raise FeedError('Numero JSON non valido')

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                          parse_float=invalid, parse_constant=invalid)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise FeedError('JSON del feed non valido') from exc


def feed_canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False).encode('ascii')


def feed_protected(path, limit, *, private=False):
    """Public keys and config live in /etc; the cache has a root-only writer."""
    for parent in (path.parent, path):
        st = parent.lstat()
        if parent == path:
            valid = stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit
        else:
            valid = stat.S_ISDIR(st.st_mode)
        if not valid or (os.name == 'posix' and (st.st_uid or st.st_mode & (0o077 if private and parent == path else 0o022))):
            raise FeedError('File o directory del feed non protetti')
    return path.read_bytes()


def verify_ed25519(message, signature, key):
    """Only OpenSSL Ed25519, using a local trust anchor independent of the feed."""
    if type(signature) is not str or not re.fullmatch('[a-f0-9]{128}', signature):
        raise FeedError('Firma Ed25519 mancante o malformata')
    try:
        material = feed_protected(key, 4096)
    except FileNotFoundError as exc:
        raise FeedError('Chiave pubblica Ed25519 assente') from exc
    with tempfile.TemporaryDirectory(prefix='feed-verify-') as name:
        folder = pathlib.Path(name)
        pub, msg, sig = (folder / n for n in ('public.pem', 'message', 'signature'))
        pub.write_bytes(material)
        msg.write_bytes(message)
        sig.write_bytes(bytes.fromhex(signature))
        opts = dict(stdin=subprocess.DEVNULL, capture_output=True, timeout=8)
        parsed = subprocess.run(['openssl', 'pkey', '-pubin', '-in', str(pub), '-outform', 'DER'], **opts)
        if parsed.returncode or len(parsed.stdout) != 44 or not parsed.stdout.startswith(bytes.fromhex('302a300506032b6570032100')):
            raise FeedError('Chiave pubblica Ed25519 non valida')
        check = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(pub),
                                '-rawin', '-in', str(msg), '-sigfile', str(sig)], **opts)
        if check.returncode:
            raise FeedError('Firma Ed25519 non valida')


def feed_url(value):
    if type(value) is not str or not re.fullmatch(r'https://[!-~]{1,2040}', value) or any(c in value for c in '\\#@'):
        raise FeedError('Richiesto URL HTTPS diretto, senza credenziali')
    u = urllib.parse.urlsplit(value)
    host = u.hostname or ''
    if (u.port not in (443, None) or u.netloc.lower() not in (host, host + ':443')
            or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host)
            or host.endswith(('.invalid', '.local', '.localhost'))
            or any(host == d or host.endswith('.' + d) for d in ('github.com', 'githubusercontent.com', 'github.io'))):
        raise FeedError('Dominio o porta del feed non consentiti')
    return u


@contextlib.contextmanager
def feed_timeout(seconds):
    # These are dedicated, single-threaded CLI workers. Bound even DNS and
    # slow response headers, which are outside the body read loop.
    if not hasattr(signal, 'setitimer'):
        yield
        return
    def stop(*_):
        raise TimeoutError('Tempo massimo del feed superato')
    previous = signal.signal(signal.SIGALRM, stop)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def feed_fetch(url, limit, timeout):
    u = feed_url(url)
    with feed_timeout(timeout):
        records = socket.getaddrinfo(u.hostname, 443, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(row[4][0]) for row in records]
        if not addresses or any(not ip.is_global or ip.is_multicast for ip in addresses):
            raise FeedError('Endpoint del feed non pubblico')
        address = min(addresses, key=lambda ip: ip.version)
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # Connect to the checked numeric address; SNI, Host and certificate
        # verification always use the original name. No proxy or redirects.
        with socket.create_connection((str(address), 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=u.hostname) as sock:
                conn = http.client.HTTPSConnection(u.hostname, context=context, timeout=timeout)
                conn.sock = sock
                try:
                    conn.request('GET', (u.path or '/') + ('?' + u.query if u.query else ''),
                                 headers={'Accept-Encoding': 'identity', 'Connection': 'close'})
                    res = conn.getresponse()
                    size = res.getheader('Content-Length')
                    if res.status != 200 or res.getheader('Content-Encoding', 'identity') != 'identity':
                        raise FeedError('Risposta HTTPS non valida; usare un URL diretto')
                    if size is not None and (not size.isdigit() or not 1 <= int(size) <= limit):
                        raise FeedError('Dimensione HTTP non valida')
                    data = res.read(limit + 1)
                    if not 1 <= len(data) <= limit or (size is not None and len(data) != int(size)):
                        raise FeedError('Download incompleto o troppo grande')
                    return data
                finally:
                    conn.close()


class SignedFeed:
    MAX_DOCUMENT = 64 * 1024
    MAX_ARCHIVE = 8 * 1024 * 1024
    TTL = 3600
    COOLDOWN = 300

    def __init__(self, product, current, *, etc=pathlib.Path('/etc'), state=None, public=None, reader=None):
        if product not in ('iptm', 'mailguard'):
            raise FeedError('Prodotto sconosciuto')
        self.product = product
        self.current = current
        self.version(current)
        self.config_path = etc / (product + '-update-feed.json')
        self.key = etc / (product + '-update-ed25519.pub')
        self.state = state or pathlib.Path('/var/lib/' + product + '-update-feed')
        self.cache = self.state / 'verified.json'
        self.public = public or self.state / 'status.json'
        self.reader = reader

    @staticmethod
    def version(v):
        if type(v) is not str or not re.fullmatch(r'(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){2,3}', v, re.ASCII):
            raise FeedError('Versione del feed non valida')
        return tuple(map(int, v.split('.')))

    def config(self, obj=None):
        if obj is None:
            try:
                obj = feed_json(feed_protected(self.config_path, 8192))
            except FileNotFoundError:
                obj = {'enabled': False, 'channel': 'stable',
                       'feed_url': 'https://updates.example.invalid/' + self.product + '/feed.json'}
        if (type(obj) is not dict or set(obj) != {'enabled', 'channel', 'feed_url'}
                or type(obj['enabled']) is not bool or obj['channel'] not in ('stable', 'beta')
                or type(obj['feed_url']) is not str or '?' in obj['feed_url']):
            raise FeedError('Configurazione del feed non valida')
        if obj['enabled'] or obj['feed_url'] != 'https://updates.example.invalid/' + self.product + '/feed.json':
            feed_url(obj['feed_url'])
        return obj

    @staticmethod
    def write(path, data, *, reader=None):
        st = path.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or (os.name == 'posix' and (st.st_uid or st.st_mode & 0o022)):
            raise FeedError('Directory del feed non protetta')
        if os.path.lexists(path):
            feed_protected(path, 256 * 1024)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.feed-')
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(feed_canonical(data) + b'\n')
                out.flush()
                if os.name == 'posix':
                    if reader is not None:
                        import pwd
                        try:
                            group = pwd.getpwnam(reader).pw_gid
                        except KeyError as exc:
                            raise FeedError('Utente del pannello non trovato') from exc
                        if group <= 0:
                            raise FeedError('Gruppo del pannello non valido')
                        os.fchown(out.fileno(), 0, group)
                        os.fchmod(out.fileno(), 0o640)
                    else:
                        os.fchmod(out.fileno(), 0o600)
                os.fsync(out.fileno())
            os.replace(tmp, path)
            if os.name == 'posix':
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    def prepare(self):
        if not self.state.exists():
            self.state.mkdir(mode=0o755)
            self.state.chmod(0o755)
        st = self.state.lstat()
        if not stat.S_ISDIR(st.st_mode) or (os.name == 'posix' and (st.st_uid or st.st_mode & 0o022)):
            raise FeedError('Directory cache non protetta')

    def verify(self, doc, cfg, now):
        if (type(doc) is not dict or set(doc) != {'schema', 'product', 'issued_at', 'expires_at', 'channels', 'signature'}
                or type(doc['schema']) is not int or doc['schema'] != 1 or doc['product'] != self.product
                or type(doc['issued_at']) is not int or type(doc['expires_at']) is not int
                or not doc['issued_at'] <= now < doc['expires_at'] <= doc['issued_at'] + 7 * 86400
                or type(doc['channels']) is not dict):
            raise FeedError('Documento del feed errato, futuro o scaduto')
        verify_ed25519(feed_canonical({k: v for k, v in doc.items() if k != 'signature'}), doc['signature'], self.key)
        entry = doc['channels'].get(cfg['channel'])
        if (type(entry) is not dict or not {'version', 'package_url', 'sha256', 'size'} <= set(entry)
                or type(entry['size']) is not int or not 100 <= entry['size'] <= self.MAX_ARCHIVE
                or type(entry['sha256']) is not str or not re.fullmatch('[a-f0-9]{64}', entry['sha256'])
                or type(entry.get('summary', '')) is not str or len(entry.get('summary', '')) > 300):
            raise FeedError('Metadati pacchetto non validi')
        self.version(entry['version'])
        feed_url(entry['package_url'])
        return entry

    def cached(self, cfg):
        try:
            obj = feed_json(feed_protected(self.cache, 256 * 1024, private=True))
            if (isinstance(obj, dict) and obj.get('config') == cfg
                    and type(obj.get('checked_at')) is int and type(obj.get('attempt')) is int):
                return obj
        except FileNotFoundError:
            pass
        return {'config': cfg, 'attempt': 0, 'checked_at': 0}

    def status(self, now=None):
        now = int(time.time()) if now is None else now
        cfg = self.config()
        info = dict(cfg, ok=True, configured=cfg['enabled'], available=False, current=self.current,
                    state='never-checked' if cfg['enabled'] else 'unconfigured', signed=False)
        if not cfg['enabled']:
            return info
        cache = self.cached(cfg)
        last = cache['checked_at']
        if 'error' in cache:
            info.update(ok=False, state='offline-or-error', error=cache['error'])
        doc = cache.get('document')
        if doc:
            try:
                entry = self.verify(doc, cfg, now)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                return dict(info, ok=False, state='invalid-cache', error=str(exc)[:180])
            stale = not 0 <= now - last < self.TTL
            available = self.version(entry['version']) > self.version(self.current) and not stale
            info.update(checked_at=last, expires_at=min(last + self.TTL, doc['expires_at']),
                        signed=True, version=entry['version'], sha256=entry['sha256'], size=entry['size'],
                        summary=entry.get('summary', ''), stale=stale, available=available)
            if info['ok']:
                info['state'] = 'stale' if stale else 'update-available' if available else 'up-to-date'
        return info

    def publish(self, info):
        # No package URLs, secrets, or trust anchors in the web-readable projection.
        allowed = ('ok', 'current', 'configured', 'available', 'signed', 'version', 'state',
                   'size', 'sha256', 'checked_at', 'expires_at', 'summary', 'stale',
                   'rate_limited', 'retry_after_seconds', 'channel')
        self.write(self.public, {k: info[k] for k in allowed if k in info}, reader=self.reader)
        return info

    def refresh(self, *, force=False, now=None, fetch=feed_fetch):
        now = int(time.time()) if now is None else now
        cfg = self.config()
        if not cfg['enabled']:
            return self.status(now)
        self.prepare()
        old = self.cached(cfg)
        age = now - old['attempt']
        if old['attempt'] and 0 <= age < self.COOLDOWN:
            return dict(self.status(now), rate_limited=True, retry_after_seconds=self.COOLDOWN-age)
        if not force and 'document' in old and 0 <= now - old['checked_at'] < self.TTL and now < old['document']['expires_at']:
            return self.status(now)
        old['attempt'] = now
        self.write(self.cache, old)
        try:
            raw = fetch(cfg['feed_url'], self.MAX_DOCUMENT, 10)
            if len(raw) > self.MAX_DOCUMENT:
                raise FeedError('Feed troppo grande')
            doc = feed_json(raw)
            self.verify(doc, cfg, now)
            prior = old.get('document')
            if prior and (doc['issued_at'] < prior['issued_at'] or
                          (doc['issued_at'] == prior['issued_at'] and doc != prior)):
                raise FeedError('Revisione del feed già superata o ambigua')
            cache = dict(config=cfg, attempt=now, checked_at=now, document=doc)
        except (OSError, ValueError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
            error = str(exc) if isinstance(exc, FeedError) else 'Feed non raggiungibile. Verificare rete, TLS e ora del sistema.'
            cache = dict(old, error=error[:180])
        self.write(self.cache, cache)
        return self.publish(self.status(now))

    def download(self, version, digest, *, now=None, fetch=feed_fetch):
        now = int(time.time()) if now is None else now
        cfg = self.config()
        cache = self.cached(cfg)
        if (not cfg['enabled'] or not 0 <= now - cache['checked_at'] < self.TTL
                or 'document' not in cache or self.version(version) <= self.version(self.current)):
            raise FeedError('Eseguire prima un controllo del feed aggiornato')
        entry = self.verify(cache['document'], cfg, now)
        if entry['version'] != version or entry['sha256'] != digest:
            raise FeedError('Versione o digest cambiati: verificare la nuova anteprima')
        raw = fetch(entry['package_url'], entry['size'], 60)
        if (len(raw) != entry['size'] or not raw.startswith(b'PK\x03\x04')
                or hashlib.sha256(raw).hexdigest() != digest):
            raise FeedError('ZIP diverso dai metadati firmati')
        return raw
