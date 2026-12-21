def bind(_mg_context316):
    _mg_context316.AV_CHOICES = (('off', 'Disattivato'), ('light', 'ClamAV leggero (clamscan)'), ('daemon', 'ClamAV demone locale (clamd)'))

    def root_av_config():
        try:
            fd = _mg_context316.os.open(_mg_context316.AV_MODE, _mg_context316.os.O_RDONLY | _mg_context316.os.O_NOFOLLOW | _mg_context316.os.O_CLOEXEC | _mg_context316.os.O_NONBLOCK)
            with _mg_context316.os.fdopen(fd, 'rb') as f:
                st = _mg_context316.os.fstat(f.fileno())
                if not _mg_context316.stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 18 or (st.st_nlink != 1) or (st.st_size > 16):
                    return ('off', 'invalid')
                raw = f.read(17)
            mode = {b'light\n': 'light', b'daemon\n': 'daemon', b'off\n': 'off'}.get(raw)
            if mode is None:
                return ('off', 'invalid')
            return (mode, _mg_context316.hashlib.sha256(raw + str((st.st_dev, st.st_ino, st.st_mtime_ns)).encode()).hexdigest())
        except FileNotFoundError:
            return ('off', 'missing')
        except OSError:
            return ('off', 'invalid')
    _mg_context316.root_av_config = root_av_config

    def av_mode_from(c, seed):
        mode, stamp = seed
        if stamp == 'invalid':
            return 'off'
        row = c.execute('SELECT value FROM engine_settings WHERE key=?', (_mg_context316.AV_WEB_KEY,)).fetchone()
        if row:
            try:
                val = _mg_context316.json.loads(row[0])
                if isinstance(val, dict) and val.get('seed') == stamp and (val.get('mode') in ('off', 'light', 'daemon')):
                    return val['mode']
            except (ValueError, TypeError):
                pass
        return mode
    _mg_context316.av_mode_from = av_mode_from

    def av_mode():
        seed = _mg_context316.root_av_config()
        if not (_mg_context316.STATE / 'mailguard.sqlite3').exists():
            return seed[0]
        with _mg_context316.db() as c:
            return _mg_context316.av_mode_from(c, seed)
    _mg_context316.av_mode = av_mode

    def clamscan_installed():
        try:
            f = _mg_context316.CLAMSCAN.stat()
            return _mg_context316.stat.S_ISREG(f.st_mode) and f.st_uid == 0 and (not f.st_mode & 18) and _mg_context316.os.access(_mg_context316.CLAMSCAN, _mg_context316.os.X_OK)
        except OSError:
            return False
    _mg_context316.clamscan_installed = clamscan_installed

    def clamscan_enabled():
        return _mg_context316.av_mode() == 'light'
    _mg_context316.clamscan_enabled = clamscan_enabled

    def clamscan_local(raw):
        if not _mg_context316.clamscan_installed():
            return 'error' if _mg_context316.clamscan_enabled() else 'absent'
        if not _mg_context316.clamscan_enabled():
            return 'absent'
        if not 0 < len(raw) <= _mg_context316.MAX_BYTES:
            return 'error'
        import fcntl
        fd = None
        try:
            fd = _mg_context316.os.open(_mg_context316.STATE / 'clamscan-v304.lock', _mg_context316.os.O_CREAT | _mg_context316.os.O_RDWR | _mg_context316.os.O_NOFOLLOW | _mg_context316.os.O_CLOEXEC, 384)
            st = _mg_context316.os.fstat(fd)
            if not _mg_context316.stat.S_ISREG(st.st_mode) or st.st_uid != _mg_context316.os.geteuid() or st.st_nlink != 1:
                return 'error'
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r = _mg_context316.subprocess.run([str(_mg_context316.CLAMSCAN), '--stdout', '--no-summary', '--scan-mail=yes', '--alert-exceeds-max=yes', '--max-filesize=25M', '--max-scansize=100M', '--max-scantime=60000', '-'], input=raw, stdout=_mg_context316.subprocess.PIPE, stderr=_mg_context316.subprocess.PIPE, timeout=120, env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
            if len(r.stdout) > 8192 or len(r.stderr) > 8192 or r.stderr.strip() or _mg_context316.re.search(b'(?im)^(?:LibClamAV )?(?:ERROR|WARNING)[: ]', r.stdout):
                return 'error'
            lines = r.stdout.strip().splitlines()
            if r.returncode == 0 and lines == [b'stdin: OK']:
                return 'clean'
            if r.returncode == 1 and len(lines) == 1 and lines[0].startswith(b'stdin: ') and lines[0].endswith(b' FOUND'):
                return _mg_context316.clamav_verdict(b'stream: ' + lines[0][7:] + b'\x00')
            return 'error'
        except BlockingIOError:
            return 'busy'
        except _mg_context316.subprocess.TimeoutExpired:
            return 'timeout'
        except (OSError, ValueError, _mg_context316.subprocess.SubprocessError):
            return 'error'
        finally:
            if fd is not None:
                _mg_context316.os.close(fd)
    _mg_context316.clamscan_local = clamscan_local
    _mg_context316.AV_BATCH = _mg_context316.contextvars.ContextVar('av_batch_v311', default=None)
    _mg_context316.AV_BATCH_COUNT = 4
    _mg_context316.AV_BATCH_BYTES = 16 * 1024 * 1024

    def clamscan_batch(messages):
        """Run one clamscan for several fully fetched messages; fail closed per batch."""
        result = {uid: 'error' for uid in messages}
        if not 2 <= len(messages) <= _mg_context316.AV_BATCH_COUNT or sum(map(len, messages.values())) > _mg_context316.AV_BATCH_BYTES or (not all((0 < len(x) <= _mg_context316.MAX_BYTES for x in messages.values()))):
            return result
        if _mg_context316.av_mode() != 'light' or not _mg_context316.clamscan_installed():
            return result
        import fcntl
        fd = None
        try:
            fd = _mg_context316.os.open(_mg_context316.STATE / 'clamscan-v304.lock', _mg_context316.os.O_CREAT | _mg_context316.os.O_RDWR | _mg_context316.os.O_NOFOLLOW | _mg_context316.os.O_CLOEXEC, 384)
            st = _mg_context316.os.fstat(fd)
            if not _mg_context316.stat.S_ISREG(st.st_mode) or st.st_uid != _mg_context316.os.geteuid() or st.st_nlink != 1:
                return result
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with _mg_context316.tempfile.TemporaryDirectory(prefix='.av-batch-', dir=_mg_context316.STATE) as folder:
                paths = {}
                for i, (uid, raw) in enumerate(messages.items()):
                    path = _mg_context316.Path(folder) / f'{i}.eml'
                    path.write_bytes(raw)
                    path.chmod(384)
                    paths[_mg_context316.os.fsencode(path)] = uid
                args = [str(_mg_context316.CLAMSCAN), '--stdout', '--no-summary', '--scan-mail=yes', '--alert-exceeds-max=yes', '--max-filesize=25M', '--max-scansize=100M', '--max-scantime=60000', *map(_mg_context316.os.fsdecode, paths)]
                r = _mg_context316.subprocess.run(args, stdout=_mg_context316.subprocess.PIPE, stderr=_mg_context316.subprocess.PIPE, timeout=240, env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
                if r.returncode not in (0, 1) or len(r.stdout) > 32768 or len(r.stderr) > 8192 or r.stderr.strip():
                    return result
                verdicts = {}
                for line in r.stdout.strip().splitlines():
                    path, sep, value = line.partition(b': ')
                    if not sep or path not in paths or paths[path] in verdicts:
                        return result
                    verdict = 'clean' if value == b'OK' else _mg_context316.clamav_verdict(b'stream: ' + value + b'\x00') if value.endswith(b' FOUND') else 'error'
                    if verdict not in ('clean', 'found', 'heuristic'):
                        return result
                    verdicts[paths[path]] = verdict
                if set(verdicts) != set(result) or (r.returncode == 0) != all((v == 'clean' for v in verdicts.values())):
                    return result
                return verdicts
        except BlockingIOError:
            return dict.fromkeys(messages, 'busy')
        except _mg_context316.subprocess.TimeoutExpired:
            return dict.fromkeys(messages, 'timeout')
        except (OSError, ValueError, _mg_context316.subprocess.SubprocessError):
            return result
        finally:
            if fd is not None:
                _mg_context316.os.close(fd)
    _mg_context316.clamscan_batch = clamscan_batch

    def prepare_av_batch(client, a, uid, raw, batch, index, sizes):
        if _mg_context316.av_mode() != 'light' or _mg_context316.restricted_account(a) or len(raw) > _mg_context316.AV_BATCH_BYTES:
            return ({}, None)
        if len(batch) <= index + 1:
            return ({}, None)
        epoch = _mg_context316.score_epoch()
        messages = {uid: raw}
        total = len(raw)
        for next_uid in batch[index + 1:index + _mg_context316.AV_BATCH_COUNT]:
            if _mg_context316.maintenance():
                break
            size = sizes.get(next_uid)
            if type(size) is not int or not 0 < size <= _mg_context316.MAX_BYTES or total + size > _mg_context316.AV_BATCH_BYTES:
                break
            try:
                next_raw = _mg_context316.fetch_full_message(client, next_uid, size)
            except (ValueError, RuntimeError):
                break
            if len(next_raw) != size:
                break
            messages[next_uid] = next_raw
            total += size
        if len(messages) < 2:
            return ({}, None)
        start = _mg_context316.time.monotonic()
        results = _mg_context316.clamscan_batch(messages)
        _mg_context316.perf_add(av_seconds=_mg_context316.time.monotonic() - start)
        return ({i: (data, results[i], epoch) for i, data in messages.items()}, epoch)
    _mg_context316.prepare_av_batch = prepare_av_batch
    _mg_context316.PERMANENT_LIST = 253402300799
    _mg_context316.DKIM_DOMAINS = _mg_context316.contextvars.ContextVar('dkim_domains', default=())

    def clamav_paths():
        paths = [_mg_context316.CLAMD_PATH]
        try:
            hint = _mg_context316.CLAMD_HINT.lstat()
            if _mg_context316.stat.S_ISREG(hint.st_mode) and hint.st_uid == 0 and (not hint.st_mode & 18):
                value = _mg_context316.CLAMD_HINT.read_text().strip()
                if _mg_context316.re.fullmatch('/[^\\s]+', value):
                    paths.insert(0, _mg_context316.Path(value))
        except OSError:
            pass
        try:
            text = _mg_context316.CLAMD_CONF.read_text()[:65536]
            for line in text.splitlines():
                match = _mg_context316.re.fullmatch('\\s*LocalSocket\\s+(/[^\\s#]+)\\s*(?:#.*)?', line)
                if match:
                    path = _mg_context316.Path(match[1])
                    paths.insert(0, path)
        except OSError:
            pass
        if _mg_context316.CLAMD_PATH == _mg_context316.Path('/run/clamav/clamd.ctl'):
            paths.extend((_mg_context316.Path(x) for x in ('/run/clamav/clamd.sock', '/run/clamav/clamd.socket', '/run/clamd.scan/clamd.sock', '/run/clamd/clamd.sock')))
        return list(dict.fromkeys(paths))
    _mg_context316.clamav_paths = clamav_paths

    def clamd_ping(path, deadline=None):
        deadline = _mg_context316.time.monotonic() + 2 if deadline is None else deadline
        with _mg_context316.socket.socket(_mg_context316.socket.AF_UNIX, _mg_context316.socket.SOCK_STREAM) as conn:

            def remaining():
                left = deadline - _mg_context316.time.monotonic()
                if left <= 0:
                    raise TimeoutError('PING clamd')
                conn.settimeout(min(2, left))
            remaining()
            conn.connect(str(path))
            remaining()
            conn.sendall(b'zPING\x00')
            out = bytearray()
            while len(out) < 64 and b'\x00' not in out:
                remaining()
                chunk = conn.recv(64)
                if not chunk:
                    break
                out.extend(chunk)
            return out == b'PONG\x00'
    _mg_context316.clamd_ping = clamd_ping

    def clamav_socket():
        allowed = {0}
        try:
            allowed.add(_mg_context316.pwd.getpwnam('clamav').pw_uid)
        except KeyError:
            pass
        denied = False
        unreachable = False
        deadline = _mg_context316.time.monotonic() + 5
        for candidate in _mg_context316.clamav_paths():
            try:
                path = candidate.parent.resolve(strict=True) / candidate.name
                info = path.lstat()
                if not _mg_context316.stat.S_ISSOCK(info.st_mode) or info.st_uid not in allowed:
                    raise PermissionError('Socket non verificato')
                for parent in path.parents:
                    st = parent.stat()
                    if not _mg_context316.stat.S_ISDIR(st.st_mode) or st.st_uid not in allowed or st.st_mode & 2:
                        raise PermissionError('Directory socket non verificata')
                if _mg_context316.clamd_ping(path, min(deadline, _mg_context316.time.monotonic() + 2)):
                    return path
                unreachable = True
            except FileNotFoundError:
                continue
            except PermissionError:
                denied = True
            except OSError:
                unreachable = True
            if _mg_context316.time.monotonic() >= deadline:
                break
        if denied:
            raise PermissionError('Nessun socket sicuro raggiungibile')
        if unreachable:
            raise ConnectionError('Nessun socket clamd risponde')
        raise FileNotFoundError('Socket clamd assente')
    _mg_context316.clamav_socket = clamav_socket

    def clamav_present():
        return _mg_context316.av_mode() != 'off'
    _mg_context316.clamav_present = clamav_present
