"""Optional bounded IPTM advisory checkpoints; no policy or IMAP authority.

Linux only. Caller owns a private directory and supplies fresh, stable,
server-collected evidence, a persistent local key and a full build digest.
One serial analysis per directory; no resident worker or database.
"""
import hashlib
import hmac
import json
import os
import re
import stat
import time
import fcntl

_NAME = 'iptm-progress-v1.json'
_TEMP_NAME = '.iptm-progress-v1.tmp'
_LIMIT = 8192
_MAX_AGE = 24 * 3600
_BATCH = 4
_HEX = re.compile(r'[a-f0-9]{64}\Z')
_ID = re.compile(r'[a-z][a-z0-9_.-]{0,63}\Z')
_VERDICTS = frozenset(('accept', 'drop', 'reject'))
_STATES = frozenset(('regression','unexpected','translation_changed',
                     'improvement_candidate','unchanged_sample'))
_FIELDS = frozenset(('chain','src','dst','proto','port','sport','in','out','mac'))


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False).encode('ascii')


def _mac(key, purpose, value):
    return hmac.new(key, purpose + b'\0' + _json(value), hashlib.sha256).hexdigest()


def _hex(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _valid_row(row):
    return (type(row) is dict and set(row) == {'expected','before','after','state'}
            and all(type(row[x]) is str and row[x] in _VERDICTS
                    for x in ('expected','before','after'))
            and type(row['state']) is str and row['state'] in _STATES)


class AdvisoryCheckpoint:
    """Use as a context manager for one analysis; default disabled.

    resume=False starts a fresh job, resume=True permits exact-input reuse.
    I/O failures, corruption, contention or expiry fall back to computation.
    Only opaque scenario keys and bounded verdict summaries reach disk.
    """
    def __init__(self, directory, *, enabled=False, resume=False, build_digest=None):
        if type(enabled) is not bool or type(resume) is not bool:
            raise ValueError('invalid checkpoint options')
        if enabled and not _hex(build_digest):
            raise ValueError('full runtime build digest required')
        self.directory = directory
        self.enabled = enabled
        self.resume = resume
        self.build_digest = build_digest
        self.status = 'disabled' if not enabled else 'not_open'
        self._fd = None
        self._reset()

    def _reset(self):
        self._key = None
        self._context = None
        self._jobs = {}
        self._rows = {}
        self._dirty = 0
        self._created = 0

    def __enter__(self):
        if not self.enabled:
            return self
        if self._fd is not None:
            raise ValueError('checkpoint already open')
        self._reset()
        fd = None
        try:
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise PermissionError('checkpoint directory must be private (0700)')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Exclusive lock makes one fixed temporary file safe; a hard
            # stop can leave at most one orphan, removed on the next open.
            try:
                os.unlink(_TEMP_NAME, dir_fd=fd)
            except FileNotFoundError:
                pass
            self._fd = fd
            self.status = 'open'
        except OSError:
            if fd is not None:
                os.close(fd)
            self.status = 'unavailable'
        return self

    def __exit__(self, *exc):
        try:
            self.flush()
        finally:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None
            self._reset()
        return False

    def bind(self, *, key, gateway_id, before_digest, candidate_digest,
             scenarios, evidence, local_ips, nonether):
        if self._fd is None:
            return
        self._reset()
        self.status = 'fresh'
        # Do not cache inputs outside the explicit bounded schema. Existing
        # runtime validation still runs, even on a checkpoint hit.
        if (type(key) is not bytes or not 32 <= len(key) <= 64
                or type(gateway_id) is not str or not _ID.fullmatch(gateway_id)
                or not _hex(before_digest) or not _hex(candidate_digest)
                or type(scenarios) is not tuple or len(scenarios) > 12
                or type(evidence) is not dict or len(evidence) > 256
                or any(type(k) is not str or len(k) > 80 or type(v) is not bool
                       for k, v in evidence.items())
                or any(type(v) is not tuple or len(v) > 128 or
                       any(type(x) is not str or len(x) > 64 for x in v)
                       for v in (local_ips, nonether))):
            self.status = 'unsupported_evidence'
            return
        jobs = {}
        for item in scenarios:
            if type(item) is not tuple or len(item) != 3:
                self.status = 'unsupported_evidence'; return
            sid, expected, packet = item
            if (type(sid) is not str or not _ID.fullmatch(sid) or sid in jobs
                    or type(expected) is not str or expected not in _VERDICTS
                    or type(packet) is not dict or not set(packet) <= _FIELDS
                    or any(not (v is None or (type(v) is int and 0 <= v <= 65535)
                                or (type(v) is str and len(v) <= 64)) for v in packet.values())):
                self.status = 'unsupported_evidence'; return
            jobs[sid] = (_mac(key, b'iptm-job-v1', item), expected)
        context = _mac(key, b'iptm-context-v1', [self.build_digest, gateway_id,
                       before_digest, candidate_digest, scenarios, evidence,
                       local_ips, nonether])
        self._key, self._context, self._jobs = key, context, jobs
        self._created = int(time.time())
        if self.resume:
            self._load()
        else:
            # Never reuse an earlier job after explicit fresh start.
            try:
                os.unlink(_NAME, dir_fd=self._fd)
                os.fsync(self._fd)
            except FileNotFoundError:
                pass
            except OSError:
                self.status = 'unavailable'
                self._reset()

    def _load(self):
        try:
            fd = os.open(_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=self._fd)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                        or info.st_size > _LIMIT):
                    raise ValueError('unsafe checkpoint')
                raw = stream.read(_LIMIT + 1)
            if len(raw) > _LIMIT:
                raise ValueError('checkpoint size')
            data = json.loads(raw)
            if type(data) is not dict or set(data) != {'body','mac'}:
                raise ValueError('checkpoint envelope')
            body, signature = data['body'], data['mac']
            if not _hex(signature) or not hmac.compare_digest(signature, _mac(self._key, b'iptm-store-v1', body)):
                raise ValueError('checkpoint integrity')
            if (type(body) is not dict or set(body) != {'context','created','rows'}
                    or body['context'] != self._context or type(body['created']) is not int
                    or not 0 <= self._created - body['created'] <= _MAX_AGE
                    or type(body['rows']) is not dict or len(body['rows']) > 12):
                raise ValueError('stale checkpoint')
            allowed = dict(self._jobs.values())
            if any(k not in allowed or not _valid_row(v) or v['expected'] != allowed[k]
                   for k,v in body['rows'].items()):
                raise ValueError('invalid rows')
            self._rows = body['rows']
            self._created = body['created']
            self.status = 'resumed'
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, RecursionError, UnicodeError):
            self.status = 'discarded'

    def get(self, sid, expected):
        job = self._jobs.get(sid)
        row = self._rows.get(job[0]) if job and job[1] == expected else None
        return dict(row, id=sid) if row is not None else None

    def record(self, row):
        job = self._jobs.get(row['id'])
        value = {k: v for k,v in row.items() if k != 'id'}
        if not job or not _valid_row(value) or value['expected'] != job[1]:
            return  # UNKNOWN or unsupported evidence is never persisted.
        if self._rows.get(job[0]) == value:
            return
        self._rows[job[0]] = value
        self._dirty += 1
        if self._dirty >= _BATCH:
            self.flush()

    def flush(self):
        if self._fd is None or self._context is None or not self._dirty:
            return
        body = {'context': self._context, 'created': self._created, 'rows': self._rows}
        raw = _json({'body': body, 'mac': _mac(self._key, b'iptm-store-v1', body)})
        if len(raw) > _LIMIT:
            self.status = 'unavailable'; self._reset(); return
        name = _TEMP_NAME
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self._fd)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.replace(name, _NAME, src_dir_fd=self._fd, dst_dir_fd=self._fd)
            os.fsync(self._fd)
            self._dirty = 0
        except OSError:
            self.status = 'unavailable'
            self._reset()  # do not retry an unavailable disk on every scenario
        finally:
            try:
                os.unlink(name, dir_fd=self._fd)
            except OSError:
                pass
