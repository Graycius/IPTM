"""Canonical fragment embedded in the installed, unprivileged notification worker."""


def genietto_check(data):
    directory = data.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
            or directory.st_mode & 0o077):
        raise ValueError('Directory dati non protetta')
    result = {'schema': 1, 'checked_at': int(time.time()), 'available': False}
    try:
        raw = safe_read(data / 'settings.json', 2097152)
        settings = json.loads(raw)
        if not isinstance(settings, dict) or not settings:
            raise ValueError('Impostazioni non disponibili')
        advice = iptm_advice(settings, advisory_steps)
        result.update(available=True, revision=hashlib.sha256(raw).hexdigest(), **advice)
    except (OSError, ValueError, RecursionError):
        # Replace a previous good assessment even if the new snapshot is unreadable.
        pass
    put(data / 'genietto-state.json', result)
