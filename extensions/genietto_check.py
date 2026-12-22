"""Canonical fragment embedded in the installed, unprivileged notification worker."""


def genietto_check(data):
    directory = data.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != os.geteuid()
        or directory.st_mode & 0o077
    ):
        raise ValueError("Directory dati non protetta")
    result = {"schema": 1, "checked_at": int(time.time()), "available": False}
    try:
        raw = safe_read(data / "settings.json", 2097152)
        settings = json.loads(raw)
        if not isinstance(settings, dict) or not settings:
            raise ValueError("Impostazioni non disponibili")
        advice = iptm_advice(settings, advisory_steps)
        result.update(
            available=True, revision=hashlib.sha256(raw).hexdigest(), **advice
        )
        # Compare only fixed evidence identifiers with the previous report:
        # a new or escalated item is a regression cue, never an action.
        previous = {}
        try:
            old = json.loads(safe_read(data / "genietto-state.json", 65536))
            if (
                isinstance(old, dict)
                and old.get("schema") == 1
                and isinstance(old.get("steps"), list)
            ):
                previous = {
                    step.get("source"): step.get("state")
                    for step in old["steps"]
                    if isinstance(step, dict) and isinstance(step.get("source"), str)
                }
        except (OSError, ValueError, RecursionError):
            previous = {}
        severity = {"unknown": 1, "review": 2}
        current = {step["source"]: step["state"] for step in result["steps"]}
        result["regressions"] = sorted(
            source
            for source, state in current.items()
            if severity[state] > severity.get(previous.get(source), 0)
        )
        result["resolved"] = sorted(
            source for source in previous if source not in current
        )
    except (OSError, ValueError, RecursionError):
        # Replace a previous good assessment even if the new snapshot is unreadable.
        pass
    put(data / "genietto-state.json", result)
