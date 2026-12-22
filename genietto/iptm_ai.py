"""Local saved configuration only; never infer active kernel policy from the draft."""


def iptm_advice(settings, advisory_steps):
    def flag(name):
        value = settings.get(name)
        if type(value) in (str, bool, int) and value in (0, 1, "0", "1"):
            return bool(int(value))
        return None

    networks = settings.get("mgmt_nets")
    protected = flag("lockout_on")
    drop = flag("final_drop")
    access = None
    if drop is False:
        access = True
    elif drop is True:
        if protected is False or (isinstance(networks, str) and not networks.strip()):
            access = False
        elif protected and isinstance(networks, str):
            access = True
    checks = (
        (
            "settings.final_drop+lockout_on+mgmt_nets",
            access,
            "Prima del blocco finale verifica anti-lockout e reti di gestione. Conserva una console di recupero.",
        ),
        (
            "settings.spi",
            flag("spi"),
            "Verifica il tracciamento delle connessioni e il traffico di risposta.",
        ),
        (
            "settings.lockout_on",
            protected,
            "Controlla la protezione degli accessi amministrativi.",
        ),
        (
            "settings.ssh_limit",
            flag("ssh_limit"),
            "Verifica i limiti SSH e le eventuali protezioni esterne.",
        ),
        (
            "settings.portscan",
            flag("portscan"),
            "Valuta il rilevamento delle scansioni e i falsi positivi.",
        ),
    )
    result = advisory_steps(checks)
    states = [step["state"] for step in result["steps"]]
    result["coverage"] = {
        "evidence": len(checks),
        "clear": len(checks) - len(states),
        "review": states.count("review"),
        "unknown": states.count("unknown"),
    }
    return result
