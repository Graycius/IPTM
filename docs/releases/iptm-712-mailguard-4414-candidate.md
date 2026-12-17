# IPTM 7.1.2 / MailGuard 4.4.14 — candidate correction

Derived from the published RC1 source, without replacing the historical release.
IPTM: bump runtime identity and paths coherently; retain the old native updater
and its active-release repair guard. Local package passed the 7.1.1 parser,
129 manifest checks, 54 PHP/58 Python/1 Bash syntax checks, and 34 isolated
setup tests.

MailGuard: preserve existing locks and ownership checks. Identify flock
contention by lock path, retry acquisition only before a transaction for up
to 45 seconds in the manual installer, and defer an identified busy lock in
the periodic worker. Preserve four historical/current digest entries within
the bounded registry. 11 synthetic file-lock/registry tests and 48 native
synthetic tests passed. Complete archive and new setup verified offline.

No live apply or physical gateway validation. The actual systemd worker
failure has not been reproduced; no weakening of the sandbox. Outstanding
mail intents remain conservatively rejected on upgrade. CI workflows and
release packaging on this new source branch still require adaptation and
validation. Not a published release; do not install on production.
