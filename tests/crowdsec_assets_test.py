"""Exercise the actual helper case in a disposable tree, without sudo or services."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASH = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "/bin/bash"
HELPER = (ROOT / "runtime/iptm-helper").read_text(encoding="utf-8")
CASE = HELPER.split("\n  cs-iptm-assets)", 1)[1].split("\n  cs-scenario-enable|", 1)[0]
FILES = ("acquis.d/iptm-suricata.yaml", "scenarios/iptm-sni-block.yaml")
HARNESS = (
    r"""
umask 077
id() { echo 0; }
stat() {
    case "$2" in
        '%u:%a') echo '0:755' ;;
        *) command stat "$@" ;;
    esac
}
iptm_direct_admission() { [ "$MODE" != busy ]; }
mv() {
    if [ "$MODE" = partial ] && [[ "$*" == *scenario.new* ]]; then return 1; fi
    command mv "$@"
}
timeout() {
    if [ "$1" = -k ]; then shift 2; fi
    shift; "$@"
}
crowdsec() { echo "$*" >> calls; [ "$MODE" != invalid ]; }
systemctl() {
    echo "$*" >> calls
    case "$MODE:$1" in
        down:*) return 1 ;;
        fallback:reload) return 1 ;;
        inactive:is-active) return 1 ;;
        recover:reload|recover:restart)
            grep -q '^original$' crowdsec/acquis.d/iptm-suricata.yaml ;;
        *) return 0 ;;
    esac
}
case cs-iptm-assets in
  cs-iptm-assets)"""
    + CASE.replace("/etc/crowdsec", "crowdsec")
    + "\nesac\n"
)


class AssetsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.aq, self.sc = [self.root / "crowdsec" / name for name in FILES]
        for path in (self.aq, self.sc):
            path.parent.mkdir(parents=True)

    def invoke(self, op, mode, success=False):
        result = subprocess.run(
            [BASH, "-s", "--", "cs-iptm-assets", op],
            input=HARNESS.encode(),
            cwd=self.root,
            env=dict(os.environ, MODE=mode),
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)
        calls = self.root / "calls"
        return calls.read_text().splitlines() if calls.exists() else []

    def test_install_matches_documented_parser_and_fallback_works(self):
        calls = self.invoke("install", "fallback", success=True)
        self.assertIn("restart crowdsec", calls)
        for actual, name in zip((self.aq, self.sc), FILES):
            self.assertEqual(
                actual.read_text(encoding="utf-8"),
                (ROOT / "crowdsec" / name).read_text(encoding="utf-8"),
            )
        self.assertIn("type: suricata-evelogs", self.aq.read_text())
        scenario = self.sc.read_text(encoding="utf-8")
        for field in (
            "evt.Meta.log_type == 'suricata_alert'",
            "evt.Meta.sub_log_type == 'suricata_alert_eve_json'",
            "groupby: evt.Meta.source_ip",
            "remediation: true",
        ):
            self.assertIn(field, scenario)
        pattern = re.search(
            r"evt\.Parsed\.suricata_alert_signature matches '([^']+)'", scenario
        )
        self.assertIsNotNone(pattern)
        self.assertRegex("IPTM SNI 12", pattern[1])
        for excluded in (
            "IPTM SNI eccezione 1",
            "IPTM SNI 1 extra",
            "other IPTM SNI 1",
            "IPTM JA3 1",
        ):
            self.assertNotRegex(excluded, pattern[1])
        self.invoke("remove", "ok", success=True)
        self.assertFalse(self.aq.exists() or self.sc.exists())

    def test_invalid_candidate_restores_absence_without_reload(self):
        self.sc.write_bytes(b"old scenario")
        self.assertEqual(self.invoke("install", "invalid"), ["-t"])
        self.assertFalse(self.aq.exists())
        self.assertEqual(self.sc.read_bytes(), b"old scenario")

    def test_second_write_failure_restores_first_before_validation(self):
        self.aq.write_bytes(b"original\n")
        self.assertEqual(self.invoke("install", "partial"), [])
        self.assertEqual(self.aq.read_bytes(), b"original\n")
        self.assertFalse(self.sc.exists())
        self.assertFalse(list((self.root / "crowdsec").glob(".iptm-assets.*")))

    def test_failed_install_restarts_with_old_configuration(self):
        self.aq.write_bytes(b"original\n")
        calls = self.invoke("install", "recover")
        self.assertEqual(self.aq.read_bytes(), b"original\n")
        self.assertFalse(self.sc.exists())
        self.assertEqual(calls.count("restart crowdsec"), 2)

    def test_failed_remove_recovers_even_if_service_stays_down(self):
        self.aq.write_bytes(b"original\n")
        self.sc.write_bytes(b"original scenario")
        for mode in ("down", "inactive"):
            with self.subTest(mode=mode):
                self.invoke("remove", mode)
                self.assertEqual(self.aq.read_bytes(), b"original\n")
                self.assertEqual(self.sc.read_bytes(), b"original scenario")

    def test_busy_or_invalid_target_never_changes_first_file(self):
        self.aq.write_bytes(b"original\n")
        self.assertEqual(self.invoke("install", "busy"), [])
        self.sc.mkdir()
        self.assertEqual(self.invoke("install", "ok"), [])
        self.assertEqual(self.aq.read_bytes(), b"original\n")


if __name__ == "__main__":
    unittest.main()
