import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "dns", root / "runtime/iptm-dns-bundle.py"
)
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)


class Deadline(unittest.TestCase):
    def test_locked_snapshot_times_out_and_next_read_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gravity.db"
            out = Path(tmp) / "snapshot.db"
            db = sqlite3.connect(path)
            try:
                db.execute("create table sample(value integer)")
                db.execute("insert into sample values (7)")
                db.commit()
                db.execute("begin exclusive")
                start = time.monotonic()
                with self.assertRaises(TimeoutError):
                    dns.sqlite_snapshot(path, out, timeout=0.1)
                elapsed = time.monotonic() - start
                self.assertLess(elapsed, 3)
                print(
                    f"QA_TIMING dns.locked limit_ms=100 elapsed_ms={elapsed * 1000:.1f}"
                )
            finally:
                db.close()
            dns.sqlite_snapshot(path, out)
            snapshot = sqlite3.connect(out)
            try:
                self.assertEqual(
                    snapshot.execute("select * from sample").fetchall(), [(7,)]
                )
            finally:
                snapshot.close()


if __name__ == "__main__":
    unittest.main()
