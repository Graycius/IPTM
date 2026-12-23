"""Exercise the overview with real SQLite reads and isolated mailboxes."""

import contextlib
import html
from pathlib import Path
import runpy
import sqlite3
import statistics
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest


MODULES = (
    Path(__file__).resolve().parents[1] / "mailguard/4.4.20/src/mailguard_modules316"
)


class Dashboard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.opens = 0
        self.sql = []

        @contextlib.contextmanager
        def db():
            self.opens += 1
            with contextlib.closing(sqlite3.connect(Path(tmp.name) / "test.db")) as c:
                c.row_factory = sqlite3.Row
                c.set_trace_callback(self.sql.append)
                with c:
                    yield c

        self.m = SimpleNamespace(
            db=db,
            html=html,
            time=time,
            VERSION="4.4.20",
            TRAINING_SCRIPT430="",
            serialized_account=lambda *a, **kw: lambda f: f,
            scan_rate=lambda aid, folder: None,
            maintenance=lambda: False,
            ai_protection_panel_v441=lambda: "",
        )
        for module in ("u10_scan_extra", "u12_dashboard", "u13_accounts"):
            runpy.run_path(str(MODULES / (module + ".py")))["bind"](self.m)
        self.m.csrf = self.m.rspamd_ui_link = lambda: ""
        self.m.dashboard_attention = lambda c: (0,) * 5
        with db() as c:
            c.executescript("""
                CREATE TABLE accounts(id INTEGER PRIMARY KEY,label,host,username,auth,folder,
                    threshold,online,enabled,active,cursor,status,rev);
                CREATE TABLE scan_choices(account INTEGER PRIMARY KEY,inbox INTEGER NOT NULL);
                CREATE TABLE scan_folders(account INTEGER,folder TEXT,checked,suspect,partial,
                    errors,status,cursor,last_scan,PRIMARY KEY(account,folder));
                CREATE TABLE scan_progress(account INTEGER,folder TEXT,total,pending,updated,
                    checked,suspect,partial,errors,last_success,PRIMARY KEY(account,folder));
                CREATE TABLE move_statistics(account,automatic,manual,unknown_uid);
                CREATE TABLE events(id,account,created,uid,score,action);
            """)

    def populate(self, count):
        with self.m.db() as c:
            for aid in range(1, count + 1):
                c.execute(
                    """INSERT INTO accounts VALUES(?,?,'host','user','auth','Junk',
                             6,1,1,1,NULL,'OK',0)""",
                    (aid, f"Box {aid}"),
                )
                for folder in ("Zeta", "Alpha", "INBOX"):
                    if folder != "INBOX":
                        c.execute(
                            "INSERT INTO scan_folders VALUES(?,?,2,1,0,0,'OK',NULL,0)",
                            (aid, folder),
                        )
                    c.execute(
                        "INSERT INTO scan_progress VALUES(?,?,?,0,0,3,1,0,0,NULL)",
                        (aid, folder, 1000 + aid),
                    )

    def render(self):
        self.opens = 0
        self.sql.clear()
        return self.m.page().decode()

    def test_isolation_order_and_inbox_choice(self):
        self.assertIn("Nessuna casella configurata", self.render())
        self.populate(3)
        with self.m.db() as c:
            c.execute("INSERT INTO scan_choices VALUES(2,0)")
            c.execute("INSERT INTO scan_choices VALUES(3,1)")
            c.execute("UPDATE accounts SET enabled=0 WHERE id=3")
            c.execute("DELETE FROM scan_progress WHERE account=3")
            c.execute("DELETE FROM scan_folders WHERE account=3")
            c.execute("INSERT INTO scan_folders VALUES(99,'orphan',9,0,0,0,'OK',0,0)")
        page = self.render()
        self.assertNotIn("orphan", page)
        self.assertIn("Analisi complete*</span><strong>14</strong>", page)
        self.assertIn("Sospetti*</span><strong>6</strong>", page)
        first, second, third = [
            s.split("</article>")[0] for s in page.split("<article>")[1:]
        ]
        self.assertLess(first.index("Alpha ("), first.index("Zeta ("))
        self.assertIn("Attivo INBOX", first)
        self.assertIn(">1001</td>", first)
        self.assertNotIn(">1002</td>", first)
        self.assertIn("Simulazione", second)
        self.assertNotIn(">INBOX</td>", second)
        self.assertIn(">1002</td>", second)
        self.assertIn(">Pausa<", third)
        self.assertIn(">INBOX</td>", third)
        self.assertNotIn("Alpha (", third)

    def select_count(self):
        return sum(q.lstrip().upper().startswith("SELECT") for q in self.sql)

    def test_reads_do_not_scale_with_accounts(self):
        self.populate(32)
        self.assertEqual(self.render().count("<article>"), 32)
        self.assertLessEqual(self.select_count(), 5)
        self.assertEqual(self.opens, 1)


if __name__ == "__main__":
    if "--benchmark" in sys.argv:
        for size in (1, 8, 32):
            case = Dashboard()
            case.setUp()
            try:
                case.populate(size)
                case.render()
                samples = []
                for _ in range(9):
                    start = time.perf_counter()
                    case.render()
                    samples.append((time.perf_counter() - start) * 1000)
                reads = case.select_count()
                print(
                    f"{size} accounts: {reads} SELECT, {case.opens} opens, "
                    f"{statistics.median(samples):.2f} ms median"
                )
            finally:
                case.doCleanups()
    else:
        unittest.main()
