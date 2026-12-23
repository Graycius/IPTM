import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


@unittest.skipUnless(os.name == "posix", "POSIX build groups")
class BuildDeadline(unittest.TestCase):
    def test_build_timeout_and_failure(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "extensions"))
        import operator_insights as insights

        with patch.object(os, "killpg", wraps=os.killpg) as stop:
            with self.assertRaisesRegex(ValueError, "Tempo massimo"):
                insights.atom_build_step(
                    [sys.executable, "-c", "import time; time.sleep(5)"], {}, 0.2
                )
            stop.assert_called_once()
        with self.assertRaises(subprocess.CalledProcessError):
            insights.atom_build_step(["/usr/bin/false"], {}, 5)
        insights.atom_build_step(["/usr/bin/true"], {}, 5)


if __name__ == "__main__":
    unittest.main()
