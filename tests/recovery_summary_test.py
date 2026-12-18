"""DietPi backup reports expose three booleans for all four-file combinations."""
import contextlib
import hashlib
import io
import itertools
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import recupero_dietpi as recovery


class RecoverySummary(unittest.TestCase):
    def test_all_combinations(self):
        names = recovery.CONFIG_FILES
        data = {n: ('fixture-' + n).encode() for n in names}
        digests = {n: hashlib.sha256(buf).hexdigest() for n, buf in data.items()}

        def read_fixture(stack, fd, name, limit, private):
            content = data[name] + (b'!' if name in changed else b'')
            return io.BytesIO(content), (0, 0, len(content))

        for mask in itertools.product((False, True), repeat=len(names)):
            changed = {n for n, flag in zip(names, mask) if flag}
            with self.subTest(mask=mask), \
                 patch.object(recovery, 'directory', return_value=contextlib.nullcontext(0)), \
                 patch.object(recovery, 'checked_file', read_fixture), \
                 patch.object(recovery, 'at', side_effect=lambda fd, n: (0, 0, len(data[n]) + (n in changed))), \
                 patch.object(recovery, 'mark', side_effect=lambda value: value):
                result = recovery.config_mismatches(digests)
                self.assertEqual(result, changed)
                summary = recovery.config_summary(result)
                self.assertEqual(summary, {'chiave_credenziali': not mask[0],
                                           'password_rspamd': not mask[1],
                                           'admin_e_web': not (mask[2] or mask[3])})
                self.assertTrue(all(type(flag) is bool for flag in summary.values()))


if __name__ == '__main__':
    unittest.main()
