"""Use the previous web updater against a local, exact release layout."""
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch


def check(previous, out):
    if previous not in ('4.4.12', '4.4.13', '4.4.14', '4.4.15'):
        raise ValueError('Unexpected updater version')
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'mailguard' / previous))
    import full_update as updater

    version = '4.4.16'
    base = 'https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.16/'
    archive = 'MailGuard_Rspamd_4.4.16_AGGIORNAMENTO_COMPLETO.zip'
    inventory = 'RELEASE_SHA256SUMS.txt'
    data = {base + n: (out / n).read_bytes() for n in (inventory, archive)}

    def download(url, limit):
        raw = data[url]
        if len(raw) > limit:
            raise ValueError('Download limit exceeded')
        return raw

    with patch.object(updater, 'download', download):
        raw = updater.official_archive(version)
        if previous not in ('4.4.14', '4.4.15'):
            original = data[base + inventory]
            for invalid in (b'', original + original, b'0' * 64 + b'  ' + archive.encode() + b'\n'):
                data[base + inventory] = invalid
                try:
                    updater.official_archive(version)
                except RuntimeError:
                    continue
                raise AssertionError('Previous updater accepted invalid checksums')
    with tempfile.TemporaryDirectory(prefix='mg4416-verify-') as td:
        installer = updater.extract_verified(raw, version, Path(td))
        if installer != Path(td) / 'install_4416.py':
            raise ValueError('Unexpected installer')
        subprocess.run([sys.executable, '-B', installer, '--verify-only'],
                       cwd=td, check=True, timeout=120)
    print(f'MailGuard {previous} -> {version}: offline release contract passed')


if __name__ == '__main__':
    check(sys.argv[1], Path(sys.argv[2]))
