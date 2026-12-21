"""Offline inventory gate and verification of the disabled feed example."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
subprocess.run([sys.executable, '-B', root / 'tools/generate_sbom.py'], check=True)
feed = runpy.run_path(str(root / 'extensions/update_feed.py'))
config = json.loads((root / 'config/update-feed.example.json').read_bytes())
client = feed['SignedFeed']('iptm', '7.1.5')
if client.config(config)['enabled'] is not False:
    raise AssertionError('Example must be disabled')
try:
    client.config(dict(config, enabled=True))
except feed['FeedError']:
    pass
else:
    raise AssertionError('Placeholder must be rejected when enabled')
