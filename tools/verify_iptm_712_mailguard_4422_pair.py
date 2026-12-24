"""Check all six candidate archives against the checkout and consolidated sources."""

import argparse
import json
from pathlib import Path

from mailguard_candidate import VERSION, sources
from verify_iptm_712_mailguard_4420_pair import ROOT, verify

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iptm-dir", type=Path, required=True)
    parser.add_argument("--mailguard-dir", type=Path, required=True)
    args = parser.parse_args()
    report = verify(
        args.iptm_dir,
        args.mailguard_dir,
        ip_version="7.1.12",
        mg_version=VERSION,
        candidate=sources(ROOT),
    )
    print(json.dumps(report, indent=2, sort_keys=True))
