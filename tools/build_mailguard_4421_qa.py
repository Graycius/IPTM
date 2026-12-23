"""Build and check the isolated MailGuard 4.4.21 candidate."""

import argparse
from pathlib import Path
import tempfile

from build_mailguard_4420_qa import ROOT, build
from mailguard_candidate import RUNTIME_SHA, VERSION, sources

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mg4421-source-") as tmp:
        stage = Path(tmp)
        for name, raw in sources(ROOT).items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        build(args.out.resolve(), stage, VERSION, RUNTIME_SHA)
