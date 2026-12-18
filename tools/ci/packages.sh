#!/usr/bin/env bash
set -euo pipefail

ip="$RUNNER_TEMP/iptm-qa"
mg="$RUNNER_TEMP/mailguard-qa"
out="$RUNNER_TEMP/packages"
python3 -B tools/build_iptm_712_qa.py --out "$ip"
/usr/bin/python3 -B tools/build_mailguard_4414_qa.py --out "$mg"
python3 -B tools/check_repository.py --mailguard-4414-dir "$mg"
/usr/bin/python3 -B tools/verify_iptm_712_mailguard_4414_pair.py \
    --iptm-dir "$ip" --mailguard-dir "$mg" | tee "$RUNNER_TEMP/paired-integrity.json"
python3 -B security/test_genietto_runtime_adapters.py --package "$mg"/MailGuard_Rspamd_*_UPDATE_SSH.zip

# Keep QA logs, diagnostics and the standalone test updater out of releases.
for dir in "$ip" "$mg"; do
    test "$(cat "$dir/SOURCE_COMMIT.txt")" = "$GITHUB_SHA"
done
(cd "$mg" && sha256sum -c SHA256SUMS.txt && sha256sum -c RELEASE_SHA256SUMS.txt)
mkdir -p "$out/iptm" "$out/mailguard"
cp "$ip"/IPTM_*_ATOM_N450.zip "$out/iptm/"
cp "$mg"/MailGuard_Rspamd_*_{SOURCE,UPDATE_SSH,AGGIORNAMENTO_COMPLETO}.zip \
   "$mg/RELEASE_SHA256SUMS.txt" "$out/mailguard/"
for setup in "$mg"/MailGuard_Rspamd_*_SETUP_COMPLETO_QA.zip; do
    name=$(basename "$setup" _QA.zip)
    cp "$setup" "$out/mailguard/$name.zip"
done
python3 -B tools/ci/check_packages.py "$out" "$RUNNER_TEMP/paired-integrity.json"
git diff --exit-code
