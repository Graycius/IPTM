#!/usr/bin/env bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
cd "$GITHUB_WORKSPACE/output"
sha256sum -c SHA256SUMS
apt-get -o APT::Update::Error-Mode=any update
apt-get install -y --no-install-recommends ca-certificates qemu-user
apt-get install -y --no-install-recommends libhwloc15
dpkg-query -W libhwloc15
dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libhwloc15)" lt 2.13.0
apt-get -s --no-remove --no-install-recommends install "$PWD/suricata-atom-amd64.deb" | tee stable-install-plan.txt
if grep -q '^Remv ' stable-install-plan.txt || awk '/^Inst / && $3 ~ /^\[/ {bad=1} END {exit !bad}' stable-install-plan.txt; then exit 1; fi
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
apt-get -y --no-remove --no-install-recommends install "$PWD/suricata-atom-amd64.deb"
apt-get check
qemu-x86_64 -cpu core2duo /usr/bin/suricata --build-info | tee stable-build-info.txt
dpkg-query -W -f='${Package} ${Version}\n' suricata libhwloc15 | tee stable-packages.txt
dpkg-deb -f suricata-atom-amd64.deb Depends | tee stable-dependencies.txt
