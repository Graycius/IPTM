#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
die(){ printf 'ERRORE: %s\n' "$*" >&2; exit 1; }
HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
P="$HERE/packages"
mode="${1:---apply}"
[[ $# -le 1 ]] || die 'Uso: bash INSTALLA.sh [--verify-only|--apply]'
case "$mode" in --verify-only|--apply) ;; *) die 'Opzione sconosciuta';; esac
for f in suricata-atom3-amd64.deb suricata-atom2-rollback-amd64.deb; do
  [[ -f "$P/$f" && ! -L "$P/$f" ]] || die "Pacchetto mancante: $f"
done
printf '%s  %s\n' 'de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41' "$P/suricata-atom3-amd64.deb" '7d33e139431313786c0f832229d0a74986fb5b4856811e72c8c17304f7217e86' "$P/suricata-atom2-rollback-amd64.deb" | sha256sum -c -
for pair in 'suricata-atom3-amd64.deb atom3' 'suricata-atom2-rollback-amd64.deb atom2'; do
  read -r name suffix <<< "$pair"
  [[ $(dpkg-deb -f "$P/$name" Package) = suricata && $(dpkg-deb -f "$P/$name" Architecture) = amd64 && $(dpkg-deb -f "$P/$name" Version) = "1:8.0.8-1~bpo13+2+$suffix" ]] || die "Metadati inattesi: $name"
  if dpkg-deb -f "$P/$name" Depends | grep -Ei 'librte-|dpdk'; then die 'DPDK non ammesso'; fi
done
bash -n "$HERE/install-clean-or-manual.sh"
bash -n "$HERE/update-atom2.sh"
if [[ $mode = --verify-only ]]; then
  echo 'Pacchetti Atom2/Atom3 e sintassi setup verificati; nessuna modifica al sistema.'
  exit 0
fi
[[ $EUID = 0 ]] || die 'Richiesto root'
. /etc/os-release
[[ $ID = debian && ${VERSION_CODENAME:-} = trixie && $(dpkg --print-architecture) = amd64 ]] || die 'Richiesto Debian 13 amd64'
status=$(dpkg-query -W -f='${Status}' suricata 2>/dev/null || true)
case "$status" in
  'install ok installed'|'hold ok installed')
    version=$(dpkg-query -W -f='${Version}' suricata)
    case "$version" in
      '1:8.0.8-1~bpo13+2+atom3') /usr/bin/suricata -V; echo 'Atom3 gia installato: nessuna modifica.';;
      '1:8.0.8-1~bpo13+2+atom2') exec bash "$HERE/update-atom2.sh" "$P";;
      *) die "Versione DPKG non supportata: $version";;
    esac;;
  '') exec bash "$HERE/install-clean-or-manual.sh" "$P";;
  *) die "Stato DPKG non supportato: $status";;
esac
