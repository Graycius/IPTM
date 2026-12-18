#!/usr/bin/env bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
V='1:8.0.8-1~bpo13+2'
apt-get -o APT::Update::Error-Mode=any update
apt-get install -y --no-install-recommends ca-certificates debian-archive-keyring build-essential dpkg-dev fakeroot python3 qemu-user
cat >/etc/apt/sources.list.d/suricata-build.list <<'APT'
deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie-backports main
APT
apt-get -o APT::Update::Error-Mode=any update
useradd -m -s /bin/bash builder
install -d -o builder -g builder /build
cd /build
runuser -u builder -- apt-get source "suricata=$V"
cd suricata-8.0.8
python3 - <<'PY'
from pathlib import Path
import re
r=Path('debian/rules')
c=Path('debian/control')
s=r.read_text()
assert '--disable-gccmarch-native' in s
assert '--enable-dpdk' in s
r.write_text(s.replace('--enable-dpdk','--disable-dpdk'))
t,n=re.subn(r'(?m)^\s*dpdk-dev\s*\[[^\n]+\],\s*\n','',c.read_text())
assert n==1 and 'dpdk-dev' not in t
c.write_text(t)
PY
cp src/stream-tcp.c /build/stream-tcp.original.c
python3 - <<'PYATOM3'
from pathlib import Path
p=Path('src/stream-tcp.c')
s=p.read_text()
anchor='static inline int StreamTcpValidateChecksum(Packet *p)\n{'
assert s.count(anchor)==1
helper='''/* Atom3: reject inconsistent capture bounds before checksum reads. */
static inline bool Atom3PacketRange(const Packet *p, const void *ptr, size_t n)
{
    const uintptr_t base = (uintptr_t)GET_PKT_DATA(p);
    const uintptr_t addr = (uintptr_t)ptr;
    const size_t len = GET_PKT_LEN(p);
    return base != 0 && addr >= base && addr - base <= len && n <= len - (addr - base);
}

'''
s=s.replace(anchor,helper+anchor)
old='''        const TCPHdr *tcph = PacketGetTCP(p);
        if (PacketIsIPv4(p)) {'''
new='''        const TCPHdr *tcph = PacketGetTCP(p);
        if (!Atom3PacketRange(p, tcph, TCP_HEADER_LEN))
            return 0;
        const uint32_t hlen = TCP_GET_RAW_HLEN(tcph);
        const uint32_t total = hlen + (uint32_t)p->payload_len;
        if (hlen < TCP_HEADER_LEN || total > UINT16_MAX ||
                !Atom3PacketRange(p, tcph, total))
            return 0;
        if (PacketIsIPv4(p)) {'''
assert s.count(old)==1
s=s.replace(old,new)
for typ,name,fn in [('IPV4Hdr','ip4h','PacketGetIPv4'),('IPV6Hdr','ip6h','PacketGetIPv6')]:
    old=f'            const {typ} *{name} = {fn}(p);\n            p->l4.csum = TCP'
    new=f'            const {typ} *{name} = {fn}(p);\n            if (!Atom3PacketRange(p, {name}, sizeof(*{name})))\n                return 0;\n            p->l4.csum = TCP'
    assert s.count(old)==1
    s=s.replace(old,new)
a=s.index(anchor); b=s.index('\n}',a)
part=s[a:b]
old='(p->payload_len + TCP_GET_RAW_HLEN(tcph)), tcph->th_sum'
assert part.count(old)==2
s=s[:a]+part.replace(old,'(uint16_t)total, tcph->th_sum')+s[b:]
p.write_text(s)
print('Atom3 checksum guard applied')
PYATOM3
diff -u --label a/src/stream-tcp.c --label b/src/stream-tcp.c /build/stream-tcp.original.c src/stream-tcp.c >/build/atom3-tcp.patch || test "$?" -eq 1
test "$(dpkg-parsechangelog -SVersion)" = "$V"
{ printf 'suricata (%s+atom3) trixie-backports; urgency=medium\n\n  * Local Atom TCP checksum bounds guard, stable ABI, without DPDK.\n\n -- Local Builder <builder@localhost>  %s\n\n' "$V" "$(date -R)"; cat debian/changelog; } >debian/changelog.atom
mv debian/changelog.atom debian/changelog
apt-get -y --no-install-recommends --no-remove build-dep ./
dpkg-query -W libhwloc15 libhwloc-dev
HWLOC=$(dpkg-query -W -f='${Version}' libhwloc15)
dpkg --compare-versions "$HWLOC" lt 2.13.0
dpkg-checkbuilddeps
chown -R builder:builder /build
runuser -u builder -- env DEB_BUILD_OPTIONS=parallel=2 CARGO_BUILD_JOBS=2 DEB_CFLAGS_MAINT_APPEND='-march=x86-64 -mtune=atom' DEB_CXXFLAGS_MAINT_APPEND='-march=x86-64 -mtune=atom' RUSTFLAGS='-C target-cpu=x86-64' dpkg-buildpackage -b -us -uc -j2 2>&1 | tee /build/build.log
cd /build
mkdir -p "$GITHUB_WORKSPACE/output" /tmp/suri-extract /tmp/suri-test
OUT="$GITHUB_WORKSPACE/output"
DEB=$(find . -maxdepth 1 -name 'suricata_*_amd64.deb' -print -quit)
test -n "$DEB"
test "$(dpkg-deb -f "$DEB" Package)" = suricata
test "$(dpkg-deb -f "$DEB" Version)" = "$V+atom3"
if dpkg-deb -f "$DEB" Depends | grep -Ei 'librte-|dpdk'; then exit 1; fi
cp "$DEB" "$OUT/suricata-atom-amd64.deb"
cp /build/atom3-tcp.patch "$OUT/"
DBG=$(find /build -maxdepth 1 -name 'suricata-dbgsym_*.deb' -print -quit)
test -n "$DBG"
cp "$DBG" "$OUT/suricata-atom-dbgsym-amd64.deb"
dpkg-deb -x "$DEB" /tmp/suri-extract
BIN=/tmp/suri-extract/usr/bin/suricata
readelf -d "$BIN" >"$OUT/elf-dynamic.txt"
! grep -Ei 'librte_|libdpdk' "$OUT/elf-dynamic.txt"
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
apt-get -y --no-remove --no-install-recommends install "$(realpath "$DEB")"
qemu-x86_64 -cpu core2duo "$BIN" --build-info | tee "$OUT/build-info-qemu.txt"
grep -Ei '(^Features:.*\bNFQ\b|NFQ support:[[:space:]]+yes)' "$OUT/build-info-qemu.txt"
grep -Ei 'AF_PACKET support:[[:space:]]+yes' "$OUT/build-info-qemu.txt"
grep -Ei 'Hyperscan support:[[:space:]]+yes' "$OUT/build-info-qemu.txt"
qemu-x86_64 -cpu core2duo "$BIN" --list-unittests > "$OUT/unit-list.txt"
grep -Ei 'TCP.*Checksum' "$OUT/unit-list.txt"
timeout 300 qemu-x86_64 -cpu core2duo "$BIN" -u -U='(?i)tcp.*checksum' --fatal-unittests 2>&1 | tee "$OUT/checksum-tests.txt"
cat >/tmp/suri-test/test.rules <<'RULE'
alert udp any any -> any any (msg:"ATOM_TEST"; content:"ATOM_TEST"; sid:9000001; rev:1;)
alert tcp any any -> any any (msg:"ATOM_TCP4"; flow:established,to_server; content:"ATOM_TCP4"; sid:9000002; rev:1;)
alert tcp any any -> any any (msg:"ATOM_TCP6"; flow:established,to_server; content:"ATOM_TCP6"; sid:9000003; rev:1;)
RULE
python3 - <<'PY'
import struct, socket
from pathlib import Path
def checksum(data):
    if len(data)%2: data+=b'\0'
    v=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while v>>16: v=(v&65535)+(v>>16)
    return (~v)&65535
def ipv4(src,dst,proto,data):
    head=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(data),1,0,64,proto,0,src,dst)
    return head[:10]+struct.pack('!H',checksum(head))+head[12:]+data
def eth(data,v6=False):
    return bytes.fromhex('020000000002020000000001')+(b'\x86\xdd' if v6 else b'\x08\x00')+data
frames=[]
src=socket.inet_aton('192.0.2.1'); dst=socket.inet_aton('192.0.2.2')
payload=b'ATOM_TEST'
udp=struct.pack('!HHHH',12345,54321,8+len(payload),0)+payload
frames.append(eth(ipv4(src,dst,17,udp)))
for v6 in (False,True):
    a=socket.inet_pton(socket.AF_INET6,'2001:db8::1') if v6 else src
    b=socket.inet_pton(socket.AF_INET6,'2001:db8::2') if v6 else dst
    data=b'ATOM_TCP6' if v6 else b'ATOM_TCP4'
    def tcp(reverse,seq,ack,flags,body=b''):
        ss,dd=(b,a) if reverse else (a,b)
        sp,dp=(8080,40000) if reverse else (40000,8080)
        t=struct.pack('!HHIIBBHHH',sp,dp,seq,ack,0x50,flags,65535,0,0)+body
        pseudo=(ss+dd+struct.pack('!I3xB',len(t),6)) if v6 else (ss+dd+struct.pack('!BBH',0,6,len(t)))
        t=t[:16]+struct.pack('!H',checksum(pseudo+t))+t[18:]
        ip=(struct.pack('!IHBB16s16s',0x60000000,len(t),6,64,ss,dd)+t) if v6 else ipv4(ss,dd,6,t)
        frames.append(eth(ip,v6))
    tcp(False,100,0,2)
    tcp(True,200,101,18)
    tcp(False,101,201,16)
    tcp(False,101,201,24,data)
    tcp(True,201,101+len(data),16)
    tcp(False,101+len(data),201,17)
    tcp(True,201,102+len(data),17)
    tcp(False,102+len(data),202,16)
header=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
Path('/tmp/suri-test/test.pcap').write_bytes(header+b''.join(struct.pack('<IIII',i+1,0,len(f),len(f))+f for i,f in enumerate(frames)))
PY
CFG=/etc/suricata/suricata.yaml
test -f "$CFG"
qemu-x86_64 -cpu core2duo "$BIN" -T --init-errors-fatal -c "$CFG" -S /tmp/suri-test/test.rules -l /tmp/suri-test --set detect.profile=low --set mpm-algo=auto --set spm-algo=auto 2>&1 | tee "$OUT/config-test.txt"
timeout 300 qemu-x86_64 -cpu core2duo "$BIN" -r /tmp/suri-test/test.pcap -k all -c "$CFG" -S /tmp/suri-test/test.rules -l /tmp/suri-test --runmode single --set stream.checksum-validation=yes --set detect.profile=low --set mpm-algo=auto --set spm-algo=auto 2>&1 | tee "$OUT/pcap-test.txt"
for sid in 9000001 9000002 9000003; do grep -Eq "\"signature_id\"[[:space:]]*:[[:space:]]*$sid" /tmp/suri-test/eve.json; done
cp /tmp/suri-test/eve.json "$OUT/test-eve.json"
cp /build/build.log "$OUT/"
dpkg-deb -I "$DEB" >"$OUT/package-info.txt"
cd "$OUT"
sha256sum suricata-atom-amd64.deb suricata-atom-dbgsym-amd64.deb atom3-tcp.patch > SHA256SUMS
