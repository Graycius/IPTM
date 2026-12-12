#!/usr/bin/env python3
"""Eee PC 1001PX 2.5: exact-ROM language/descriptor map, passive Debian preflight."""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path
import workbench23 as wb


def u16(b, off):
    return struct.unpack_from('<H', b, off)[0]


def u32(b, off):
    return struct.unpack_from('<I', b, off)[0]


def strings(b):
    if len(b) < 26 or b[:4] != b'GNAL':
        raise ValueError('Tabella lingua non riconosciuta')
    base = u32(b, 8)
    if base != 24:
        raise ValueError('Offset tabella diverso dal riferimento 1201')
    size = u16(b, base)
    if not size or size % 2 or base + size >= len(b):
        raise ValueError('Dimensione tabella non valida')
    result = {}
    for i in range(size // 2):
        rel = u16(b, base + i * 2)
        off = base + rel
        if rel < size or off >= len(b):
            raise ValueError('Puntatore fuori tabella')
        end = b.find(b'\0', off)
        if end < 0:
            raise ValueError('Stringa senza terminatore')
        result[i] = {'offset': off, 'text': b[off:end].decode('cp437')}
    return result


def matches(b, needle):
    return [m.start() for m in re.finditer(re.escape(needle), b)]


def report(rom):
    b = wb.readrom(rom)
    if hashlib.sha256(b).hexdigest() != wb.EXPECTED:
        raise ValueError('Analisi descrittori solo per hash ROM 1201 di riferimento')
    mods = list(wb.modules(b))
    if len(mods) != 17:
        raise ValueError('Catena moduli non corrispondente')
    slab = next(out for m, raw, out in mods if m['file'] == '1b_157a8')
    lang = next(out for m, raw, out in mods if m['file'] == '21_5affc')
    table = strings(lang)
    if len(table) != 1357:
        raise ValueError('Conteggio stringhe diverso')
    ids = [i for i, t in table.items() if t['text'] == 'Restore on AC Power Loss']
    if ids != [0x383, 0x3d4]:
        raise ValueError('ID stringhe diversi')
    # Exact evidence: only this record shape is interpreted; field semantics unknown.
    pattern = bytes.fromhex('01 d4 03 36 24 01 02 03 84 03 85 03 86 03')
    refs = matches(slab, pattern)
    if refs != [0x34358]:
        raise ValueError('Record assente, ambiguo o spostato')
    choices = [0x384, 0x385, 0x386]
    if [table[i]['text'] for i in choices] != ['Power Off', 'Power On', 'Last State']:
        raise ValueError('Opzioni non corrispondenti')
    hits = []
    for i, t in table.items():
        if re.search(r'advanced|chipset|power loss|power management|wake.?on.?lan|wakeup|overclock|fan control|cpu configuration|memory frequency', t['text'], re.I):
            hits.append({'id': i, **t, 'slab_raw_matches': matches(slab, struct.pack('<H', i))})
    return {'version': '2.5', 'rom_sha256': wb.EXPECTED, 'modules': len(mods),
            'string_count': len(table), 'strings': table, 'settings_candidates': hits,
            'power_loss_record': {'module': '1b_157a8', 'offset': refs[0],
                'raw_hex': pattern.hex(), 'string_ids': ids, 'field_unknown': 0x2436,
                'choices': [{'id': i, **table[i]} for i in choices]},
            'limitations': ['Raw ID hits can be accidental', 'Field 0x2436 is not a validated CMOS address',
                'AMI checksum and menu reachability not established', 'No modified ROM or internal flash approved']}


def readtext(p):
    try:
        return Path(p).read_text(errors='replace').strip()
    except OSError:
        return None


def preflight():
    base = Path('/sys/class/dmi/id')
    dmi = {k: readtext(base / k) for k in ('sys_vendor', 'product_name', 'board_name', 'board_version', 'bios_vendor', 'bios_version')}
    cmd = (readtext('/proc/cmdline') or '').split()
    pci = Path('/sys/bus/pci/devices/0000:00:1f.0')
    drv = pci / 'driver'
    result = {'dmi': dmi, 'kernel': os.uname().release, 'arch': os.uname().machine,
              'iomem_relaxed': 'iomem=relaxed' in cmd, 'lockdown': readtext('/sys/kernel/security/lockdown'),
              'lpc_vendor': readtext(pci / 'vendor'), 'lpc_device': readtext(pci / 'device'),
              'lpc_driver': drv.resolve().name if drv.is_symlink() else None,
              'spi_devices': sorted(p.name for p in Path('/sys/bus/spi/devices').glob('*')),
              'mtd_devices': sorted(p.name for p in Path('/sys/class/mtd').glob('mtd*')),
              'flashrom_installed': shutil.which('flashrom'), 'fwupd_installed': shutil.which('fwupdmgr'),
              'internal_flash_allowed': False,
              'reason': 'No verified 1001PX EC-aware backend; previous flashrom probe failed. No hardware commands executed.'}
    result['matches_1001px_nm10'] = bool(dmi['product_name'] == '1001PX' and dmi['board_name'] == '1001PX' and result['lpc_vendor'] == '0x8086' and result['lpc_device'] == '0x27bc')
    return result


def selftest(rom):
    wb.selftest()
    r = report(rom)
    assert r['power_loss_record']['offset'] == 0x34358
    assert r['strings'][0x383]['offset'] == 0x59c6
    assert r['strings'][0x3d4]['offset'] == 0x59c6
    assert len(r['strings']) == 1357
    b = wb.readrom(rom)
    lang = next(o for m, p, o in wb.modules(b) if m['id'] == '0x21')
    for invalid in (lang[:24], b'BAD!' + lang[4:], lang[:24] + b'\x01\x00' + lang[26:]):
        try:
            strings(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError('Tabella non valida accettata')
    print('SELFTEST 2.5 OK: ROM 1201, 1357 stringhe, record Power Loss e rifiuto tabelle errate. Nessun accesso hardware.')


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(dest='cmd', required=True)
    s.add_parser('preflight')
    a = s.add_parser('map'); a.add_argument('rom'); a.add_argument('--out')
    a = s.add_parser('self-test'); a.add_argument('rom')
    a = p.parse_args()
    if a.cmd == 'self-test':
        selftest(a.rom)
    elif a.cmd == 'preflight':
        print(json.dumps(preflight(), indent=2, ensure_ascii=False))
    else:
        r = report(a.rom)
        if a.out:
            with Path(a.out).open('x', encoding='utf-8') as f:
                json.dump(r, f, indent=2, ensure_ascii=False); f.write('\n')
        print(json.dumps({k:v for k,v in r.items() if k not in ('strings','settings_candidates')}, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, StopIteration, struct.error) as e:
        print('STOP:', e, file=sys.stderr); sys.exit(1)
