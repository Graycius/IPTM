#!/usr/bin/env python3
import hashlib, json, pathlib, zipfile
root=pathlib.Path(__file__).resolve().parents[1]
sha=lambda b:hashlib.sha256(b).hexdigest()
release=root/'releases'
for line in (release/'IPTM_7.0.0_RC37_SHA256.txt').read_text().splitlines():
    expected,name=line.split('  ',1)
    assert sha((release/name).read_bytes())==expected,name
with zipfile.ZipFile(release/'IPTM_7.0.0_RC37_UPDATE_DA_RC36.zip') as z:
    assert z.testzip() is None
    m=json.loads(z.read('native-manifest.json'))
    assert m['version']=='6.99.37'
    assert set(z.namelist())==set(m['sha256'])|{'native-manifest.json'}
    for name,digest in m['sha256'].items():
        assert sha(z.read(name))==digest==sha((root/name).read_bytes()),name
    assert z.read('native-manifest.json')==(root/'native-manifest.json').read_bytes()
assert (root/'installer/setup/native.zip').read_bytes()==(release/'IPTM_7.0.0_RC37_UPDATE_DA_RC36.zip').read_bytes()
print('RC37 distribution integrity verified')
