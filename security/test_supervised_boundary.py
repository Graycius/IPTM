#!/usr/bin/env python3
"""Offline regression for Genietto's supervised firewall boundary and installer modes.
No live services, network, root filesystem writes or installed gateway access.
"""
import ast,importlib.util,os,pathlib,re,stat,tempfile,unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
# This list is deliberately explicit: adding a new advisor entry point requires
# reviewing this test and the administrator-supervision contract.
WEB=set('start resume stop clear native-memory configure infer test key-save key-remove local-start local-stop local-install-bundled local-remove-model infer-stop config-backup config-restore simulate download-start download-stop download-custom local-prepare custom-key upload-begin upload-chunk upload-finish upload-cancel'.split())
HELPER=WEB|{'status','boot-resume','mailguard-diagnose','key'}
class Boundaries(unittest.TestCase):
    def test_advisor_web_and_privileged_dispatch(self):
        php=(ROOT/'actions/diagnostics.php').read_text()
        match=re.search(r"in_array\(\$op,\[(.*?)\],true\)\)throw new InvalidArgumentException\('Operazione non valida\.'\)",php)
        self.assertIsNotNone(match)
        self.assertEqual(set(re.findall(r"'([^']+)'",match.group(1))),WEB)
        helper=(ROOT/'runtime/iptm-helper').read_text().split('\n  advisor)\n',1)[1].split('\n  operator-insights)',1)[0]
        match=re.search(r'\^\(([^)]+)\)\$',helper)
        self.assertIsNotNone(match)
        self.assertEqual(set(match.group(1).split('|')),HELPER)
        self.assertIn('if [[ "$2" == mailguard-diagnose && "${SUDO_UID:-0}" != 0 ]]; then exit 77; fi',helper)
    def test_core_purity_boundary(self):
        tree=ast.parse((ROOT/'genietto/core.py').read_text())
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                self.assertTrue(all(x.name in {'math','re'} for x in node.names))
            if isinstance(node,ast.ImportFrom):
                self.fail('Unexpected shared core import')
            if isinstance(node,ast.Name):
                self.assertNotIn(node.id,{'open','exec','eval','compile','__import__','getattr','setattr','globals','locals','breakpoint'})
    def test_mailguard_setup_permissions(self):
        # Only the current setup sources are kept; older setup trees live in
        # Git history and are reconstructed from mailguard/sources when needed.
        p=ROOT/'mailguard/setup/setup_clean.py'
        self.assertTrue(p.is_file())
        spec=importlib.util.spec_from_file_location('setup_under_test',p)
        module=importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except ModuleNotFoundError as exc:
            self.skipTest('setup_clean non importabile su questa piattaforma: '+str(exc))
        # Test exact creation modes on scratch data and verify no overwrite or
        # symlink following. Chown is mocked for non-root CI; modes are real.
        with tempfile.TemporaryDirectory() as td,patch.object(os,'fchown'),patch.object(os,'chown'):
            root=pathlib.Path(td)
            for mode in (0o600,0o640,0o644,0o755):
                file=root/str(mode)
                module.put(file,b'fixture',mode)
                self.assertEqual(stat.S_IMODE(file.stat().st_mode),mode)
                with self.assertRaises(FileExistsError):module.put(file,b'changed',mode)
                self.assertEqual(file.read_bytes(),b'fixture')
            d=root/'private';module.mkdir(d,0o700)
            self.assertEqual(stat.S_IMODE(d.stat().st_mode),0o700)
            link=root/'link';link.symlink_to(root/'384')
            with self.assertRaises(OSError):module.put(link,b'changed',0o600)
        # Check explicit permissions at the sensitive-file call sites, not
        # merely the default mode of put().
        tree=ast.parse(p.read_text())
        actual={}
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='put' and len(node.args)>=3:
                dest=node.args[0]
                if isinstance(dest,ast.BinOp) and isinstance(dest.op,ast.Div) and isinstance(dest.left,ast.Name) and dest.left.id=='CFG' and isinstance(dest.right,ast.Constant) and isinstance(node.args[2],ast.Constant):
                    actual[dest.right.value]=node.args[2].value
        for name,mode in {'admin.json':0o640,'credentials.key':0o640,'rspamd-password':0o640,'access.txt':0o600,'web.json':0o640}.items():
            self.assertEqual(actual.get(name),mode,name)
if __name__=='__main__':unittest.main(verbosity=2)
