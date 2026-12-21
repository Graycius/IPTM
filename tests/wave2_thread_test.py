"""Offline review: run the delivered panel and script with synthetic excerpts."""
import ast
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

MODULES = Path(__file__).resolve().parents[1] / 'mailguard/4.4.19/src/mailguard_modules316'


def fixture():
    module = runpy.run_path(str(MODULES / 'u20_diagnostics.py'))
    row = dict(known=True, restricted=False, enabled=True, compatible=True,
               blocked=False, conflicts=0, ham=10, spam=10, label='private-label')

    def panel(**overrides):
        data = dict(row, **overrides)
        advice = module['mailguard_advice'](data, module['advisory_steps'])
        return module['thread_review_panel'](data, advice)

    if panel(restricted=True) or panel(known=False):
        raise AssertionError('Unavailable mailbox')
    panels = panel() + panel(conflicts=1)
    if 'private-label' in panels or 'learning.conflicts' not in panels:
        raise AssertionError('Unexpected review attributes')
    tree = ast.parse((MODULES / 'u19_training.py').read_bytes())
    bind = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'bind')
    script = ''
    for node in bind.body:
        if isinstance(node, (ast.Assign, ast.AugAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if ast.unparse(target) == '_mg_context316.TRAINING_SCRIPT430':
                script += ast.literal_eval(node.value)
    return ('<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" '
            'content="connect-src \'none\'; form-action \'none\'"><main>' + panels +
            '</main><output id="result"></output><script>' + script + '</script>' + r'''
    <script>
    const [a,b]=document.querySelectorAll('details');
    let audit;
    URL.createObjectURL=blob=>{audit=blob;return 'blob:fixture';};
    HTMLAnchorElement.prototype.click=()=>{};
    function expect(ok,what){if(!ok)throw new Error(what);}
    function run(p,s,verified=false){
      const field=p.querySelector('textarea');
      field.value=s;field.dispatchEvent(new Event('input'));
      if(verified)p.querySelector('input').click();
      p.querySelector('[data-analyze]').click();
      return p.querySelector('[role=status]').textContent;
    }
    expect(!a.hidden&&!b.hidden,'initialized');
    const sample='Fattura private-marker\nNuovo IBAN urgente\nLogin con link';
    const result=run(a,sample);
    expect(result.includes('BEC')&&result.includes('phishing')&&result.includes('M3:')&&
           result.includes('quarantena')&&!result.includes('private-marker'),'triage');
    a.querySelector('[data-audit]').click();
    expect(run(b,sample).includes('learning.conflicts')&&!b.textContent.includes('quarantena'),'conflicts');
    expect(a.querySelector('[role=status]').textContent===result,'mailbox isolation');
    expect(run(a,sample,true).includes('in conflitto'),'independent check');
    expect(run(a,'Riunione',true).includes('eccezione'),'limited exception');
    expect(run(a,'Riunione').includes('Mantieni')&&!a.querySelector('input').checked,'stale confirmation');
    expect(run(a,'???',true).includes('informazioni parziali'),'unknown');
    expect(run(a,'M\n'.repeat(21)).includes('20')&&a.querySelector('[data-audit]').hidden,'limit');
    a.querySelector('[data-clear]').click();
    expect(!a.querySelector('textarea').value&&b.querySelector('textarea').value,'manual clear');
    window.dispatchEvent(new Event('pagehide'));
    expect(!b.querySelector('textarea').value&&b.querySelector('[data-audit]').hidden,'page exit');
    audit.text().then(raw=>{
      const record=JSON.parse(raw);
      expect(!raw.includes('private-marker')&&!raw.includes('Fattura')&&record.advisory_only&&
             record.proposal==='review_quarantine'&&record.messages.length===3,'export');
      document.getElementById('result').textContent='MailGuard review OK';
    });
    </script>''')


if __name__ == '__main__':
    html = fixture()
    browser = next((shutil.which(cmd) for cmd in ('google-chrome', 'chromium',
                    r'C:\Program Files\Google\Chrome\Application\chrome.exe') if shutil.which(cmd)), None)
    if not browser:
        print('SKIP: Chrome/Chromium non disponibile')
    else:
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / 'review.html'
            page.write_text(html, encoding='utf-8')
            result = subprocess.run([browser, '--headless', '--disable-background-networking',
                                     '--user-data-dir=' + str(Path(tmp) / 'profile'), '--dump-dom',
                                     '--virtual-time-budget=1500', page.as_uri()],
                                    capture_output=True, timeout=35, check=True)
            if b'<output id="result">MailGuard review OK</output>' not in result.stdout:
                raise RuntimeError('Verifica thread fallita: ' + result.stderr[-900:].decode(errors='replace'))
            print('MailGuard review OK')
