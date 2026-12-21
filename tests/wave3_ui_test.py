"""Exercise the shipped JavaScript offline in a minimal console, without credentials."""
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def fixture():
    assets = ROOT / 'assets'
    scripts = ''.join('<script>' + (assets / name).read_text(encoding='utf-8') + '</script>'
                      for name in ('forms.js', 'interface.js', 'console.js'))
    return '''<!doctype html><meta charset="utf-8"><title>IPTM · Verifica UI</title>
    <button id="iptm-open-search">Cerca</button>
    <nav id="primary-menu"><a class="iptm-nav-link" href="?p=status">Stato</a>
    <a class="iptm-nav-link" href="?p=advisor">Analisi</a></nav>
    <form class="iptm-logout"><button class="iptm-logout-button">Esci</button></form>
    <dialog id="iptm-command"><input id="iptm-command-input"><div id="iptm-command-results"></div></dialog>
    <div class="card"><button data-iptm-bulk="apps-on">Seleziona</button>
    <input type="checkbox" class="acb"><input type="checkbox" class="acb" disabled></div>
    <input id="sample" required aria-describedby="hint"><span id="hint">Obbligatorio</span>
    <output id="result">In corso</output>''' + scripts + '''
    <script>
    const dialog=document.querySelector('dialog'), search=dialog.querySelector('input');
    function expect(ok,what){if(!ok)throw new Error(what);}
    function key(target,key,ctrlKey=false){
      target.dispatchEvent(new KeyboardEvent('keydown',{key,ctrlKey,bubbles:true,cancelable:true}));
    }
    for(let i=0;i<2;i++){
      key(document.body,'k',true);
      expect(dialog.open&&document.activeElement===search&&!document.querySelector('#iptm-command-palette'),'open');
      key(search,'ArrowDown');
      expect(search.getAttribute('aria-activedescendant')==='iptm-command-option-1','navigation');
      search.value='advisor';search.dispatchEvent(new Event('input'));
      expect(dialog.querySelector('a').getAttribute('href')==='?p=advisor','route');
      key(search,'Escape');expect(!dialog.open,'close');
    }
    const bulk=document.querySelector('[data-iptm-bulk]'),boxes=document.querySelectorAll('.acb');
    bulk.click();expect(boxes[0].checked&&!boxes[1].checked,'bulk');
    bulk.nextElementSibling.click();expect(!boxes[0].checked,'undo');
    const field=document.querySelector('#sample');
    field.checkValidity();expect(document.querySelector('.iptm-inline-error'),'invalid');
    field.value='ok';field.dispatchEvent(new Event('input',{bubbles:true}));
    expect(!document.querySelector('.iptm-inline-error')&&field.getAttribute('aria-describedby')==='hint','valid');
    document.querySelector('#result').textContent='IPTM UI OK';
    </script>'''


if __name__ == '__main__':
    browser = next((shutil.which(cmd) for cmd in ('google-chrome', 'chromium') if shutil.which(cmd)), None)
    if not browser:
        print('SKIP: Chrome/Chromium non disponibile')
    else:
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / 'ui.html'
            page.write_text(fixture(), encoding='utf-8')
            result = subprocess.run([browser, '--headless', '--disable-background-networking',
                                     '--user-data-dir=' + str(Path(tmp) / 'profile'), '--dump-dom', page.as_uri()],
                                    capture_output=True, timeout=35, check=True)
            if b'<output id="result">IPTM UI OK</output>' not in result.stdout:
                raise RuntimeError('Verifica UI fallita: ' + result.stderr[-900:].decode(errors='replace'))
            print('IPTM UI OK')
