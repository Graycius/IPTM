(function(){
'use strict';
function one(node,key){if(!node||node.dataset[key]==='1')return false;node.dataset[key]='1';return true;}
let tableSequence=0;
function searchableReadOnlyTable(table){
 // Do not hide editable rows: a filtered-out checkbox could otherwise be
 // accidentally submitted. Search only large read-only data sets.
 const rows=[...table.querySelectorAll(':scope > tbody > tr')].filter(row=>row.querySelector('td')&&!row.hidden&&!row.hasAttribute('aria-hidden'));
 if(rows.length<16||table.querySelector('input,select,textarea,button,[contenteditable],a[href],form,[role=button]'))return;
 if(table.dataset.iptmSearch==='1')return;
 const wrapper=table.closest('.iptm-table-scroll,.iptm-rule-table-scroll,[data-iptm-layout="scroll"]');
 if(!wrapper)return;
 table.dataset.iptmSearch='1';
 const tools=document.createElement('div');tools.className='iptm-table-tools';tools.setAttribute('role','search');
 const label=document.createElement('label'),input=document.createElement('input'),out=document.createElement('output');
 const heading=table.caption?.textContent?.trim()||table.getAttribute('aria-label')||table.closest('.card')?.querySelector('h2,h3')?.textContent?.trim()||'Tabella';
 let id;do{id='iptm-table-filter-'+(++tableSequence);}while(document.getElementById(id));
 label.htmlFor=id;label.textContent='Filtra '+heading;
 input.id=id;input.type='search';input.placeholder='Cerca nelle righe';input.setAttribute('aria-label','Filtra '+heading);
 out.setAttribute('aria-live','polite');
 const clear=document.createElement('button');clear.type='button';clear.textContent='Azzera filtro';clear.addEventListener('click',()=>{input.value='';update();input.focus();});
 const normalize=text=>String(text||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLocaleLowerCase('it');
 const update=()=>{let n=0;const query=normalize(input.value.trim());rows.forEach(row=>{const visible=!query||normalize(row.textContent).includes(query);if(row.hidden===visible)row.hidden=!visible;if(visible)n++;});out.textContent=n===0?'Nessun risultato · '+rows.length+' righe':n+' / '+rows.length+' righe';};
 input.addEventListener('input',update);
 tools.append(label,input,clear,out);wrapper.before(tools);update();
}
function tables(scope){
 fieldGrids(scope);
 const page=document.getElementById('iptm-page-body');if(!page)return;
 for(const t of scope.querySelectorAll('table:not([data-iptm-enhanced])')){
  if(!page.contains(t)||t.parentElement?.closest('table'))continue;
  t.dataset.iptmEnhanced='1';
  if([...t.rows].slice(0,8).some(row=>row.cells.length>=4))t.classList.add('iptm-wide-data');
  let w=t.closest('.iptm-table-scroll,.iptm-rule-table-scroll,[data-iptm-layout="scroll"]');
  if(!w){w=document.createElement('div');w.className='iptm-table-scroll';t.before(w);w.append(t);}
  else if(w.matches('[data-iptm-layout="scroll"]'))w.classList.add('iptm-table-scroll');
  if(!w.hasAttribute('tabindex'))w.tabIndex=0;
  if(!w.hasAttribute('role'))w.setAttribute('role','region');
  if(!w.hasAttribute('aria-label')&&!w.hasAttribute('aria-labelledby'))w.setAttribute('aria-label',(t.caption?.textContent||t.getAttribute('aria-label')||t.closest('.card')?.querySelector('h2,h3')?.textContent||'Tabella dati').trim());
  searchableReadOnlyTable(t);
 }
}
// A field grid shares label, control and help baselines. Only opt in
// when all direct visible children follow the known field markup.
function fieldGrids(scope){
 for(const row of scope.querySelectorAll('.row')){
  if(!row.closest('#iptm-page-body'))continue;
  const fields=[...row.children].filter(e=>!e.matches('input[type=hidden], [hidden], script, template'));
  const eligible=fields.length>1&&fields.every(e=>e.matches('label.fl,div.fl')&&e.firstElementChild?.matches('span')&&e.children.length>=2&&e.children.length<=3&&e.children[1].matches('input:not([type=hidden]),select,textarea,button,.ops')&&(e.children.length===2||e.children[2].matches('small')));
  row.classList.toggle('iptm60-field-grid',eligible);
 }
}
function policy(){
 const root=document.querySelector('.fw-policy-sections'),input=document.getElementById('fw-policy-search');if(!root||!input||!one(root,'iptmPolicyReady'))return;
const groups=[...root.querySelectorAll(".fw-acc")];function apply(){const q=input.value.trim().toLocaleLowerCase("it");groups.forEach(g=>{const rows=[...g.querySelectorAll(".dd")];let visible=0;rows.forEach(r=>{const match=!q||r.textContent.toLocaleLowerCase("it").includes(q);r.hidden=!match;if(match)visible++;});g.hidden=!!q&&!visible;if(q&&visible)g.open=true;});}input.addEventListener("input",apply);document.getElementById("fw-policy-open")?.addEventListener("click",()=>groups.forEach(g=>{if(!g.hidden)g.open=true;}));document.getElementById("fw-policy-close")?.addEventListener("click",()=>groups.forEach(g=>g.open=false));
}
function pihole(){
 const f=document.getElementById('plImport');if(!f||!one(f,'iptmPiholeReady'))return;

const read=document.getElementById('plRead');
if(!read||!read.elements.pihole_api_url||!read.elements.pihole_api_password)return;
const checks=[...f.querySelectorAll('input[name="adlists[]"]')],cnt=document.getElementById('plCount'),search=document.getElementById('plFilter');
const rethinkChecks=[...f.querySelectorAll('input[name="rethink_ids[]"]')],rethinkCount=document.getElementById('plRethinkCount');
const rethinkFilter=document.getElementById('plRethinkFilter'),rethinkStateFilter=document.getElementById('plRethinkStateFilter');
function showRethink(){if(rethinkCount)rethinkCount.textContent=rethinkChecks.filter(x=>x.checked).length+' selezionate · '+rethinkChecks.length+' nel catalogo';}
rethinkChecks.forEach(x=>x.addEventListener('change',showRethink));
document.getElementById('plRethinkAll')?.addEventListener('click',()=>{rethinkChecks.forEach(x=>x.checked=true);showRethink();});
document.getElementById('plRethinkClear')?.addEventListener('click',()=>{rethinkChecks.forEach(x=>x.checked=false);showRethink();});
function filterRethink(){const q=rethinkFilter?.value.trim().toLocaleLowerCase('it')||'';
 const mode=rethinkStateFilter?.value||'all';
 f.querySelectorAll('.plRethinkItem').forEach(el=>{const s=el.dataset.state||'unknown';
  const match=mode==='all'||(mode==='present'&&['active','disabled','present'].includes(s))||mode===s;
  el.hidden=!match||!!q&&!el.textContent.toLocaleLowerCase('it').includes(q);
 });}
rethinkFilter?.addEventListener('input',filterRethink);
rethinkStateFilter?.addEventListener('change',filterRethink);
showRethink();
function show(){const n=checks.filter(x=>x.checked).length;cnt.textContent=n+' adlist selezionate'+(n>10?' · staging disabilitato, Gravity rinviato':'');}
checks.forEach(x=>x.addEventListener('change',show));
document.getElementById('plAll').addEventListener('click',()=>{checks.forEach(x=>x.checked=true);show();});
document.getElementById('plClear').addEventListener('click',()=>{checks.forEach(x=>x.checked=false);show();});
const regexChecks=[...f.querySelectorAll('input[name="regex_presets[]"]')],rxCount=document.getElementById('plRxCount');
function showRx(){rxCount.textContent=regexChecks.filter(x=>x.checked).length+' regex selezionate';}
regexChecks.forEach(x=>x.addEventListener('change',showRx));
document.getElementById('plRxAll').addEventListener('click',()=>{regexChecks.forEach(x=>x.checked=true);showRx();});
document.getElementById('plRxClear').addEventListener('click',()=>{regexChecks.forEach(x=>x.checked=false);showRx();});
showRx();show();
const stateFilter=document.getElementById('plStateFilter');
function applyViewFilter(){
 const q=search.value.toLowerCase(),mode=stateFilter?.value||'all';
 f.querySelectorAll('.plItem,.plRegexItem').forEach(el=>{
  const s=el.dataset.state||'unknown';
  const match=(mode==='all'||(mode==='present'&&['active','disabled','present'].includes(s))||mode===s) &&
    (el.classList.contains('plRegexItem')||el.textContent.toLowerCase().includes(q));
  el.style.display=match?'':'none';
 });
}
search.addEventListener('input',applyViewFilter);
stateFilter?.addEventListener('change',applyViewFilter);
const stateLabel={active:'Già presente · attiva',disabled:'Già presente · disattivata',present:'Già presente · stato sconosciuto',new:'Da aggiungere',unknown:'Non verificato'};
function updateStatus(entries,groups){
 const totals={active:0,disabled:0,present:0,new:0};
 for(const [selector,group] of [['.plItem','adlists'],['.plRegexItem','regex'],['.plRethinkItem','rethink']]){
  f.querySelectorAll(selector).forEach(el=>{
   const id=el.querySelector('input[type="checkbox"]')?.value;
   const groupData=entries && Object.hasOwn(entries,group)?entries[group]:null;
   const raw=groupData && Object.hasOwn(groupData,id)?groupData[id]:null;
   const state=groups && ['active','disabled','present','new'].includes(raw)?raw:'unknown';
   el.dataset.state=state;
   const badge=el.querySelector('.plStatus');if(badge){badge.dataset.state=state;badge.textContent=stateLabel[state];}
   if(state!=='unknown')totals[state]++;
  });
 }
 applyViewFilter();filterRethink();
 return totals;
}
const cachedNode=document.getElementById('plReadStatus');
let previewRevision=0,previewRequest=null;
let verified=false;
if(cachedNode?.dataset.iptmSavedStatus && cachedNode.dataset.iptmStatusUrl===read?.elements.pihole_api_url.value){
 try{updateStatus(JSON.parse(cachedNode.dataset.iptmSavedStatus),true);verified=true;}catch(_e){}
}
if(!verified)updateStatus(null,false);
function invalidatePreview(){
 previewRevision++;previewRequest?.abort();updateStatus(null,false);
 if(cachedNode)cachedNode.textContent='Parametri modificati: verifica nuovamente le liste.';
}
read.elements.pihole_api_url.addEventListener('input',invalidatePreview);
read.elements.pihole_api_password.addEventListener('input',invalidatePreview);
window.addEventListener('pagehide',()=>{previewRevision++;previewRequest?.abort();});
f.addEventListener('submit',e=>{
 const err=document.getElementById('plImportError');
 if(err){err.hidden=true;err.textContent='';}
});
const status=document.getElementById('plReadStatus');
document.getElementById('plLoad')?.addEventListener('click',async()=>{
 if(document.body.dataset.iptmRole!=='admin'||previewRequest)return;
 const revision=++previewRevision,request=new AbortController();previewRequest=request;
 const timeout=setTimeout(()=>request.abort(),60000);
 updateStatus(null,false);status.textContent='Verifica in corso…';const b=document.getElementById('plLoad');b.disabled=true;status.setAttribute('aria-busy','true');
 try{
  const fd=new FormData(read);fd.append('read_preview','1');
  const r=await fetch(location.pathname+location.search,{method:'POST',body:fd,credentials:'same-origin',cache:'no-store',redirect:'error',signal:request.signal});
  if(!r.ok||!/^application\/json\b/i.test(r.headers.get('content-type')||''))throw Error('Risposta non valida');
  const j=await r.json();if(revision!==previewRevision)return;
  if(request.signal.aborted)throw Error('Tempo scaduto');
  if(j?.ok!==true||!j.catalog_status||typeof j.catalog_status!=='object'||Array.isArray(j.catalog_status))throw Error('Risposta non valida');
  const totals=updateStatus(j.catalog_status,true);
  status.textContent='Verifica completata: '+(totals.active+totals.disabled+totals.present)+' elementi già presenti, '+totals.new+' da aggiungere (adlist, regex, RethinkDNS). Verde = attivo, ambra = disattivato. Nessuna lista modificata.';
  status.textContent+=' Per importare, controlla separatamente endpoint e credenziali del modulo di importazione.';
 }catch(e){
  if(revision!==previewRevision)return;
  updateStatus(null,false);
  status.textContent='Verifica non riuscita. Controlla la sessione e le credenziali Pi-hole, poi riprova.';
 }finally{clearTimeout(timeout);if(previewRequest===request){previewRequest=null;b.disabled=false;status.removeAttribute('aria-busy');}}
});
}
function dnsFlow(){
 const w=document.getElementById('dns-flow-wrap');if(!w||!one(w,'iptmDnsReady'))return;
if(!w)return;let labels;try{labels=JSON.parse(w.dataset.flowLabels||'{}');}catch(_e){return;}var act=w.getAttribute("data-actual"),cap=document.getElementById("dns-flow-cap"),N=labels;
function show(m){var f=w.querySelectorAll(".dns-flow"),ok=false,i;for(i=0;i<f.length;i++){var on=f[i].getAttribute("data-mode")===m;f[i].hidden=!on;if(on)ok=true;}
if(!ok){if(m!==act)show(act);return;}
cap.textContent=(m===act?"Configurazione effettiva rilevata: ":"Anteprima della selezione (non ancora applicata): ")+N[m];}
w.parentElement.addEventListener("change",function(e){var t=e.target;if(t&&t.name==="dns_stack_mode"&&t.checked)show(t.value);});   /* delegazione: i radio sono nel form piu' in basso, non ancora presenti qui */
show(act);
}
function qosCountdown(){
 const e=document.getElementById('iptm-qos-countdown');if(!e||!one(e,'iptmCountdownReady'))return;
 const until=Date.now()+Math.max(0,Number(e.dataset.seconds)||0)*1000;
 function tick(){const n=Math.max(0,Math.ceil((until-Date.now())/1000));e.textContent=n?n+' s':'Scaduto: verifica rollback';if(!n)clearInterval(timer);}
 const timer=setInterval(tick,1000);tick();
}
function applicationSelection(){
 const form=document.getElementById('iptm-app-selection');if(!form||!one(form,'iptmAppSelection'))return;
 const input=form.querySelector('#iptm-app-find'), status=form.querySelector('#iptm-app-results');
 if(!input||!status)return;
 const fold=s=>s.toLocaleLowerCase('it').normalize('NFD').replace(/[\u0300-\u036f]/g,'').trim();
 const rows=[...form.querySelectorAll('tr[data-app-key]')].map(tr=>({
   tr,box:tr.querySelector('.acb'),text:fold(tr.dataset.appKey+' '+[...tr.cells].slice(0,3).map(c=>c.textContent).join(' '))
 }));
 const catalog=form.querySelector('details.card');
 const found=form.querySelector('.iptm-app-found');
 let wasOpen=null;
 function filter(){
   const terms=fold(input.value).split(/\s+/).filter(Boolean);
   let count=0,selected=0,outside=0,catalogHits=0;
   for(const {tr,text,box} of rows){
     tr.hidden=!terms.every(term=>text.includes(term));
     if(!tr.hidden){count++;if(catalog?.contains(tr))catalogHits++;}
     if(box.checked){selected++;if(tr.hidden)outside++;}
   }
   if(catalog){
     catalog.hidden=!!terms.length&&!catalogHits;
     if(terms.length){if(wasOpen===null)wasOpen=catalog.open;catalog.open=!!catalogHits;}
     else if(wasOpen!==null){catalog.open=wasOpen;wasOpen=null;}
   }
   if(found)found.hidden=!!terms.length&&count===catalogHits;
   for(const node of form.querySelectorAll('[data-iptm-unfiltered]'))node.hidden=!!terms.length;
   for(const btn of bar.querySelectorAll('button'))btn.hidden=!terms.length||!count;
   const hits=count===1?'1 risultato':count+' risultati';
   const chosen=selected===1?'1 selezionato':selected+' selezionati';
   status.textContent=(count?hits:'Nessun risultato. Prova il nome o il numero di porta.')+' · '+chosen+(outside?' ('+outside+' fuori dal filtro)':'');
 }
 const bar=form.querySelector('.iptm-app-filter');
 bar.hidden=false;
 for(const [text,value] of [['Seleziona risultati visibili',true],['Deseleziona risultati visibili',false]]){
   const button=document.createElement('button');
   button.type='button';button.className='s';button.textContent=text;
   button.addEventListener('click',()=>{
     for(const {tr,box} of rows)if(!tr.hidden&&tr.getClientRects().length&&!box.disabled)box.checked=value;
     filter();
   });
   bar.append(button);
 }
 input.addEventListener('keydown',e=>{if(e.key==='Enter')e.preventDefault();});
 input.addEventListener('input',filter);
 form.addEventListener('change',event=>{if(event.target.matches('.acb'))filter();});
 form.addEventListener('iptm:selection-change',filter);
 filter();
}
// Reveal only proven dependent parameters. Never disable, clear or submit them.
function dependentSettings(){
 if(new URLSearchParams(location.search).has('fix'))return;
 const rows=[...document.querySelectorAll('[data-iptm57-dependent]')];
 const update=()=>{const searching=!!document.getElementById('fw-policy-search')?.value.trim();for(const row of rows){const form=row.closest('form,fieldset');if(!form)continue;const control=(row.closest('form')||form).querySelector('input[role="switch"][name="'+row.dataset.iptm57Dependent+'"]');row.classList.toggle('iptm57-dependent-off',!!control&&!control.checked&&!searching);}};
 update();document.addEventListener('change',update);document.getElementById('fw-policy-search')?.addEventListener('input',update);
}
// RC33: accessibility and navigation shared by all page handlers.
let uiSequence=0;
function uniqueId(prefix){let id;do{id=prefix+(++uiSequence);}while(document.getElementById(id));return id;}
function appendReference(node,attr,id){const ids=(node.getAttribute(attr)||'').split(/\s+/).filter(Boolean);if(!ids.includes(id))node.setAttribute(attr,[...ids,id].join(' '));}
function fieldSemantics(scope){
 for(const row of scope.querySelectorAll('.dd[data-iptm-field-row]')){
  const label=row.querySelector(':scope > label'), body=row.querySelector(':scope > div');if(!label||!body)continue;
  const controls=[...body.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]),select,textarea')];
  const help=body.querySelector(':scope > [data-iptm-field-help]');
  if(controls.length===1){const control=controls[0];if(!control.id)control.id=uniqueId('iptm-control-');
   if(!control.labels?.length&&!control.hasAttribute('aria-labelledby'))label.htmlFor=control.id;
   if(!control.hasAttribute('aria-label')&&!control.hasAttribute('aria-labelledby')&&!control.labels?.length)appendReference(control,'aria-labelledby',label.id);
   if(help)appendReference(control,'aria-describedby',help.id);
  }else if(controls.length>1&&!body.hasAttribute('role')){body.setAttribute('role','group');body.setAttribute('aria-labelledby',label.id);if(help)body.setAttribute('aria-describedby',help.id);}
 }
 // Only label known field markup. Do not invent names from placeholders or table cells.
 for(const field of scope.querySelectorAll('div.fl')){
  const label=field.querySelector(':scope > span:first-child');const controls=[...field.querySelectorAll(':scope > input:not([type=hidden]):not([type=submit]):not([type=button]),:scope > select,:scope > textarea')];
  if(!label||controls.length!==1||!label.textContent.trim())continue;
  const control=controls[0];if(!control.hasAttribute('aria-label')&&!control.hasAttribute('aria-labelledby')&&!control.labels?.length){if(!label.id)label.id=uniqueId('iptm-field-');appendReference(control,'aria-labelledby',label.id);}
  const help=field.querySelector(':scope > small');if(help){if(!help.id)help.id=uniqueId('iptm-help-');appendReference(control,'aria-describedby',help.id);}
 }
}
function sectionIndex(){
 const page=document.getElementById('iptm-page-body');if(!page||!one(page,'iptmSectionIndex'))return;
 const headings=[...page.querySelectorAll('h2,h3')].filter(h=>h.textContent.trim()&&!h.closest('details,dialog,[hidden],template')&&h.getClientRects().length&& (h.parentElement===page||h.matches('.card > h2,.card > header > h2,.iptm-workspace-header > h2')));
 if(headings.length<3||headings.length>60)return;
 const details=document.createElement('details');details.className='iptm-section-index';const summary=document.createElement('summary');summary.textContent='In questa pagina ('+headings.length+' sezioni)';
 const nav=document.createElement('nav');nav.setAttribute('aria-label','Sezioni della pagina');const list=document.createElement('ul');
 for(const heading of headings){if(!heading.id)heading.id=uniqueId('iptm-section-');const item=document.createElement('li'),link=document.createElement('a');link.href='#'+encodeURIComponent(heading.id);link.textContent=heading.textContent.trim();link.addEventListener('click',()=>{if(!heading.hasAttribute('tabindex'))heading.tabIndex=-1;heading.focus({preventScroll:true});});item.append(link);list.append(item);}
 nav.append(list);details.append(summary,nav);page.before(details);
}
function commandPalette(){
  const body=document.body;if(body.dataset.iptmPalette==='1')return;body.dataset.iptmPalette='1';
  const wrapper=document.createElement('div');wrapper.id='iptm-command-palette';wrapper.hidden=true;
  wrapper.setAttribute('role','dialog');wrapper.setAttribute('aria-modal','true');wrapper.setAttribute('aria-label','Comandi rapidi');
  const input=document.createElement('input');input.type='search';input.placeholder='Comando o pagina…';
  input.setAttribute('aria-label','Comando o pagina');input.autocomplete='off';
  const list=document.createElement('div');list.id='iptm-command-list';
  const cmds=[
    {label:'Stato',href:'?p=status'},{label:'Sicurezza',href:'?p=security'},
    {label:'Regole',href:'?p=rules'},{label:'Applica',href:'?p=apply'},
    {label:'Diagnostica',href:'?p=diag'},{label:'Advisor',href:'?p=advisor'},
    {label:'Aggiornamenti',href:'?p=updates'},{label:'Operazioni',href:'?p=operations'},
    {label:'Amministrazione',href:'?p=admin'},{label:'Setup',href:'?p=setup'},
    {label:'Logout',href:'?action=logout'}
  ];
  function render(){const q=input.value.toLowerCase();list.innerHTML='';
    cmds.filter(c=>!q||c.label.toLowerCase().includes(q)).forEach(c=>{
      const item=document.createElement('button');item.type='button';item.textContent=c.label;
      item.addEventListener('click',()=>{wrapper.hidden=true;body.removeChild(wrapper);body.dataset.iptmPalette='';if(c.href.startsWith('?action=')){const f=document.createElement('form');f.method='post';f.action=location.pathname;const cs=document.createElement('input');cs.type='hidden';cs.name='csrf';cs.value=document.querySelector('input[name=csrf]')?.value||'';f.appendChild(cs);const a=document.createElement('input');a.type='hidden';a.name='action';a.value=c.href.slice(8);f.appendChild(a);document.body.appendChild(f);f.submit();}else{location.href=c.href;}});
      list.appendChild(item);
    });
  }
  input.addEventListener('input',render);
  wrapper.appendChild(input,list);
  wrapper.addEventListener('click',e=>{if(e.target===wrapper){wrapper.hidden=true;body.removeChild(wrapper);body.dataset.iptmPalette='';}});
  body.appendChild(wrapper);
  document.addEventListener('keydown',function paletteKeys(e){
    if((e.ctrlKey||e.metaKey)&&e.key==='k'&&!e.target.matches('input,textarea,select,[contenteditable]')){
      e.preventDefault();if(wrapper.hidden){wrapper.hidden=false;input.focus();render();}
    }else if(e.key==='Escape'&&!wrapper.hidden){wrapper.hidden=true;body.removeChild(wrapper);body.dataset.iptmPalette='';}
    else if(e.key==='Enter'&&!wrapper.hidden){const first=list.querySelector('button');if(first){first.click();}}
  },true);
}
function hydrate(scope=document){
 const tasks=[['field semantics',()=>fieldSemantics(scope)],['section index',sectionIndex],['dependent',dependentSettings],['tables',()=>tables(scope)],['policy',policy],['pihole',pihole],['dns',dnsFlow],['qos',qosCountdown],['apps',applicationSelection],['command palette',commandPalette]];
 for(const [name,task] of tasks){try{task();}catch(error){console.warn('IPTM: componente non disponibile: '+name);}}
}
document.addEventListener('change',e=>{
 const input=e.target;
 if(!(input instanceof HTMLInputElement)||!input.matches('.iptm-iot-flags input[name="flags[]"]')||!input.checked)return;
 const group=input.closest('.iptm-iot-flags');if(!group)return;
 for(const other of group.querySelectorAll('input[name="flags[]"]')){
  if(other!==input&&(input.value==='forward'||other.value==='forward'))other.checked=false;
 }
});
document.addEventListener('click',e=>{
 const button=e.target instanceof Element?e.target.closest('[data-iptm-mac-select]'):null;
 if(!button)return;
 const choice=button.getAttribute('data-iptm-mac-select');
 if(!['all','suggested','none'].includes(choice))return;
 for(const input of document.querySelectorAll('.iptm-iot-unified-table .iptm-mac-selected:not(:disabled)')){
  input.checked=choice==='all'||(choice==='suggested'&&input.dataset.iotHint==='1');
 }
});
hydrate();
})();
