(function(){
const q=s=>document.querySelector(s),qa=s=>[...document.querySelectorAll(s)];
const ico={auto:'🌗',dark:'🌙',light:'☀️'};
let th='auto';try{th=localStorage.getItem('iptm-theme')||'auto';}catch(_e){}if(!['auto','dark','light'].includes(th))th='auto';document.documentElement.dataset.theme=th;
const tb=q('#theme'),themeName={auto:'automatico',dark:'scuro',light:'chiaro'};
if(tb){const syncTheme=n=>{tb.textContent=ico[n];tb.setAttribute('aria-label','Tema attuale: '+themeName[n]+'. Cambia tema');tb.title='Tema attuale: '+themeName[n]+'. Premi per cambiare';};syncTheme(th);tb.onclick=()=>{const n={auto:'dark',dark:'light',light:'auto'}[document.documentElement.dataset.theme||'auto'];document.documentElement.dataset.theme=n;try{localStorage.setItem('iptm-theme',n);}catch(_e){}syncTheme(n);};}
// Only native controls on the destination page; never assign values or submit.
function focusNoticeTarget(){
 const match=/^#iptm-fix-([a-z][a-z0-9_]{0,40})$/.exec(location.hash);
 if(!match||!q('.iptm-notice-target'))return;
 const name=match[1];const target=document.getElementById(name)||[...document.getElementsByName(name)].find(e=>e.type!=='hidden');
 if(!target||!target.isConnected)return;
 for(let node=target;node;node=node.parentElement)if(node.tagName==='DETAILS')node.open=true;
 const row=target.closest('.dd')||target;row.classList.add('iptm-notice-highlight');
 if(!target.matches('input,select,textarea,button,a,[tabindex]'))target.tabIndex=-1;
 target.focus({preventScroll:true});row.scrollIntoView({block:'center'});
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',focusNoticeTarget,{once:true});else focusNoticeTarget();
qa('[data-table]').forEach(i=>i.oninput=()=>{const t=i.value.toLowerCase();qa(i.dataset.table+' tr').forEach((r,n)=>{if(n)r.style.display=(r.dataset.filter||r.textContent).toLowerCase().includes(t)?'':'none';});});
const rs=q('#rsearch');if(rs)rs.oninput=()=>{const t=rs.value.toLowerCase();qa('#rtab tbody tr').forEach(r=>{r.style.display=r.textContent.toLowerCase().includes(t)||r.classList.contains('cm')&&t===''?'':'none';});};
qa('form.acc').forEach(f=>{[...f.children].filter(e=>e.tagName==='H3').forEach(h=>{const d=document.createElement('details');d.open=true;const s=document.createElement('summary');s.textContent=h.textContent;d.appendChild(s);let n=h.nextSibling;const mv=[];while(n&&!(n.nodeType===1&&(n.tagName==='H3'||n.classList.contains('sticky')))){mv.push(n);n=n.nextSibling;}mv.forEach(x=>d.appendChild(x));h.replaceWith(d);});});
})();

/* IPTM 5.4.3: one guided fabric editor backed by the original pipe grammar.
 * No live commands, no changes to legacy POST field names. */
(()=>{
'use strict';
function initFabric(){
 const form=document.getElementById('iptm-unified-network-form');if(!form||form.dataset.fabricReady)return;
 form.dataset.fabricReady='1';
 const editors=[...form.querySelectorAll('[data-iptm-fabric-editor]')];
 for(const box of editors){
  const rows=box.querySelector('[data-iptm-fabric-rows]');
  const tpl=box.querySelector('[data-iptm-fabric-template]');
  const raw=box.querySelector('[data-iptm-fabric-raw]');
  if(!rows||!tpl||!raw)continue;
  const cols=tpl.content.querySelectorAll('[data-iptm-fabric-field]').length;
  const sync=()=>{
   raw.value=[...rows.querySelectorAll('.iptm-fabric-row')].map(row=>
    [...row.querySelectorAll('[data-iptm-fabric-field]')].map(x=>x.value.trim()).join(' | ')
   ).filter(line=>line.split('|').some(x=>x.trim())).join('\n');
  };
  const add=(values=[])=>{
   if(rows.children.length>=Math.min(384,Math.max(1,Number(box.dataset.iptmFabricLimit)||32)))return;
   const node=tpl.content.firstElementChild.cloneNode(true);
   [...node.querySelectorAll('[data-iptm-fabric-field]')].forEach((input,i)=>{
    input.value=values[i]||'';
    input.addEventListener('input',sync);
   });
   node.querySelector('[data-iptm-fabric-remove]')?.addEventListener('click',()=>{node.remove();sync();});
   rows.append(node);sync();
  };
  const previous=raw.value.split(/\r?\n/).map(x=>x.trim()).filter(x=>x&&!x.startsWith('#'));
  // Preserve unrecognized pre-existing rows verbatim. A format change must
  // never silently discard a previously saved fabric rule on form submit.
  const parsed=previous.map(line=>line.split('|').map(x=>x.trim()));
  if(parsed.some(parts=>parts.length!==cols)){
   const note=document.createElement('p');note.className='msg warn';
   note.textContent='Formato precedente non riconosciuto: modifica le righe testuali per evitare perdita di dati.';
   raw.before(note); continue;
  }
  parsed.forEach(parts=>add(parts));
  raw.hidden=true;
  box.querySelector('[data-iptm-fabric-add]')?.addEventListener('click',()=>{add();box.open=true;rows.lastElementChild?.querySelector('input')?.focus();});
  form.addEventListener('submit',sync);
 }
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',initFabric);else initFabric();
})();
