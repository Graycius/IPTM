(function(){
const q=s=>document.querySelector(s);
document.querySelectorAll('[data-fill]').forEach(a=>a.onclick=e=>{e.preventDefault();const i=[...document.getElementsByName(a.dataset.fill||'')].find(el=>!el.disabled && 'value' in el);if(!i)return;const v=a.dataset.v;
 i.value=a.dataset.add&&i.value?(i.value.split(',').includes(v)?i.value:i.value+','+v):v;});
function appendRow(template, target) {
 if(!template || !target)return;
 const holder=target.tagName==='TABLE'?(target.tBodies[0]||target.createTBody()):target;
 const used=new Set(Array.from(holder.querySelectorAll('[name]'),e=>e.name));
 let n=1000;
 const names=Array.from(template.content.querySelectorAll('[name]'),e=>e.name);
 while(names.some(name=>used.has(name.replace(/__i__/g,String(n)))))n++;
 const fragment=template.content.cloneNode(true);
 for(const el of fragment.querySelectorAll('*')){
  for(const attr of [...el.attributes])if(['name','id','for','aria-describedby','aria-labelledby','form'].includes(attr.name)&&attr.value.includes('__i__'))el.setAttribute(attr.name,attr.value.replace(/__i__/g,String(n)));
 }
 const first=fragment.firstElementChild;
 holder.append(fragment);
 return first;
}
function adder(btn,tpl,cont){const b=q(btn),t=q(tpl),c=q(cont);if(b&&t&&c)b.addEventListener('click',()=>appendRow(t,c));}
adder('#fadd','#ftpl','#ftab');adder('#padd','#ptpl','#plist');
document.querySelectorAll('[data-tpl]').forEach(b=>{b.addEventListener('click',()=>appendRow(q(b.dataset.tpl),q(b.dataset.into)));});
document.querySelectorAll('[data-check-recommended]').forEach(button=>{
 button.addEventListener('click',()=>{
  const ids=(button.dataset.checkRecommended||'').split(',').filter(Boolean);
  for(const id of ids){
   const box=document.querySelector('input[type=checkbox][name="bp['+id+']"]');
   if(!box||box.disabled)continue;
   box.checked=true;
   const dirs=[...document.querySelectorAll('input[type=checkbox][name="bd['+id+'][]"]')];
   if(dirs.length&&!dirs.some(d=>d.checked))dirs[0].checked=true;
  }
  const status=button.parentElement?.querySelector('[data-check-recommended-status]');
  if(status)status.textContent='Liste consigliate selezionate: rivedi le scelte e salva la bozza.';
 });
});
document.querySelectorAll('[data-docker-picker]').forEach(picker=>{
 const button=picker.querySelector('[data-docker-add]'),status=picker.querySelector('[data-docker-status]');
 if(!button||!status)return;
 button.addEventListener('click',()=>{
  const [proto,port]=picker.querySelector('[data-docker-port]').value.split(':');
  const [iface,src,dst]=picker.querySelector('[data-docker-source]').value.split('|');
  if(!['tcp','udp'].includes(proto)||!/^\d+$/.test(port||'')||Number(port)<1||Number(port)>65535||!iface||!src||!dst){status.textContent='Seleziona porta, origine e destinazione.';return;}
  const table=q('#s_intab');
  if(!table)return;
  const value=(row,key)=>row.querySelector('[name$="['+key+']"]')?.value;
  if([...table.rows].some(row=>value(row,'iif')===iface&&value(row,'src')===src&&value(row,'dst')===dst+'/32'&&value(row,'proto')===proto&&value(row,'ports')===port&&value(row,'act')==='ACCEPT'&&row.querySelector('[name$="[on]"]')?.checked)){status.textContent='Servizio già presente.';return;}
  const row=appendRow(q('#s_intpl'),table);if(!row)return;
  const fields={name:'Docker '+proto.toUpperCase()+' '+port,iif:iface,src,dst:dst+'/32',proto,ports:port,act:'ACCEPT',ct:'NEW'};
  for(const [key,val] of Object.entries(fields)){const el=row.querySelector('[name$="['+key+']"]');if(el)el.value=val;}
  status.textContent='Riga preparata. Verifica e salva la bozza; nessuna modifica al firewall attivo.';
  row.querySelector('[name$="[name]"]')?.focus();
 });
});
})();

(function(){
'use strict';
for(const editor of document.querySelectorAll('[data-iptm-docker-editor]')){
 const area=editor.closest('details')?.querySelector('textarea[name="docker_published4"]');
 const status=editor.querySelector('[data-iptm-docker-status]');
 if(!area||!status||area.disabled)continue;
 const start=editor.querySelector('[data-iptm-docker-start]');
 const source=editor.querySelector('[data-iptm-docker-source]');
 const add=editor.querySelector('[data-iptm-docker-add]');
 start.addEventListener('click',()=>{
  if(area.value.trim()!=='inherit'){status.textContent='Lista già separata: nessuna riga cancellata.';return;}
  area.value='';status.textContent='Lista vuota in bozza: nessun accesso esterno ai bridge. Aggiungi tutte le sorgenti necessarie prima di salvare.';
 });
 function validList(raw){if(raw==='-'||raw==='')return true;const seen=new Set();return raw.length<=255&&raw.split(',').every(t=>{if(!/^\d{1,5}(?::\d{1,5})?$/.test(t)||seen.has(t))return false;seen.add(t);const [lo,hi=lo]=t.split(':').map(Number);return lo>=1&&hi>=lo&&hi<=65535;});}
 function covers(raw,port){return raw!=='-'&&raw.split(',').some(t=>{const [lo,hi=lo]=t.split(':').map(Number);return port>=lo&&port<=hi;});}
 add.addEventListener('click',()=>{
  const raw=area.value.trim();if(raw==='inherit'){status.textContent='Prima scegli esplicitamente di iniziare la lista dedicata.';return;}
  const src=source.value, selected=[...editor.querySelectorAll('[data-iptm-docker-port]:checked')].map(e=>e.value);
  if(!src||!selected.length){status.textContent='Seleziona origine e almeno una porta.';return;}
  const lines=raw?raw.split(/[;\r\n]+/).filter(Boolean).map(r=>r.split('|').map(v=>v.trim())):[];
  if(lines.some(r=>r.length!==3||!r[0]||!validList(r[1])||!validList(r[2])||((!r[1]||r[1]==='-')&&(!r[2]||r[2]==='-')))||new Set(lines.map(r=>r[0])).size!==lines.length){status.textContent='Lista manuale non valida o duplicata: correggila prima di aggiungere.';return;}
  let row=lines.find(r=>r[0]===src);if(!row){row=[src,'-','-'];lines.push(row);}
  for(const entry of selected){const [proto,p]=entry.split(':');const index=proto==='tcp'?1:2;if(!covers(row[index],Number(p)))row[index]=(row[index]&&row[index]!=='-'?row[index]+',':'')+p;}
  const next=lines.map(r=>r.join('|')).join('\n');
  if(lines.length>64||next.length>8192||!validList(row[1])||!validList(row[2])){status.textContent='Limite della lista superato: nessuna modifica.';return;}
  area.value=next;status.textContent='Autorizzazioni preparate per '+src+'. Verifica anche le altre sorgenti e salva; nessuna modifica al kernel.';
 });
}
for(const btn of document.querySelectorAll('[data-iptm-iot-udp]'))btn.addEventListener('click',()=>{
 const form=btn.closest('form'),input=form?.querySelector('input[name="udp"]'),status=form?.querySelector('[data-iptm-iot-status]');if(!input||!status||input.disabled)return;
 const old=input.value.trim(),items=old?old.split(',').map(s=>s.trim()):[];
 if(items.some(p=>!/^\d{1,5}$/.test(p)||Number(p)<1||Number(p)>65535)){status.textContent='Correggi prima le porte UDP esistenti.';return;}
 const next=[...new Set([...items,...btn.dataset.iptmIotUdp.split(',')].map(Number))].sort((a,b)=>a-b);
 if(next.length>12){status.textContent='Massimo 12 porte aggiuntive; nessuna modifica.';return;}
 input.value=next.join(',');status.textContent='Eccezioni in bozza per questo MAC; verifica i servizi INPUT e salva.';
});
for(const btn of document.querySelectorAll('[data-iptm-log-light]'))btn.addEventListener('click',()=>{
 const f=btn.closest('form'),rate=f?.querySelector('[name="ld_glob_rate"]'),burst=f?.querySelector('[name="ld_glob_burst"]');if(!rate||!burst||rate.disabled||burst.disabled)return;rate.value='20/sec';burst.value='40';rate.focus();
});
})();
