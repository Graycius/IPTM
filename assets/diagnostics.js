(() => {
 'use strict';
 // One request at a time; stop when hidden or detached, resume on visibility/pageshow.
 function watch(root,url,interval,timeout,render,onError){
  let timer=0,controller=null,stopped=false,suspended=false;
  function cancel(){clearTimeout(timer);timer=0;controller?.abort();}
  function schedule(delay=interval){if(!stopped&&!suspended&&!document.hidden&&root.isConnected&&!timer&&!controller)timer=setTimeout(poll,delay);}
  async function poll(){
   timer=0;if(stopped||suspended||document.hidden||!root.isConnected||controller)return;
   const request=new AbortController();controller=request;
   const deadline=setTimeout(()=>request.abort(),timeout);
   try{
    const response=await fetch(url,{credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/json'},signal:request.signal});
    if(!response.ok||!/^application\/json\b/i.test(response.headers.get('content-type')||''))throw Error('Risposta non valida');
    const data=await response.json();
    if(suspended||document.hidden||!root.isConnected)return;
    if(request.signal.aborted||data?.ok!==true)throw Error('Dati non disponibili');
    if(render(data)===false)stopped=true;
   }catch(_){if(!suspended&&!document.hidden&&root.isConnected)onError();}
   finally{clearTimeout(deadline);if(controller===request)controller=null;schedule();}
  }
  document.addEventListener('visibilitychange',()=>{if(document.hidden)cancel();else schedule(0);});
  window.addEventListener('pagehide',()=>{suspended=true;cancel();});
  window.addEventListener('pageshow',()=>{suspended=false;schedule(0);});
  schedule(0);
 }
 const bar=document.getElementById('iptm-diag-progress');
 if(bar){
  const stateLabel=document.getElementById('iptm-diag-status'),pctLabel=document.getElementById('iptm-diag-pct'),report=document.getElementById('iptm-diag-report'),summary=document.getElementById('iptm-diag-summary');
  let previous='';
  watch(bar,'?p=diag&diag_poll=1',1500,15000,json=>{
   const s=json.state;if(!s||typeof s!=='object'||Array.isArray(s))throw Error('Stato non valido');
   const progress=typeof s.progress==='number'&&Number.isFinite(s.progress)?Math.max(0,Math.min(100,s.progress)):0;
   bar.value=progress;if(pctLabel)pctLabel.textContent=progress+'%';
   if(stateLabel)stateLabel.textContent=(s.status||'idle')+' · '+(s.message||'');
   if(s.run&&typeof s.run==='object'){
    const encoded=JSON.stringify(s.run,null,2);
    if(encoded!==previous){
     previous=encoded;
     const comboRoot=document.getElementById('iptm-diag-combo-results');
     if(comboRoot){
      const expanded=new Set([...comboRoot.querySelectorAll('details[open]')].map(e=>e.dataset.option));
      const active=comboRoot.contains(document.activeElement)?document.activeElement.closest('details')?.dataset.option:null;
      const fragment=document.createDocumentFragment();let count=0;
      for(const item of Array.isArray(s.run.results)?s.run.results:[]){
       if(!item||typeof item.option!=='string'||!item.option.startsWith('combo:'))continue;
       const details=document.createElement('details');details.dataset.option=item.option;details.open=expanded.has(item.option);
       const head=document.createElement('summary');head.textContent=item.option+' · '+String(item.result||'unknown');
       const content=document.createElement('p');content.textContent=String(item.detail||'');details.append(head,content);fragment.append(details);count++;
      }
      if(!count){const p=document.createElement('p');p.textContent='Nessuna verifica combinatoria disponibile';fragment.append(p);}
      comboRoot.replaceChildren(fragment);
      if(active)[...comboRoot.querySelectorAll('details')].find(e=>e.dataset.option===active)?.querySelector('summary')?.focus();
     }
     if(report)report.textContent=encoded;
     if(summary)summary.textContent=`Risultati: ${s.run.passed||0} passati · ${s.run.warning||0} avvisi · ${s.run.unknown||0} non verificabili · ${s.run.failed||0} falliti · ${s.run.skipped||0} esclusi`;
    }
   }
   return !['completed','failed','stale'].includes(s.status);
  },()=>{if(stateLabel)stateLabel.textContent='Monitoraggio temporaneamente non disponibile. Riprovo quando la pagina è visibile.';});
 }
 const root=document.getElementById('iptm-lynis');
 if(root&&document.getElementById('iptm-lynis-running')){
  const status=root.querySelector('#iptm-lynis-state'),elapsed=root.querySelector('#iptm-lynis-elapsed');
  watch(root,'?p=health&lynis_poll=1',12000,20000,data=>{
   if(elapsed)elapsed.textContent=String(data.elapsed_seconds??0);
   if(data.state!=='running'){
    if(status){status.textContent='Audit terminato. ';const link=document.createElement('a');link.href='?p=health#iptm-lynis';link.textContent='Apri il report';status.append(link);}
    return false;
   }
   if(status)status.textContent='Lynis in esecuzione in background · '+(data.summary||'');return true;
  },()=>{if(status)status.textContent='Stato audit temporaneamente non disponibile.';});
 }
})();
