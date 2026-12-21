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

// Advisor configuration: hide irrelevant fields without dropping server-required values.
(function(){
 function init(){
  const connect=document.getElementById('advisor-connect');
  if(connect){
   const provider=connect.querySelector('#advisor-provider'),model=connect.querySelector('#advisor-model'),host=connect.querySelector('#advisor-host'),port=connect.querySelector('#advisor-port'),help=connect.querySelector('#advisor-provider-help');
   const local=new Set(['ollama','llama','compatible','compatible-ollama']);
   const sync=(changed)=>{
    const p=provider.value;connect.querySelector('[data-advisor-model]').hidden=p==='native';connect.querySelector('[data-advisor-address]').hidden=!local.has(p);model.required=p!=='native';
    if(changed){model.value=p==='openrouter'?'openrouter/free':'';if(p==='native'||!local.has(p)){host.value='127.0.0.1';port.value='11434';}else{port.value=p==='ollama'||p==='compatible-ollama'?'11434':'8080';}}
    help.textContent=p==='native'?'Non serve altro: salva e avvia l’osservazione.':local.has(p)?'Inserisci indirizzo, porta e nome esatto del modello già installato sul server. Dopo il salvataggio, collauda la connessione.':'Copia il nome esatto del modello dal tuo account presso il fornitore; salva, inserisci la chiave API e collauda la connessione.';
   };provider.addEventListener('change',()=>sync(true));sync(false);
  }
  for(const upload of document.querySelectorAll('[data-advisor-upload]')){
   const kind=upload.dataset.advisorUpload, runtime=kind==='runtime';
   const form=upload.closest('form'),file=upload.querySelector('input[type=file]'),name=upload.querySelector('[name=local_model]'),progress=upload.querySelector('progress'),status=upload.querySelector('[role=status]'),button=form.querySelector('button[type=submit]');let running=false;
   if(name)file.addEventListener('change',()=>{if(file.files[0]&&!name.value)name.value=file.files[0].name.replace(/\.gguf$/i,'').replace(/[^A-Za-z0-9_-]/g,'-').replace(/^[^A-Za-z0-9]+/,'').slice(0,48);});
   form.addEventListener('submit',async e=>{
    e.preventDefault();if(running||button.matches(':disabled'))return;const f=file.files[0],max=(runtime?128:256)*1024*1024;if(!f||f.size<(runtime?64:24)||f.size>max){status.textContent=runtime?'Scegli un binario ELF amd64 fino a 128 MiB.':'Scegli un file GGUF fino a 256 MiB.';return;}
    const original=new FormData(form),base=new FormData();for(const k of ['csrf','rev','back','action','advisor_json']){const v=original.get(k);if(v!==null)base.set(k,v);}
    async function request(op,fields,chunk){const body=new FormData();for(const [k,v] of base)body.set(k,v);body.set('advisor_op',op);for(const [k,v] of Object.entries(fields))body.set(k,String(v));if(chunk)body.set('chunk',chunk,'part.bin');const response=await fetch('?p=advisor',{method:'POST',body,credentials:'same-origin',cache:'no-store',redirect:'error'});let j;try{j=await response.json();}catch(_){throw Error('Risposta non valida: verifica sessione e limiti di upload PHP.');}if(!response.ok||j.ok!==true)throw Error(j.error||'Operazione non riuscita');return j;}
    running=true;button.disabled=true;progress.hidden=false;progress.value=0;status.textContent='Preparazione del caricamento…';let token;
    try{
     const start=await request('upload-begin',{upload_kind:kind,local_model:original.get('local_model'),sha256:original.get('sha256'),confirm:original.get('confirm'),size:f.size});token=start.token;
     if(!/^[a-f0-9]{48}$/.test(token))throw Error('Sessione upload non valida');
     let offset=0;while(offset<f.size){const next=Math.min(f.size,offset+1024*1024);const part=await request('upload-chunk',{token,offset},f.slice(offset,next));if(part.offset!==next)throw Error('Sequenza del caricamento non confermata');offset=next;progress.value=Math.floor(100*offset/f.size);status.textContent=`Caricamento: ${progress.value}%`;}
     status.textContent='Verifica SHA-256 e importazione…';await request('upload-finish',{token});status.textContent=runtime?'Binario importato. Aggiorna la pagina; nessun avvio automatico.':'Modello importato. Aggiorna la pagina per selezionarlo.';progress.value=100;file.value='';
    }catch(err){status.textContent='Caricamento interrotto: '+(err.message||'errore')+'. Aggiorna stato e, se presente, annulla il caricamento incompleto prima di riprovare.';}
    finally{running=false;button.disabled=false;}
   });
  }
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();
})();

// Advisor API keys: recognise the provider from the pasted key prefix.
(function(){
 const input=document.querySelector('[data-advisor-key]');
 if(!input)return;
 const select=input.dataset.advisorKeySelect?document.querySelector(input.dataset.advisorKeySelect):null;
 const hint=document.getElementById('advisor-key-hint');
 const prefixes=[['gsk_','groq','Groq'],['AIza','gemini','Google Gemini'],['sk-or-','openrouter','OpenRouter'],['sk-proj-','openai','OpenAI'],['sk-','openai','OpenAI']];
 const detect=()=>{
  const value=input.value.trim();
  const hit=prefixes.find(([prefix])=>value.startsWith(prefix));
  if(hit&&select&&[...select.options].some(o=>o.value===hit[1]))select.value=hit[1];
  if(hint)hint.textContent=!value?'Incolla la chiave: il fornitore viene riconosciuto dal prefisso.':hit?'Fornitore riconosciuto: '+hit[2]+'.':'Prefisso non riconosciuto: scegli il fornitore manualmente.';
 };
 input.addEventListener('input',detect);
 input.addEventListener('change',()=>{input.value=input.value.trim();detect();});
 input.addEventListener('paste',()=>setTimeout(detect,0));
})();

// Advisor: refresh only while an observation/AI call is active and the page is idle.
(function(){
 function init(){
  const root=document.getElementById('advisor-overview');if(!root||root.dataset.refresh!=='1')return;
  let dirty=false,timer=0,stopped=false;
  const note=document.getElementById('advisor-refresh-note');
  function pause(){dirty=true;clearTimeout(timer);if(note)note.textContent='Aggiornamento automatico sospeso per preservare le modifiche. Usa Aggiorna stato.';}
  document.addEventListener('input',pause,true);document.addEventListener('change',pause,true);document.addEventListener('submit',pause,true);
  function tick(){if(stopped||dirty)return;if(document.hidden||window.scrollY>150||document.activeElement?.closest('form, details')||window.getSelection()?.toString()){timer=setTimeout(tick,60000);return;}window.location.replace('?p=advisor');}
  timer=setTimeout(tick,60000);window.addEventListener('pagehide',()=>{stopped=true;clearTimeout(timer);},{once:true});
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();
})();
