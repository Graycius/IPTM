(function(){
  'use strict';
  // Every modifying form uses standard POST and server-side PRG/flash messages.
  // No asynchronous transport, client upload hooks or duplicate transport.
  const bulkActions={
    'apps-on':['.acb',true,'card'],'apps-off':['.acb',false,'card'],
    'apps-no-listener':['.acb[data-iptm-no-listener=1]',false,'page'],
    'manual-on':['.mcb',true,'form'],'manual-off':['.mcb',false,'form'],
    'iot-on':['#dtab .iot-bulk-cb',true,'page'],'iot-off':['#dtab .iot-bulk-cb',false,'page']
  };
  const undoByRoot=new WeakMap();
  document.addEventListener('click',event=>{
    const button=event.target instanceof Element?event.target.closest('[data-iptm-bulk]'):null;
    if(!button||button.disabled||!Object.hasOwn(bulkActions,button.dataset.iptmBulk))return;
    const [selector,value,scope]=bulkActions[button.dataset.iptmBulk];
    const root=scope==='page'?document.getElementById('iptm-page-body'):button.closest(scope==='card'?'.card':'form');
    if(!root)return;
    const changed=[];
    for(const box of root.querySelectorAll(selector)){
      if(box.matches(':disabled')||box.checked===value||(box.classList.contains('acb')&&box.closest('tr[hidden]')))continue;
      changed.push(box);box.checked=value;
    }
    if(changed.length){
      undoByRoot.get(root)?.remove();
      const undo=document.createElement('button');
      undo.type='button';undo.className='s sm';undo.textContent=`Annulla selezione (${changed.length})`;
      undo.addEventListener('click',()=>{
        for(const box of changed)if(root.contains(box)&&!box.matches(':disabled')&&box.checked===value)box.checked=!value;
        undo.remove();undoByRoot.delete(root);button.focus();
        button.dispatchEvent(new Event('iptm:selection-change',{bubbles:true}));
      });
      undoByRoot.set(root,undo);button.after(undo);
    }
    button.dispatchEvent(new Event('iptm:selection-change',{bubbles:true}));
  });
  // Keep the browser's own validation and existing descriptions intact.
  const errors=new WeakMap();
  let errorId=0;
  document.addEventListener('invalid',event=>{
    const field=event.target;
    if(!field.matches('input:not([type=hidden]),textarea,select')||!field.validationMessage)return;
    let note=errors.get(field);
    if(!note){
      note=document.createElement('span');note.className='iptm-inline-error';
      note.id='iptm-error-'+(++errorId);note.setAttribute('role','alert');
      field.after(note);errors.set(field,note);
      field.setAttribute('aria-describedby',((field.getAttribute('aria-describedby')||'')+' '+note.id).trim());
    }
    note.textContent=field.validationMessage;
  },true);
  function updateError(event){
    const field=event.target,note=errors.get(field);
    if(!note)return;
    if(!field.validity.valid){note.textContent=field.validationMessage;return;}
    const ids=(field.getAttribute('aria-describedby')||'').split(/\s+/).filter(id=>id&&id!==note.id);
    if(ids.length)field.setAttribute('aria-describedby',ids.join(' '));else field.removeAttribute('aria-describedby');
    note.remove();errors.delete(field);
  }
  document.addEventListener('input',updateError);
  document.addEventListener('change',updateError);
  document.addEventListener('submit',event=>{
    const form=event.target;
    if(!(form instanceof HTMLFormElement)||event.defaultPrevented)return;
    const message=event.submitter?.dataset.iptmConfirm||form.dataset.iptmConfirm;
    if(message&&!window.confirm(message)){event.preventDefault();event.stopImmediatePropagation();}
  },true);
  const attachmentActions=new Set(['policy_export','dns_pihole_export','dns_bundle_export']);
  const isAttachment=(form,submitter)=>{const target=submitter?.getAttribute('formtarget')||form.getAttribute('target')||'_self';return !['_self','_top','_parent'].includes(target.toLowerCase())||attachmentActions.has(submitter?.name==='action'?submitter.value:form.querySelector('input[name="action"]')?.value);};
  let navigating=false;
  const wait=document.getElementById('iptm-global-wait');
  document.addEventListener('submit',function(event){
    if(navigating && event.target instanceof HTMLFormElement && event.target.method.toLowerCase()==='post'&&!isAttachment(event.target,event.submitter)){event.preventDefault();event.stopImmediatePropagation();}
  },true);
  document.addEventListener('submit',function(event){
    const form=event.target;
    if(event.defaultPrevented || !(form instanceof HTMLFormElement))return;
    if(form.method.toLowerCase()!=='post' || isAttachment(form,event.submitter))return;
    queueMicrotask(()=>{if(!event.defaultPrevented){navigating=true;if(wait)wait.hidden=false;}});
  });
  window.addEventListener('pageshow',()=>{navigating=false;if(wait)wait.hidden=true;});
  // The Health and QoS transaction countdowns are display-only.
  const health=document.getElementById('iptm-health-seconds');
  if(health){
  const timer=setInterval(function(){
    const e=health;if(!e.isConnected){clearInterval(timer);return;}
    const until=Number(e.dataset.until);if(!Number.isFinite(until)||until<=0){e.textContent='Scadenza non verificabile';clearInterval(timer);return;}
    const n=Math.max(0,until-Math.floor(Date.now()/1000));
    e.textContent=n>0?n+' s':'Scaduto — verificare il ripristino';if(!n)clearInterval(timer);
  },1000);
  }
})();

// Unified IoT bulk save: include the MAC-preview checkbox state as a single snapshot.
document.addEventListener('submit', function (event) {
  if (!event.target || event.target.id !== 'iptm-iot-bulk-form') return;
  event.target.querySelectorAll('input[data-iptm-iot-selection]').forEach(n => n.remove());
  document.querySelectorAll('input.iptm-mac-selected:checked').forEach(input => {
    const hidden=document.createElement('input');
    hidden.type='hidden'; hidden.name='selected_macs[]'; hidden.value=input.value;
    hidden.dataset.iptmIotSelection='1'; event.target.appendChild(hidden);
  });
});

// DSCP preset picker: selection controls only; never changes kernel/QoS until POST stage/apply.
(function(){
  'use strict';
  function choices(root){return [...root.querySelectorAll('input.iptm-dscp-check[name="recommended_rules[]"]')];}
  function update(root){
    if(!root)return;
    const list=choices(root), selected=list.filter(box=>box.checked);
    list.forEach(box=>box.closest('.iptm-dscp-option')?.classList.toggle('is-selected',box.checked));
    const output=root.querySelector('#iptm-dscp-counter');
    if(output)output.textContent=selected.length+' / '+list.length+' selezionate';
  }
  document.addEventListener('click',function(event){
    if(!(event.target instanceof Element))return;
    const control=event.target.closest('[data-iptm-dscp-bulk]');
    const root=document.getElementById('iptm-dscp-selector');
    if(!control||!root||!root.contains(control))return;
    const operation=control.dataset.iptmDscpBulk;
    const group=control.dataset.iptmDscpGroup;
    choices(root).forEach(box=>{
      if(operation==='all')box.checked=true;
      else if(operation==='none')box.checked=false;
      else if(operation==='essentials')box.checked=box.dataset.iptmDscpEssential==='1';
      else if(operation==='group' && box.closest('.iptm-dscp-section')?.dataset.iptmDscpGroup===group)box.checked=true;
    });
    update(root);
  });
  document.addEventListener('change',function(event){
    if(!(event.target instanceof Element)||!event.target.matches('.iptm-dscp-check'))return;
    update(event.target.closest('#iptm-dscp-selector'));
  });
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>update(document.getElementById('iptm-dscp-selector')));
  else update(document.getElementById('iptm-dscp-selector'));
})();

// UI-only role projection: the controller still authorizes every POST.
(function(){
  if(document.body?.dataset.iptmRole!=='viewer')return;
  const personal=new Set(['logout','chpw','totp_start','totp_on','totp_off']);
  const action=(form,button)=>button?.name==='action'?button.value:(form.querySelector('input[name="action"]')?.value||'');
  const post=form=>form instanceof HTMLFormElement && form.method.toLowerCase()==='post';
  function lock(form){
    if(!post(form))return;
    for(const control of form.elements){
      if((control instanceof HTMLButtonElement && (control.type==='submit'||control.id==='plLoad')) || (control instanceof HTMLInputElement && ['submit','image'].includes(control.type))){
        if(!personal.has(action(form,control))){control.disabled=true;control.title='Operazione riservata agli amministratori';}
      }
    }
  }
  function refresh(){document.querySelectorAll('form').forEach(lock);}
  document.addEventListener('submit',event=>{if(post(event.target)&&!personal.has(action(event.target,event.submitter))){event.preventDefault();event.stopImmediatePropagation();}},true);
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',refresh,{once:true});else refresh();
  new MutationObserver(records=>{
    const forms=new Set();
    for(const record of records)for(const node of record.addedNodes){
      if(node.nodeType!==1)continue;
      if(node.matches('form,button,input')||node.querySelector('form,button,input')){
        const parent=node.closest('form');if(parent)forms.add(parent);
        for(const form of node.querySelectorAll('form'))forms.add(form);
      }
    }
    forms.forEach(lock);
  }).observe(document.body,{childList:true,subtree:true});
})();

// WireGuard suggestions are scoped to the selected interface. No POST or apply.
(function(){
  'use strict';
  function form(){return document.getElementById('iptm-vpn-firewall');}
  function data(f){
    try {const d=JSON.parse(f.dataset.vpnSuggestions||'{}'), i=f.elements.namedItem('wg_if').value;
      return Object.prototype.hasOwnProperty.call(d,i)?d[i]:{};} catch (_) {return {};}
  }
  function refresh(f){
    if(!f)return;
    const d=data(f), info=f.querySelector('[data-vpn-detected]'), port=f.querySelector('[data-vpn-port]');
    if(info)info.textContent='Peer IPv4: '+(d.wg_net||'non rilevati')+' · Porta UDP: '+(d.wg_port||'non rilevata')+' · LAN disponibili: '+(d.wg_fwd_nets||'non rilevate');
    if(port)port.disabled=!d.wg_port;
  }
  document.addEventListener('change',e=>{const f=form();if(f&&e.target===f.elements.namedItem('wg_if'))refresh(f);});
  document.addEventListener('click',e=>{
    if(!(e.target instanceof Element))return;
    const b=e.target.closest('[data-vpn-fill],[data-vpn-port]'), f=form();if(!b||!f||!f.contains(b))return;
    const d=data(f), result=f.querySelector('[data-vpn-result]'), changed=[];
    function fill(k,label,replace=false){const field=f.elements.namedItem(k);if(field&&!field.disabled&&d[k]&&(replace||!field.value.trim())&&field.value!==d[k]){field.value=d[k];field.dispatchEvent(new Event('change',{bubbles:true}));changed.push(label);}}
    if(b.hasAttribute('data-vpn-port'))fill('wg_port','porta UDP',true);
    else {
      fill('wg_net','subnet peer');fill('wg_port','porta UDP');
      const general=f.querySelector('input[type="checkbox"][name="wg_lan"]');
      const scoped=['wg_fwd_tcp','wg_fwd_udp'].some(k=>f.elements.namedItem(k)?.value.trim());
      if(general&&!general.checked&&scoped)fill('wg_fwd_nets','destinazioni LAN');
    }
    if(result)result.textContent=changed.length?'Compilati: '+changed.join(', ')+'. Controlla e salva nella bozza.':'Nessun campo mancante compilabile. Per l’inoltro selettivo indica prima le porte autorizzate.';
    refresh(f);
  });
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>refresh(form()));else refresh(form());
})();

// WireGuard individual profiles: preserve the existing server-side scalar contract.
(function(){
  'use strict';
  for(const root of document.querySelectorAll('[data-wg-editor]')){
    const value=root.querySelector('[data-wg-value]'), fallback=root.querySelector('[data-wg-fallback]');
    const rows=root.querySelector('[data-wg-rows]'), controls=root.querySelector('[data-wg-controls]');
    const template=root.querySelector('[data-wg-template]'), status=root.querySelector('[data-wg-status]');
    const enabled=root.querySelector('[data-wg-enabled]');
    const add=root.querySelector('[data-wg-add]'), form=root.closest('form'), ro=root.hasAttribute('data-readonly');
    if(!value||!rows||!template||!form||!add||!controls||!fallback||!status)continue;
    const initial=value.value;
    const decoded=initial===''?[]:initial.split(';').map(s=>s.split('|'));
    if(decoded.length>32||decoded.some(a=>!(root.dataset.family==='6'?[8,10]:[8,10,11]).includes(a.length)||(a.length===11&&!['0','1'].includes(a[10]))||!['0','1'].includes(a[6])||!['0','1'].includes(a[7])))continue;
    const cards=()=>[...rows.querySelectorAll('.iptm-wg-profile')];
    // Indexed fields, not DOM placement, define the persistent profile format.
    const fields=card=>[...card.querySelectorAll('[data-wg-field]')].sort((a,b)=>Number(a.dataset.wgField)-Number(b.dataset.wgField));
    function update(){
      const list=cards();list.forEach((card,i)=>{card.querySelector('[data-wg-title]').textContent='Peer '+(i+1)+(fields(card)[0].value.trim()?' — '+fields(card)[0].value.trim():'');});
      add.disabled=ro||list.length>=32;
      status.textContent=list.length?list.length+' / 32 profili. I peer non elencati saranno bloccati per le nuove connessioni.':(enabled?.checked?'Nessun peer autorizzato: nuove connessioni bloccate.':'Restrizioni individuali disattivate.');
    }
    function append(parts){
      const card=template.content.firstElementChild.cloneNode(true);
      if(parts.length===8)parts=[...parts,...(parts[6]==='1'?['*','*']:['-','-'])];
      fields(card).forEach((el,i)=>{if(i===6||i===7)el.checked=parts[i]==='1';else el.value=i===10?(parts[i]??'0'):(parts[i]==='-'?'':parts[i]);});
      rows.append(card);syncPorts(card);update();if(root.dataset.wizardReady==='1')setupWizard(card);return card;
    }
    function serialize(){
      return cards().map(card=>{const values=fields(card).map((el,i)=>(i===6||i===7)?(el.checked?'1':'0'):(i===0?el.value.trim():el.value.trim()||'-'));if(values.length===11&&values[10]!=='1'&&!decoded.some(parts=>parts[0]===values[0]&&parts.length===11))values.pop();return values.join('|');}).join(';');
    }
    for(const parts of decoded)append(parts);
    fallback.hidden=true;controls.hidden=false;update();
    if(ro)continue;
    add.addEventListener('click',()=>{if(cards().length<32&&activateForNewPeer()){append(['','','','','','','0','0','','']).querySelector('input').focus();}});
    const pick=root.querySelector('[data-wg-pick]');
    root.querySelector('[data-wg-add-detected]')?.addEventListener('click',()=>{
      const ip=pick?.value;if(!ip)return;
      const existing=cards().find(c=>fields(c)[0].value.trim()===ip);
      if(existing){fields(existing)[0].focus();return;}
      if(cards().length>=32){status.textContent='Limite di 32 profili.';return;}
      if(!activateForNewPeer())return;
      const card=append([ip,'','','','','','0','0','','']);fields(card)[0].focus();
      status.textContent='Peer aggiunto senza permessi. Seleziona esplicitamente le autorizzazioni.';
    });
    enabled?.addEventListener('change',update);
    function parsePorts(raw){
      if(raw.trim()==='*')return null;
      const tokens=raw.trim().split(',').filter(x=>x&&x!=='-'),vals=new Set();
      for(const token of tokens){
        if(!/^[1-9][0-9]{0,4}(:[1-9][0-9]{0,4})?$/.test(token))throw Error('Correggere prima la lista porte.');
        const [a,b=a]=token.split(':').map(Number);if(a>b||b>65535)throw Error('Intervallo porte non valido.');
        for(let x=a;x<=b;x++)vals.add(x);
      }
      return vals;
    }
    function changePortList(raw,ports,remove){
      const vals=parsePorts(raw);
      if(vals===null)throw Error('Accesso completo: scegliere prima un preset o sostituire * manualmente.');
      for(const port of ports){if(remove)vals.delete(port);else vals.add(port);}
      const sorted=[...vals].sort((a,b)=>a-b),parts=[];
      for(let i=0;i<sorted.length;){const a=sorted[i++];let b=a;while(i<sorted.length&&sorted[i]===b+1)b=sorted[i++];parts.push(a===b?String(a):a+':'+b);}
      const result=parts.join(',');if(result.length>255)throw Error('Lista oltre 255 caratteri: ridurre le porte selezionate.');return result;
    }
    function syncPorts(card){
      const f=fields(card),scope=Number(card.querySelector('[data-wg-port-scope]').value);
      const boxes=[...card.querySelectorAll('[data-wg-port]')],note=card.querySelector('[data-wg-port-note]');
      let lists,invalid=false;
      try{lists=[parsePorts(f[scope].value),parsePorts(f[scope+1].value)];}catch(e){invalid=true;lists=[new Set(),new Set()];}
      for(const box of boxes){const [proto,port]=box.value.split(':'),list=lists[proto==='tcp'?0:1];box.checked=!invalid&&(list===null||list.has(Number(port)));box.disabled=ro||invalid||list===null;}
      if(root.dataset.wizardReady==='1')syncWizard(card);
      note.textContent=invalid?'Lista manuale non valida: correggerla prima di usare le spunte.':lists.includes(null)?'Accesso Internet completo (*): scegli un preset o sostituisci gli asterischi per limitare le porte.':scope===8&&!f[6].checked?'Accesso Internet disattivato: le porte selezionate non sono operative.':scope===4&&!f[3].value.trim()?'Nessuna rete LAN selezionata: aggiungi una destinazione prima di salvare.':'Le spunte rappresentano le porte configurate in questo profilo, non la raggiungibilità effettiva.';
      filterApps(card);
    }
    function filterApps(card){
      const q=card.querySelector('[data-wg-app-search]').value.trim().toLowerCase(),only=card.querySelector('[data-wg-only-global]').checked;let visible=0,total=0;
      for(const app of card.querySelectorAll('[data-wg-app-card]')){total++;const selected=!!app.querySelector('[data-wg-port]:checked');app.hidden=(only&&app.dataset.global!=='1'&&!selected)||(q&&!app.dataset.search.toLowerCase().includes(q));if(!app.hidden)visible++;}
      card.querySelector('[data-wg-app-count]').textContent=visible+' / '+total+' programmi';
    }
    rows.addEventListener('input',event=>{
      const el=event.target,card=el.closest('.iptm-wg-profile');if(!card)return;
      if(el.matches('[data-wg-field="0"]'))update();
      if(el.matches('[data-wg-field]')&&!el.matches('[data-wg-field="0"]'))syncPorts(card);
      if(el.matches('[data-wg-app-search]'))filterApps(card);
    });
    rows.addEventListener('change',event=>{
      const el=event.target,card=el.closest('.iptm-wg-profile');if(!card)return;
      if(el.matches('[data-wg-port-scope],[data-wg-only-global]')){syncPorts(card);return;}
      if(!el.matches('[data-wg-port]')||ro)return;
      const f=fields(card),scope=Number(card.querySelector('[data-wg-port-scope]').value),[proto,port]=el.value.split(':');
      if(![1,4,8].includes(scope)||!['tcp','udp'].includes(proto)||!/^\d+$/.test(port)||Number(port)<1||Number(port)>65535){syncPorts(card);return;}
      try{const field=f[scope+(proto==='udp'?1:0)];field.value=changePortList(field.value,[Number(port)],!el.checked);status.textContent='Porte del peer aggiornate: salva per confermare.';}
      catch(e){status.textContent=e.message;}
      syncPorts(card);
    });
    rows.addEventListener('click',event=>{
      const button=event.target.closest('button');if(!button)return;
      const card=button.closest('.iptm-wg-profile');if(!card)return;
      if(button.hasAttribute('data-wg-remove')){
        if(cards().length===1&&!window.confirm('Rimuovere l’ultimo profilo? Se le restrizioni restano attive, tutte le nuove connessioni VPN saranno bloccate.'))return;
        card.remove();update();add.focus();
      }else if(button.hasAttribute('data-wg-add-lan')){
        const f=fields(card),net=card.querySelector('[data-wg-lan]')?.value;
        if(!net)return;const nets=f[3].value.trim().split(',').filter(x=>x&&x!=='-');
        if(!nets.includes(net)){if(nets.length>=8){status.textContent='Massimo 8 reti per profilo.';return;}nets.push(net);}
        f[3].value=nets.join(',');syncPorts(card);status.textContent='Rete aggiunta. Seleziona anche le porte inoltrate.';
      }else if(button.hasAttribute('data-wg-preset')){
        const f=fields(card), preset=button.dataset.wgPreset;
        const tcp={web:'80,443',android:'80,443,465,587,993,995,5222,5228:5230',iot:'80,443,465,587,993,995,5222,5228:5230,8883'};
        if(!Object.prototype.hasOwnProperty.call(tcp,preset))return;
        f[8].value=tcp[preset];f[9].value=preset==='web'?'443':'123,443';f[6].checked=true;if(enabled)enabled.checked=true;syncPorts(card);update();
      }else if(button.hasAttribute('data-wg-dns')){
        try{const f=fields(card),next=[1,2].map(i=>changePortList(f[i].value,[53],false));f[1].value=next[0];f[2].value=next[1];}catch(e){status.textContent=e.message;}syncPorts(card);
      }
    });
    // Compact, progressive-disclosure editor. Existing rows are not changed on load.
    const direct=root.querySelector('[data-wg-direct]');
    const legacyNames=['wg_input','wg_lan','wg_internet','wg_lan_to_vpn','wg_dns','wg_local_tcp','wg_local_udp','wg_fwd_nets','wg_fwd_tcp','wg_fwd_udp'];
    const initialDirect=!!direct?.checked,initialEnabled=!!enabled?.checked;
    let modeControl=null;
    function syncDirect(){
      if(!direct)return;
      if(direct.checked&&enabled)enabled.checked=true;
      if(modeControl)modeControl.value=direct.checked?'direct':enabled?.checked?'limited':'general';
      const legacy=root.querySelector('[data-wg-legacy]');if(legacy)legacy.hidden=!!modeControl||direct.checked;
      const confirm=root.querySelector('[name=wg_profiles_disable_confirm]')?.closest('label');if(confirm)confirm.hidden=direct.checked||(!initialDirect&&(!initialEnabled||!!enabled?.checked));
      for(const name of legacyNames){
        const controls=[...form.querySelectorAll('[name="'+name+'"]')];
        for(const el of controls){const row=el.closest('[data-iptm-field-row]');if(row)row.hidden=direct.checked;}
      }
      update();if(root.dataset.wizardReady==='1')for(const card of cards())syncWizard(card);
    }
    function chooseDirect(){
      if(!direct||direct.checked)return true;
      if(!window.confirm('Attivare le autorizzazioni esclusive dei peer? Le autorizzazioni VPN generiche verranno rimosse al salvataggio. Le porte dei profili già presenti potranno diventare autorizzazioni effettive.'))return false;
      direct.checked=true;if(enabled)enabled.checked=true;syncDirect();return true;
    }
    function activateForNewPeer(){
      if(!cards().length&&!enabled?.checked&&direct&&!chooseDirect())return false;
      if(enabled)enabled.checked=true;syncDirect();return true;
    }
    if(direct){
      modeControl=selectControl([['direct','Solo dispositivi autorizzati (consigliato)'],['limited','Compatibilità: profili come limiti aggiuntivi'],['general','Regole VPN generiche (legacy)']]);modeControl.dataset.wgMode='1';
      const original=direct.closest('label');original.before(labelControl('Modalità accesso VPN',modeControl));original.hidden=true;
      modeControl.addEventListener('change',()=>{
        const next=modeControl.value;
        if(next==='direct'){if(!chooseDirect())syncDirect();return;}
        if(next==='general'&&cards().length){status.textContent='Per tornare alle regole generiche, rimuovi prima tutti i profili individuali.';syncDirect();return;}
        direct.checked=false;if(enabled)enabled.checked=next==='limited';syncDirect();
      });
    }
    const standardTcp='80,443,465,587,993,995,5222,5228:5230,8883',standardUdp='123,443';
    const dreameTcp='80,443,465,587,993,995,5222,5228:5230,8883,19973';
    const dreameMqttTcp='80,443,465,587,993,995,1883,5222,5228:5230,8883,19973';
    const mqttTcp='80,443,465,587,993,995,1883,5222,5228:5230,8883';
    const presetUdp=card=>root.dataset.family!=='6'&&root.dataset.wgQuic==='1'&&!String(root.dataset.wgQuicExcept||'').split(',').map(x=>x.trim()).includes(fields(card)[0].value.trim())?'123':standardUdp;
    const allPorts='1:65535';
    function normalizeList(raw){return raw.trim().split(',').filter(x=>x&&x!=='-');}
    function selectControl(options){const s=document.createElement('select');for(const [v,t] of options){const o=document.createElement('option');o.value=v;o.textContent=t;s.append(o);}s.disabled=ro;return s;}
    function step(title){const el=document.createElement('section');el.className='iptm-wg-step';const h=document.createElement('h5');h.textContent=title;el.append(h);return el;}
    function labelControl(title,control){const l=document.createElement('label');l.append(document.createTextNode(title),control);return l;}
    function setupWizard(card){
      if(card.querySelector('[data-wg-wizard]'))return;
      const f=fields(card),grid=card.querySelector('.iptm-wg-grid'),picker=card.querySelector('.iptm-wg-picker');
      const flagRow=card.querySelector('.iptm-wg-flags'),old=card.querySelector('[data-wg-old-presets]');
      const manual=document.createElement('details');manual.className='iptm-wg-manual';const ms=document.createElement('summary');ms.textContent='Eccezioni e impostazioni manuali';manual.append(ms);
      // IP remains visible. Existing indexed fields must retain DOM order for serialization.
      const wizard=document.createElement('div');wizard.className='iptm-wg-wizard';wizard.dataset.wgWizard='1';
      const internet=step('1. Internet e app'),lan=step('2. Dispositivi LAN'),router=step('3. Servizi del router');
      const im=selectControl([['off','Nessun accesso'],['full','Internet completo TCP/UDP (consigliato per smartphone e domotica)'],['normal','Smartphone: web, posta, messaggistica e MQTT TLS'],['mqtt','IoT: smartphone + MQTT non cifrato (1883)'],...(root.dataset.family==='6'?[]:[['dreame','Domotica: smartphone + Dreame TCP 19973'],['dreame-mqtt','Domotica estesa: Dreame + MQTT 1883 (non cifrato)']]),['legacy','Tutti i protocolli (compatibilità)'],['custom','Porte personalizzate']]);im.dataset.wgInternetMode='1';internet.append(labelControl('Accesso Internet',im));
      const ipNote=document.createElement('p');ipNote.className='mut iptm-wg-summary';ipNote.dataset.wgInternetSummary='1';internet.append(ipNote);
      if(root.dataset.family!=='6'){
        const full=document.createElement('button');full.type='button';full.className='s';full.dataset.wgFullInternet='1';full.textContent='Abilita Internet completo per questo peer';full.disabled=ro;internet.append(full);
        const detail=document.createElement('p');detail.className='mut';detail.dataset.wgInternetValues='1';detail.setAttribute('aria-live','polite');internet.append(detail);
        const security=document.createElement('small');security.textContent='Internet completo: TCP e UDP 1–65535 verso destinazioni Internet consentite. Nessuna modifica alle porte locali, LAN, Docker, DNS, blacklist, blocco geografico, CrowdSec o policy globali. Non è un filtro per applicazione: consente anche porte non cifrate. Salva e applica con prova da LAN.';internet.append(security);
        full.addEventListener('click',()=>{
          if(ro||!direct?.checked||!enabled?.checked)return;
          f[6].checked=true;f[8].value=allPorts;f[9].value=allPorts;
          syncPorts(card);syncSubmittedProfile();
          status.textContent='Internet TCP/UDP completo impostato per '+(f[0].value.trim()||'questo peer')+'. Salva la bozza, poi applica con prova. Le altre autorizzazioni non sono state modificate.';
        });
      }
      const messaging=document.createElement('button');messaging.type='button';messaging.className='s';messaging.dataset.wgMessaging='1';messaging.textContent='Aggiungi TCP 5222 per messaggistica';messaging.disabled=ro;internet.append(messaging);
      messaging.addEventListener('click',()=>{if(ro||!f[6].checked)return;try{f[8].value=changePortList(f[8].value,[5222],false);syncPorts(card);status.textContent='TCP 5222 aggiunta al profilo Internet. Salva e applica mediante prova.';}catch(e){status.textContent=e.message;}});
      if(root.dataset.family!=='6'){
        const quick=document.createElement('button');quick.type='button';quick.className='s';quick.dataset.wgDreame='1';quick.textContent='Aggiungi TCP 19973 per Dreame';quick.disabled=ro;internet.append(quick);
        quick.addEventListener('click',()=>{if(ro||!f[6].checked)return;try{f[8].value=changePortList(f[8].value,[19973],false);syncPorts(card);status.textContent='TCP 19973 aggiunta. Per MQTT 1883 valuta una eccezione a destinazione singola. Salva e applica mediante prova.';}catch(e){status.textContent=e.message;}});
      }
      const lm=selectControl([['off','Nessun accesso'],['all','Tutte le porte TCP/UDP sulle reti scelte'],['custom','Solo porte personalizzate']]);lm.dataset.wgLanMode='1';lan.append(labelControl('Accesso alla LAN',lm));
      const nets=document.createElement('div');nets.className='iptm-wg-net-choices';nets.dataset.wgNetChoices='1';
      for(const opt of card.querySelectorAll('[data-wg-lan] option'))if(opt.value){const c=document.createElement('input');c.type='checkbox';c.value=opt.value;c.disabled=ro;c.dataset.wgNet='1';nets.append(labelControl(opt.textContent+' ',c));}
      const nh=document.createElement('small');nh.textContent='Spunta le reti da raggiungere. Se non ci sono porte personalizzate, la scelta abilita TCP e UDP su tutta la rete selezionata.';lan.append(nh,nets);const ln=document.createElement('p');ln.className='mut iptm-wg-summary';ln.dataset.wgLanSummary='1';lan.append(ln);
      const dns=document.createElement('input');dns.type='checkbox';dns.dataset.wgQuickDns='1';dns.disabled=ro;router.append(labelControl('DNS sul router (TCP/UDP 53) ',dns));
      if(direct){
        const discovery=document.createElement('input');discovery.type='checkbox';discovery.dataset.wgDiscovery='1';discovery.disabled=ro;
        router.append(labelControl('Discovery IoT locale (mDNS, SSDP, WS-Discovery) ',discovery));
        const hint=document.createElement('small');hint.dataset.wgDiscoveryHint='1';hint.textContent='Richiede il relay IPTM IoT Discovery installato via SSH. Autorizzazione dedicata ai gruppi discovery e alle risposte LAN, non a tutte le porte locali. Revocata quando si restringe o rimuove la LAN.';router.append(hint);
        discovery.addEventListener('change',()=>{
          if(discovery.checked&&!discoveryEligible(card)){status.textContent='Per discovery scegliere modalità esclusiva e accesso TCP/UDP completo a una LAN rilevata.';syncPorts(card);return;}
          if(discovery.checked&&!window.confirm('Autorizzare le richieste discovery del peer verso il relay della LAN? Il relay usa risposte unicast; non estende le altre autorizzazioni LAN.')){syncPorts(card);return;}
          f[10].value=discovery.checked?'1':'0';
          syncPorts(card);
        });
      }
      const rn=document.createElement('p');rn.className='mut iptm-wg-summary';rn.dataset.wgRouterSummary='1';router.append(rn);
      const extraHint=document.createElement('small');extraHint.textContent='Seleziona qui i servizi del gateway. Le spunte globali dei programmi non autorizzano automaticamente questo peer. Le porte dei dispositivi LAN e Internet si impostano nei rispettivi campi manuali.';router.append(extraHint);
      wizard.append(internet,lan,router);
      // Move existing UI into one disclosure, leaving indexed fields in original order.
      const first=grid.querySelector('[data-wg-field="0"]').closest('label');grid.before(first,wizard,manual);manual.append(grid);
      const lanRow=card.querySelector('[data-wg-add-lan]')?.closest('.ops');if(lanRow)manual.append(lanRow);
      // Keep local software permissions inside the router step, not under
      // an ambiguous target selector. LAN/Internet custom ports remain manual.
      if(picker){
        const scope=picker.querySelector('[data-wg-port-scope]');
        if(scope){scope.value='1';const label=scope.closest('label');if(label)label.hidden=true;}
        const heading=picker.querySelector('summary');if(heading)heading.textContent='Seleziona servizi locali del gateway';
        router.append(picker);picker.open=true;
      }
      manual.append(flagRow);const inetGrid=f[8].closest('.iptm-wg-grid');manual.append(inetGrid);
      if(old){old.hidden=true;manual.append(old);}
      const dnsButton=card.querySelector('[data-wg-dns]');if(dnsButton)dnsButton.hidden=true;
      const intro=card.querySelector(':scope > p.mut');if(intro)intro.hidden=true;
      for(const p of card.querySelectorAll(':scope > p.mut'))p.hidden=true;
      const only=card.querySelector('[data-wg-only-global]');if(only)only.checked=true;
      im.addEventListener('change',()=>{
        if(im.value==='off'){f[6].checked=false;f[8].value='';f[9].value='';}
        else if(['normal','mqtt','dreame','dreame-mqtt'].includes(im.value)){f[6].checked=true;f[8].value=({normal:standardTcp,mqtt:mqttTcp,dreame:dreameTcp,'dreame-mqtt':dreameMqttTcp})[im.value];f[9].value=presetUdp(card);}
        else if(im.value==='full'){f[6].checked=true;f[8].value=allPorts;f[9].value=allPorts;}
        else if(im.value==='legacy'){f[6].checked=true;f[8].value='*';f[9].value='*';}
        else {f[6].checked=true;manual.open=true;if(f[8].value==='*'){f[8].value='';f[9].value='';}f[8].focus();return;}
        syncPorts(card);syncSubmittedProfile();
      });
      lm.addEventListener('change',()=>{
        if(lm.value==='off'){f[3].value='';f[4].value='';f[5].value='';}
        else if(lm.value==='all'){
          if(!f[3].value.trim()){
            const available=[...nets.querySelectorAll('[data-wg-net]')];
            if(available.length===1)f[3].value=available[0].value;
            else {status.textContent='Seleziona almeno una rete LAN.';lm.value='custom';manual.open=true;return;}
          }
          f[4].value=allPorts;f[5].value=allPorts;
        }else {manual.open=true;f[4].focus();return;}
        syncPorts(card);
      });
      nets.addEventListener('change',ev=>{const el=ev.target;if(!el.matches('[data-wg-net]'))return;const list=normalizeList(f[3].value);const next=el.checked?[...new Set([...list,el.value])]:list.filter(x=>x!==el.value);if(next.length>8){el.checked=false;status.textContent='Massimo 8 reti.';return;}f[3].value=next.join(',');if(!next.length){f[4].value='';f[5].value='';}else if(!f[4].value&&!f[5].value){f[4].value=allPorts;f[5].value=allPorts;status.textContent='Rete selezionata: tutte le porte TCP/UDP. Per limitarle usa le eccezioni.';}syncPorts(card);});
      dns.addEventListener('change',()=>{try{const next=[1,2].map(i=>changePortList(f[i].value,[53],!dns.checked));f[1].value=next[0];f[2].value=next[1];}catch(e){status.textContent=e.message;}syncPorts(card);});
      // Existing direct profiles can select LAN->peer in manual; no new reverse grants by default.
      syncWizard(card);syncPorts(card);
    }
    function discoveryEligible(card){
      const f=fields(card),nets=normalizeList(f[3].value),detected=[...card.querySelectorAll('[data-wg-lan] option')].map(o=>o.value).filter(Boolean);
      return !!direct?.checked&&f[4].value===allPorts&&f[5].value===allPorts&&nets.filter(n=>detected.includes(n)).length===1;
    }
    function syncWizard(card){
      const w=card.querySelector('[data-wg-wizard]');if(!w)return;const f=fields(card);
      const im=w.querySelector('[data-wg-internet-mode]'),lm=w.querySelector('[data-wg-lan-mode]');
      im.value=!f[6].checked?'off':f[8].value==='*'&&f[9].value==='*'?'legacy':f[8].value===allPorts&&f[9].value===allPorts?'full':f[8].value===standardTcp&&f[9].value===presetUdp(card)?'normal':f[8].value===mqttTcp&&f[9].value===presetUdp(card)?'mqtt':root.dataset.family!=='6'&&f[8].value===dreameTcp&&f[9].value===presetUdp(card)?'dreame':root.dataset.family!=='6'&&f[8].value===dreameMqttTcp&&f[9].value===presetUdp(card)?'dreame-mqtt':'custom';
      const nets=normalizeList(f[3].value);lm.value=!nets.length?'off':f[4].value===allPorts&&f[5].value===allPorts?'all':'custom';
      for(const c of w.querySelectorAll('[data-wg-net]'))c.checked=nets.includes(c.value);
      const dns=w.querySelector('[data-wg-quick-dns]');try{dns.checked=!!parsePorts(f[1].value)?.has(53)&&!!parsePorts(f[2].value)?.has(53);}catch(e){dns.checked=false;}
      const discovery=w.querySelector('[data-wg-discovery]');if(discovery){if(!discoveryEligible(card)&&f[10].value==='1'){f[10].value='0';status.textContent='Discovery revocato: LAN completa o modalità esclusiva non più selezionata.';}discovery.checked=f[10].value==='1';discovery.disabled=ro||!discoveryEligible(card);} 
      w.querySelector('[data-wg-internet-summary]').textContent=!f[6].checked?'Internet disattivato':im.value==='full'?'TCP e UDP su tutte le porte verso Internet':im.value==='normal'?'Navigazione, posta, notifiche e MQTT TLS':im.value==='mqtt'?'Include MQTT 1883 non cifrato: usare solo se necessario':im.value==='dreame'?'Smartphone e Dreame TCP 19973':im.value==='dreame-mqtt'?'Dreame e MQTT 1883 non cifrato: preferire eccezioni a IP singoli':im.value==='legacy'?'Tutti i protocolli verso Internet':'Porte personalizzate (vedi eccezioni)';
      const full=w.querySelector('[data-wg-full-internet]');
      if(full){
        full.hidden=im.value==='full';full.disabled=ro||!direct?.checked||!enabled?.checked;
        full.title=full.disabled?'Richiede profili IPv4 attivi in modalità esclusiva.':'';
        const saved=decoded.find(parts=>parts[0]===f[0].value.trim());
        const savedMode=saved&&saved[6]==='1'?(saved.length===8?'legacy':saved[8]===allPorts&&saved[9]===allPorts?'full':'restricted'):'off';
        const savedLabel={full:'TCP/UDP completo',legacy:'tutti i protocolli (legacy)',restricted:'porte limitate',off:'disattivato / nuovo peer'}[savedMode];
        const detail=w.querySelector('[data-wg-internet-values]');
        detail.textContent='Configurazione caricata: '+savedLabel+'. Scelta nel modulo: '+(!f[6].checked?'Internet disattivato':'TCP '+(f[8].value||'—')+' · UDP '+(f[9].value||'—'))+'. Non indica lo stato del firewall attivo.';
      }
      const messaging=w.querySelector('[data-wg-messaging]');
      try{const tcp=parsePorts(f[8].value);messaging.hidden=!f[6].checked||tcp===null||tcp.has(5222);messaging.disabled=ro;}catch(e){messaging.hidden=true;}
      const dreame=w.querySelector('[data-wg-dreame]');
      if(dreame){try{const tcp=parsePorts(f[8].value);dreame.hidden=!f[6].checked||tcp===null||tcp.has(19973);}catch(e){dreame.hidden=true;}}
      if(f[6].checked&&root.dataset.family!=='6'){
        const ip=f[0].value.trim(),blocked=[];
        if(root.dataset.wgDot==='1'&&!String(root.dataset.wgDotExcept||'').split(',').map(x=>x.trim()).includes(ip))blocked.push('TCP/UDP 853 (DoT/DoQ)');
        if(root.dataset.wgQuic==='1'&&!String(root.dataset.wgQuicExcept||'').split(',').map(x=>x.trim()).includes(ip))blocked.push('UDP 443 (QUIC)');
        if(blocked.length)w.querySelector('[data-wg-internet-summary]').textContent+=' · Blocchi globali prevalenti: '+blocked.join(', ')+'.';
      }
      w.querySelector('[data-wg-lan-summary]').textContent=nets.length?nets.join(', ')+' · '+(lm.value==='all'?'TCP/UDP completi':'Porte personalizzate'):'Nessuna destinazione LAN';
      const summaryPorts=v=>v||'—';w.querySelector('[data-wg-router-summary]').textContent='TCP '+summaryPorts(f[1].value)+' · UDP '+summaryPorts(f[2].value);
    }
    root.dataset.wizardReady='1';for(const card of cards())setupWizard(card);syncDirect();
    const openPeer=root.querySelector('[data-wg-add-detected]');if(pick&&openPeer){openPeer.hidden=true;pick.addEventListener('change',()=>{if(pick.value){openPeer.click();pick.value='';}});}
    function revealInvalid(field){const detail=field.closest('details');if(detail)detail.open=true;field.focus();}
    // Keep the submitted scalar in sync even if an outer handler serializes
    // the form before its submit listener. Never rewrite a profile on load.
    function syncSubmittedProfile(){value.value=serialize();}
    for(const eventName of ['input','change','click'])root.addEventListener(eventName,syncSubmittedProfile);

    form.addEventListener('submit',event=>{
      if(event.defaultPrevented)return;
      const list=cards(), ips=new Set();
      for(const card of list){
        const f=fields(card),ip=f[0].value.trim();
        const parts=ip.split('.');
        const ipv6=root.dataset.family==='6';
        const invalid=(ipv6?(!/^[0-9a-f:]+$/i.test(ip)||!ip.includes(':')||ip==='::'):(parts.length!==4||parts.some(x=>! /^(0|[1-9][0-9]{0,2})$/.test(x)||Number(x)>255)||ip==='0.0.0.0'))||ips.has(ip); // backend checks canonical IPv6 and prefixes
        if(invalid){event.preventDefault();status.textContent='Indirizzo IP non valido o duplicato.';revealInvalid(f[0]);return;}
        ips.add(ip);
        if(f.slice(1,6).some(el=>/[|;\s]/.test(el.value.trim()))){event.preventDefault();status.textContent='Usare virgole per separare porte e reti, senza spazi o separatori di profilo.';revealInvalid(f[1]);return;}
        const a=f[8].value.trim(),b=f[9].value.trim();
        if(/[|;\s]/.test(a+b)||(a==='*')!==(b==='*')||(f[6].checked&&(!a||a==='-')&&(!b||b==='-'))){
          event.preventDefault();status.textContent='Specificare porte Internet valide o scegliere un profilo.';revealInvalid(f[8]);return;
        }
        if(Boolean(f[3].value.trim())!==Boolean(f[4].value.trim()||f[5].value.trim())){event.preventDefault();status.textContent='Destinazioni e porte inoltrate devono essere compilate insieme.';revealInvalid(f[3]);return;}
      }
      const result=serialize();if(result.length>8192){event.preventDefault();status.textContent='Dimensione complessiva dei profili eccessiva.';return;}
      value.value=result;
    });
  }
})();
