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
  document.addEventListener('click',event=>{
    const button=event.target instanceof Element?event.target.closest('[data-iptm-bulk]'):null;
    if(!button||button.disabled||!Object.hasOwn(bulkActions,button.dataset.iptmBulk))return;
    const [selector,value,scope]=bulkActions[button.dataset.iptmBulk];
    const root=scope==='page'?document.getElementById('iptm-page-body'):button.closest(scope==='card'?'.card':'form');
    if(!root)return;
    for(const box of root.querySelectorAll(selector))if(!box.disabled)box.checked=value;
    button.dispatchEvent(new Event('iptm:selection-change',{bubbles:true}));
  });
  document.addEventListener('submit',event=>{
    const form=event.target;
    if(!(form instanceof HTMLFormElement)||event.defaultPrevented)return;
    const message=event.submitter?.dataset.iptmConfirm||form.dataset.iptmConfirm;
    if(message&&!window.confirm(message)){event.preventDefault();event.stopImmediatePropagation();}
  },true);
  const attachmentActions=new Set(['policy_export','dns_pihole_export','dns_bundle_export']);
  const isAttachment=(form,submitter)=>attachmentActions.has(submitter?.name==='action'?submitter.value:form.querySelector('input[name="action"]')?.value);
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
