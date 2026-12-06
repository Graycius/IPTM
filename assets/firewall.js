(function(){
const $=s=>document.querySelector(s);
// countdown rollback
const cd=$('#cd');if(cd){const u=Number(cd.dataset.until);if(Number.isFinite(u)&&u>0){let timer;const t=()=>{const r=u-Math.floor(Date.now()/1000);cd.textContent=Math.max(r,0);if(r<=0){clearInterval(timer);const banner=cd.closest('.iptm-transaction-banner');const confirm=banner?.querySelector('input[name=action][value=confirm]')?.form?.querySelector('button[type=submit],button:not([type])');if(confirm)confirm.disabled=true;const healthConfirm=banner?.querySelector('a.g');if(healthConfirm)healthConfirm.hidden=true;if(banner&&!banner.querySelector('[data-iptm-expiry]')){const status=document.createElement('span');status.dataset.iptmExpiry='1';status.setAttribute('role','status');status.textContent='Prova scaduta. Verifica il ripristino.';const reload=document.createElement('a');reload.className='btn s';reload.href=location.href;reload.textContent='Aggiorna stato';banner.append(status,reload);}}};timer=setInterval(t,1000);t();}else{cd.textContent='n/d';}}
const MODEL=window.MODEL||{};
const esc=s=>String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const SN={'limit':'-m limit --limit 10/min --limit-burst 20','hashlimit (per sorgente)':'-m hashlimit --hashlimit-name nome --hashlimit-mode srcip --hashlimit-upto 10/sec --hashlimit-burst 20','connlimit (max connessioni)':'-m connlimit --connlimit-above 10 --connlimit-mask 32','recent (anti brute-force)':'-m recent --name nome --update --seconds 60 --hitcount 15','ipset':'-m set --match-set nome src','commento':'-m comment --comment "testo"','tipo indirizzo':'-m addrtype --dst-type MULTICAST','MAC sorgente':'-m mac --mac-source AA:BB:CC:DD:EE:FF','intervallo IP':'-m iprange --src-range 192.168.1.10-192.168.1.50','orario':'-m time --timestart 08:00 --timestop 18:00 --weekdays Mon,Tue,Wed,Thu,Fri','stringa nel payload':'-m string --string "testo" --algo kmp','flag TCP':'--tcp-flags SYN,RST SYN','solo SYN':'--syn','tipo ICMP':'--icmp-type echo-request','utente (OUTPUT)':'-m owner --uid-owner 1000','lunghezza':'-m length --length 0:28','TTL':'-m ttl --ttl-eq 1','mark':'-m mark --mark 1','tipo pacchetto':'-m pkttype --pkt-type broadcast'};
const sn=$('#snip');if(sn){for(const k in SN){const o=document.createElement('option');o.value=SN[k];o.textContent=k;sn.appendChild(o);}sn.onchange=()=>{if(sn.value){const e=$('#extra');e.value=(e.value.trim()+' '+sn.value).trim();sn.selectedIndex=0;}};}
const TH={ACCEPT:['','Accetta e termina la valutazione.'],DROP:['','Scarta in silenzio (il mittente va in timeout).'],REJECT:['--reject-with tcp-reset','Rifiuta avvisando il mittente. Valori: icmp-port-unreachable, tcp-reset, icmp-host-prohibited…'],LOG:['--log-prefix "IPT: " --log-level 4','Scrive nel log del kernel e CONTINUA con la regola dopo.'],RETURN:['','Esce dalla catena corrente.'],DNAT:['--to-destination 192.168.1.10:8080','Solo nat PREROUTING/OUTPUT: cambia la destinazione.'],SNAT:['--to-source 203.0.113.5','Solo nat POSTROUTING: IP sorgente fisso.'],MASQUERADE:['','Solo nat POSTROUTING: usa l\'IP dell\'interfaccia di uscita.'],REDIRECT:['--to-ports 8080','nat: reindirizza a una porta locale.'],TCPMSS:['--clamp-mss-to-pmtu','mangle FORWARD: adatta la MSS.'],MARK:['--set-mark 1','mangle: marca il pacchetto.'],CT:['--notrack','raw: esclude dal connection tracking.'],NOTRACK:['','raw: esclude dal tracking (kernel vecchi).']};
const ft=$('#f_t'),fc=$('#f_c'),tg=$('#tgt'),ps=$('#posSel');
function chainsOf(t){return Object.keys(MODEL[t]||{});}
function setOptions(select,values,selected){
 // textContent is required here: chain names are configuration, not HTML.
 select.replaceChildren();
 for(const value of values){const opt=new Option(value,value,false,value===selected);select.add(opt);}
}
function fillAll(first){
 if(!ft||!fc||!tg||!ps)return;
 const t=ft.value;const all=chainsOf(t),old=first!==false?fc.dataset.cur:fc.value;
 setOptions(fc,old&&!all.includes(old)?[old,...all]:all,old);
 const std=Object.keys(TH),cust=all.filter(c=>!['INPUT','FORWARD','OUTPUT','PREROUTING','POSTROUTING'].includes(c));
 const cur=tg.dataset.cur;
 tg.replaceChildren(new Option('(nessuna azione: solo contatore)',''));
 const actions=document.createElement('optgroup');actions.label='Azioni';
 for(const value of std)actions.append(new Option(value,value));
 const chains=document.createElement('optgroup');chains.label='Salta a catena';
 for(const value of cust)chains.append(new Option(value,value));
 tg.append(actions,chains);
 if(cur&&![...tg.options].some(o=>o.value===cur))tg.add(new Option(cur,cur));
 if(first!==false)tg.value=cur||'ACCEPT';
 hint();fillPos();
}
function hint(){const h=TH[tg.value];$('#thint').textContent=h?h[1]:(tg.value?'Salta alla catena «'+tg.value+'»; se non decide, torna qui.':'');}
function fillPos(){
 if(!ft||!fc||!ps)return;
 const list=(MODEL[ft.value]||{})[fc.value]?.r||[];
 ps.replaceChildren();
 if(ps.dataset.edit==='1')ps.add(new Option('Mantieni la posizione attuale','keep'));
 ps.add(new Option('In fondo (prima dell’eventuale regola finale «catch-all»)','smart'));
 ps.add(new Option('In cima','start'));
 ps.add(new Option('In fondo assoluto','last'));
 for(const item of list){
  const n=String(item[0]);const label=String(item[1]);
  ps.add(new Option('Prima della regola #'+n+': '+label.slice(0,90),n));
 }
}
if(ft){ft.onchange=()=>fillAll(false);fc.onchange=fillPos;tg.onchange=hint;fillAll(true);
 const tu=$('#tuse');if(tu)tu.onclick=e=>{e.preventDefault();const h=TH[tg.value];if(h)document.querySelector('[name=targs]').value=h[0];};}

})();
