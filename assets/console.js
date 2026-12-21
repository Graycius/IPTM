/* IPTM – navigation and progressive UI only.
   Never changes a server action, security confirmation, or live firewall state. */
(()=>{
 'use strict';
 const doc=document;
 const $=s=>doc.querySelector(s);
 const norm=s=>String(s||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLocaleLowerCase('it');
 const matches=(text,query)=>query.split(/\s+/).filter(Boolean).every(word=>text.includes(word));
 // One controller for the drawer, menu filter and command palette.
 const side=$('#side'),burger=$('#burger'),layout=$('#app-layout'),backdrop=$('#navBackdrop');
 const menuInput=$('#ms'),menuOutput=$('#msResults');
 const mobile=window.matchMedia('(max-width:860px)');
 const groups=[...doc.querySelectorAll('#primary-menu details.mg')].map(element=>({
   element, title:norm(element.querySelector(':scope > summary')?.textContent),
   links:[...element.querySelectorAll('a.iptm-nav-link')].map(link=>({link,text:norm(link.dataset.label||link.textContent)}))
 }));
 let navChanging=false;
 function closeMenus(except=null){
   if(navChanging)return;
   navChanging=true;groups.forEach(g=>{if(g.element!==except)g.element.open=false;});navChanging=false;
 }
 groups.forEach(g=>g.element.addEventListener('toggle',()=>{
   if(g.element.open&&!menuInput?.value.trim())closeMenus(g.element);
 }));
 doc.addEventListener('pointerdown',e=>{if(!mobile.matches&&!menuInput?.value.trim()&&e.target instanceof Element&&!side?.contains(e.target))closeMenus();});
 doc.addEventListener('keydown',e=>{if(e.key==='Escape'&&!e.defaultPrevented&&!e.isComposing&&!mobile.matches&&side?.contains(doc.activeElement)&&!menuInput?.value.trim()&&!doc.querySelector('#iptm-command')?.open){const active=groups.find(g=>g.element.open);if(active){closeMenus();active.element.querySelector('summary')?.focus();}}});
 let savedGroups=null;
 function filterMenu(){
   const query=norm(menuInput?.value.trim());
   if(query&&!savedGroups)savedGroups=groups.map(g=>g.element.open);
   let count=0;
   groups.forEach((g,i)=>{
     let visibleCount=0;
     g.links.forEach(({link,text})=>{link.hidden=!!query&&!matches(g.title+' '+text,query);if(!link.hidden)visibleCount++;});
     count+=visibleCount;g.element.hidden=!!query&&!visibleCount;
     if(query)g.element.open=visibleCount>0;
     else if(savedGroups)g.element.open=savedGroups[i];
   });
   if(!query)savedGroups=null;
   if(menuOutput)menuOutput.textContent=query?(count?`${count} funzioni trovate`:'Nessuna funzione trovata'):'';
 }
 function drawerOpen(){return !!side?.classList.contains('open');}
 function setDrawer(open,restoreFocus=true){
   if(!side||!burger||!layout)return;
   open=!!open&&mobile.matches;
   side.classList.toggle('open',open);layout.classList.toggle('nav-open',open);
   burger.setAttribute('aria-expanded',String(open));
   burger.setAttribute('aria-label',open?'Chiudi il menu di navigazione':'Apri il menu di navigazione');
   if(backdrop)backdrop.hidden=!open;
   const main=$('#main-content');if(main)main.inert=open;
   if(open){side.setAttribute('role','dialog');side.setAttribute('aria-modal','true');}else{side.removeAttribute('role');side.removeAttribute('aria-modal');}
   const header=$('.iptm-masthead');if(header)header.inert=open;
   doc.querySelectorAll('.skip-link').forEach(link=>{link.inert=open;});
   if(open){if(!menuInput?.value.trim()&&!groups.some(g=>g.element.open))groups.find(g=>g.element.classList.contains('iptm-area-current'))?.element.setAttribute('open','');(menuInput||$('#iptm-drawer-close'))?.focus();}else if(restoreFocus&&mobile.matches)burger.focus();
 }
 burger?.addEventListener('click',()=>setDrawer(!drawerOpen()));
 backdrop?.addEventListener('click',()=>setDrawer(false));
 $('#iptm-drawer-close')?.addEventListener('click',()=>setDrawer(false));
 side?.addEventListener('click',e=>{if(e.target instanceof Element&&e.target.closest('a[href]')&&mobile.matches)setDrawer(false,false);});
 mobile.addEventListener('change',()=>{if(!mobile.matches){const wasOpen=drawerOpen();setDrawer(false,false);if(wasOpen)$('#primary-menu')?.focus();}});
 menuInput?.addEventListener('input',filterMenu);
 menuInput?.addEventListener('keydown',e=>{if(e.key==='Escape'&&menuInput.value){e.preventDefault();e.stopPropagation();menuInput.value='';filterMenu();}});
 $('.skip-navigation')?.addEventListener('click',e=>{e.preventDefault();if(mobile.matches)setDrawer(true);else $('#primary-menu')?.focus();});
 doc.addEventListener('keydown',e=>{
   if(e.defaultPrevented||e.isComposing||$('#iptm-command')?.open)return;
   if(e.key==='Escape'&&drawerOpen()){e.preventDefault();setDrawer(false);return;}
   if(e.key==='Tab'&&mobile.matches&&drawerOpen()){
     const items=[...side.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),summary')].filter(el=>el.getClientRects().length&&!el.closest('[hidden]'));
     if(!items.length)return;
     const first=items[0],last=items.at(-1),outside=!side.contains(doc.activeElement);
     if(e.shiftKey&&(doc.activeElement===first||outside)){e.preventDefault();last.focus();}
     else if(!e.shiftKey&&(doc.activeElement===last||outside)){e.preventDefault();first.focus();}
   }
   // No unmodified character shortcuts: preserve typing and assistive technology commands.
 });
 const dialog=$('#iptm-command');
 const search=$('#iptm-command-input');
 const results=$('#iptm-command-results');
 const targets=[...doc.querySelectorAll('#primary-menu a.iptm-nav-link,#iptm-secondary-index a.iptm-nav-link')].map(a=>({
   href:a.getAttribute('href'),
   label:a.querySelector('span:last-child')?.textContent.trim()||a.textContent.trim(),
   icon:a.querySelector('.iptm-nav-icon svg')?.cloneNode(true) || a.querySelector('.iptm-nav-icon')?.textContent || '•',
   group:a.closest('details')?.querySelector('summary>span:nth-child(2)')?.textContent.trim()||'',
   keywords:a.dataset.label||a.textContent,
 })).filter(x=>typeof x.href==='string'&&/^\?p=[a-z0-9_-]+$/.test(x.href));
 // Use the rendered session form, including its CSRF field and submit handlers.
 const logout=$('form.iptm-logout .iptm-logout-button');
 if(logout)targets.push({label:'Esci',group:'Sessione',keywords:'logout disconnetti',icon:'↪',
   activate:()=>{if(window.confirm('Uscire da IPTM?')){close();logout.click();}}});
 targets.forEach(x=>x.searchText=norm(x.label+' '+x.group+' '+x.keywords+' '+(x.href||'').slice(3)));
 let selected=0, matched=[],opener=null;
 function render(){
   if(!results)return;
   const q=norm(search?.value?.trim());
   const all=targets.filter(x=>!q||matches(x.searchText,q));
   matched=all.slice(0,40);
   const count=$('#iptm-command-count');if(count)count.textContent=all.length>40?'40 di '+all.length:all.length+' risultati';
   selected=0;results.replaceChildren();
   if(!matched.length){search?.removeAttribute('aria-activedescendant');const empty=doc.createElement('div');empty.className='iptm-command-empty';empty.textContent='Nessuna funzione corrisponde alla ricerca';results.append(empty);return;}
   matched.forEach((item,i)=>{
     const a=doc.createElement(item.activate?'button':'a');
     if(item.activate){a.type='button';a.addEventListener('click',item.activate);}else a.href=item.href;
     a.className='iptm-command-result'+(i===0?' is-active':'');
     a.tabIndex=-1;a.id='iptm-command-option-'+i;a.setAttribute('role','option');a.setAttribute('aria-selected',i===0?'true':'false');
     const sym=doc.createElement('span');if(typeof item.icon==='string')sym.textContent=item.icon;else sym.append(item.icon.cloneNode(true));sym.setAttribute('aria-hidden','true');
     const detail=doc.createElement('div'),title=doc.createElement('b'),sub=doc.createElement('small');
     title.textContent=item.label;sub.textContent=item.group;detail.append(title,sub);
     const arrow=doc.createElement('span');arrow.textContent='↗';arrow.setAttribute('aria-hidden','true');
     a.append(sym,detail,arrow);results.append(a);
   });
   search?.setAttribute('aria-activedescendant','iptm-command-option-0');
 }
 function select(index){
   const links=[...results.querySelectorAll('.iptm-command-result')];if(!links.length)return;
   selected=(index+links.length)%links.length;
   links.forEach((a,i)=>{a.classList.toggle('is-active',i===selected);a.setAttribute('aria-selected',i===selected?'true':'false');});
   links[selected].scrollIntoView({block:'nearest'});
   search?.setAttribute('aria-activedescendant',links[selected].id);
 }
 function open(){
   if(!dialog||!dialog.showModal)return;
   if(!dialog.open){opener=drawerOpen()?burger:doc.activeElement;if(drawerOpen())setDrawer(false,false);dialog.showModal();}
   search?.setAttribute('role','combobox');
   search?.setAttribute('aria-controls','iptm-command-results');
   search?.setAttribute('aria-expanded','true');
   search?.setAttribute('aria-autocomplete','list');
   if(search){search.value='';render();search.focus();}
 }
 function close(){dialog?.open&&dialog.close();}
 $('#iptm-open-search')?.addEventListener('click',open);
 $('#iptm-command-close')?.addEventListener('click',close);
 doc.querySelectorAll('[data-open-command]').forEach(button=>button.addEventListener('click',open));
 search?.addEventListener('input',render);
 search?.addEventListener('keydown',e=>{
   if(e.isComposing)return;
   if(e.key==='Escape'){e.preventDefault();close();return;}
   if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();select(selected+(e.key==='ArrowDown'?1:-1));}
   if(e.isComposing)return;
   if(e.key==='Home'&&e.ctrlKey&&matched.length){e.preventDefault();select(0);}
   if(e.key==='End'&&e.ctrlKey&&matched.length){e.preventDefault();select(matched.length-1);}
   if(e.key==='Enter'&&matched[selected]){
     e.preventDefault();
     const item=matched[selected];
     if(item.activate)item.activate();else location.assign(item.href);
   }
 });
 dialog?.addEventListener('click',e=>{if(e.target===dialog)close();});
 dialog?.addEventListener('close',()=>{search?.setAttribute('aria-expanded','false');search?.removeAttribute('aria-activedescendant');if(opener?.isConnected&&opener.getClientRects().length)opener.focus();else $('#iptm-open-search')?.focus();opener=null;});
 doc.addEventListener('keydown',e=>{
   if(e.defaultPrevented||e.isComposing||e.altKey)return;
   if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&dialog?.showModal){e.preventDefault();open();}
 });
 // Improve large editable forms with coherent visual focus, leaving all submit actions intact.
 doc.addEventListener('change',e=>{
   const el=e.target;
   if(!(el instanceof HTMLInputElement)||!['checkbox','radio'].includes(el.type))return;
   const host=el.closest('.sc,.iptm-dscp-option,.iptm-domain-source');
   if(host)host.classList.toggle('is-selected',el.checked);
 });
})();
