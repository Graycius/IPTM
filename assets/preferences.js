// Operational selections belong to the current document, not shared browser storage.
(() => {
 'use strict';
 try {
  const store=window.localStorage;
  for(let i=store.length-1;i>=0;i--){
   const key=store.key(i);
   if(key&&(key.startsWith('iptm-ui-picks-v2:')||key.startsWith('iptm:antidpi:import-flags:')||key.startsWith('iptm:antidpi:imported-token:')))store.removeItem(key);
  }
 }catch(_){/* Storage may be disabled; no operational state is persisted. */}
})();
