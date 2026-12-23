def bind(_mg_context316):

    def e(s):
        return _mg_context316.html.escape(str(s), quote=True)
    _mg_context316.e = e

    def csrf():
        return f'<input type="hidden" name="csrf" value="{_mg_context316.CSRF.get()}">'
    _mg_context316.csrf = csrf

    def btn(action, label):
        return f'<button name="action" value="{action}">{_mg_context316.e(label)}</button>'
    _mg_context316.btn = btn
    _mg_context316.CSS = '*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font:15px/1.6 system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#14263d}header{background:#102944;color:white;border-bottom:3px solid #21b8a6}.nav{max-width:1120px;margin:auto;padding:16px 24px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.brand{display:flex;align-items:center;gap:12px;font-size:21px;font-weight:750;line-height:1.15}.brand small{display:block;color:#a8c8dd;font-size:11px;letter-spacing:1.2px;margin-top:5px}.mark{background:#21b8a6;color:#102944;border-radius:12px;padding:8px 13px;font-size:24px}nav{display:flex;gap:18px;flex-wrap:wrap}nav a{color:white;text-decoration:none;font-weight:650}nav a:hover{text-decoration:underline}main{max-width:1120px;margin:auto;padding:26px 24px}.hero{background:linear-gradient(120deg,#153f65,#075d67);color:white;padding:28px 32px;border-radius:19px;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}.hero h1{font-size:clamp(28px,5vw,39px);line-height:1.15;margin:7px 0}.hero p{margin:0;color:#d4edf3}.eyebrow{font-size:11px;font-weight:750;letter-spacing:2px;color:#8ce7dc}.pill{display:inline-block;background:#e1f6ef;color:#075b50;border-radius:99px;padding:6px 12px;font-size:12px;font-weight:750}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0 0}.metric,section{background:white;border:1px solid #dce5ed;border-radius:15px;box-shadow:0 3px 14px #14324b09}.metric{padding:16px 19px}.metric span{display:block;color:#52667c;font-size:13px;font-weight:650}.metric strong{display:block;color:#123c61;font-size:31px;line-height:1.3}.tiny{font-size:12px}section{padding:24px;margin:18px 0;scroll-margin-top:12px}h1,h2,h3{line-height:1.25}h2{font-size:22px;margin:0 0 12px}h3{margin:0;font-size:18px}.account-title{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}article{padding:15px;background:#f7fafc;border:1px solid #dde7ef;border-radius:12px;margin:10px 0}article p{overflow-wrap:anywhere}hr{display:none}label{display:block;margin:10px 0;font-weight:600}input:not([type=checkbox]),select{display:block;width:100%;margin-top:5px;border:1px solid #9aabba;border-radius:8px;padding:12px;font:inherit;background:white;color:#14263d}input[type=checkbox]{width:17px;height:17px;vertical-align:middle;accent-color:#076b68}button{border:0;border-radius:8px;background:#075d75;color:white;font:inherit;font-weight:700;padding:10px 15px;margin:4px 5px 4px 0;cursor:pointer}button:hover{background:#123d60}.btn{display:inline-block;border-radius:8px;background:#075d75;color:white;font:inherit;font-weight:700;padding:10px 15px;text-decoration:none}.btn:hover{background:#123d60}button[value=delete]{background:#9e2838}button[value=simulate],button[value=pause],button[value=rescan]{background:#e2ebf3;color:#193e5e}button:focus-visible,input:focus-visible,select:focus-visible,a:focus-visible{outline:3px solid #bd7900;outline-offset:3px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:11px;border-bottom:1px solid #dce5ed;overflow-wrap:anywhere}th{background:#eef4f8;color:#28445d}.scroll{overflow:auto}.muted{color:#4d6177}.warning{background:#fff3d4;color:#754800;padding:12px;border-left:4px solid #b3790b;border-radius:7px}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:0 18px}.step{color:#075d75;font-weight:750;font-size:13px;text-transform:uppercase;letter-spacing:1px}footer{color:#52667c;text-align:center;padding:18px;font-size:12px}.login{width:100%;max-width:475px;margin:clamp(8px,6vh,60px) auto;padding:clamp(18px,4vw,32px);min-width:0;overflow-wrap:anywhere}.login input:not([type=hidden]){min-width:0;min-height:44px}.login .brand{flex-wrap:wrap}.login button{min-height:46px}.login .qr{max-width:100%;height:auto;aspect-ratio:1}.login h1{font-size:30px}.login button{width:100%;margin-top:12px}.secret{display:block;font:16px monospace;overflow-wrap:anywhere;background:#eef4f8;padding:12px;border-radius:8px}.qr{display:block;width:200px;height:200px;margin:14px auto}.login a{color:#075d75}@media(max-width:600px){main{padding:14px}.nav{padding:14px}.hero,section{padding:19px}.fields{grid-template-columns:1fr}nav{gap:12px;font-size:13px}.metrics{grid-template-columns:repeat(2,1fr)}article button{width:100%}}'
    _mg_context316.CSS += ' nav a{padding:5px 0}main{overflow-wrap:anywhere}input[type=hidden]{display:none!important}.scroll{max-width:100%}.toolbar a.btn{color:white}button,.btn{min-height:44px}input[type=checkbox]{min-width:20px;min-height:20px}table td:first-child label{margin:0} @media(max-width:600px){.hero h1{font-size:28px}.metric strong{font-size:24px}.row-actions{gap:8px}table{min-width:480px}}'
    _mg_context316.CSS += '\n:root{color-scheme:light}body{overflow-wrap:anywhere}button,.btn{min-height:44px}input[type=hidden]{display:none!important}input[type=checkbox]{width:20px;height:20px}textarea:focus-visible,summary:focus-visible{outline:3px solid #9a6200;outline-offset:3px}a.btn,.toolbar a.btn{color:white}a.btn:visited{color:white}nav a{padding:5px 2px;min-height:44px;display:inline-flex;align-items:center}main,article,section,.metric{min-width:0}table th{font-weight:700}pre{max-width:100%;overflow:auto}@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}@media(max-width:360px){.metrics{grid-template-columns:1fr}section{padding:14px}.hero{padding:18px}}'
    _mg_context316.CSS += '\n.scan-scroll{max-width:100%;overflow-x:auto;overscroll-behavior-x:contain}.scan-table{min-width:920px;table-layout:auto}.scan-table th,.scan-table td{overflow-wrap:normal;word-break:normal;vertical-align:top}.scan-table th:first-child,.scan-table td:first-child{min-width:150px;overflow-wrap:anywhere}.scan-table th:nth-child(8),.scan-table td:nth-child(8){min-width:220px;overflow-wrap:anywhere}.scan-table th:nth-child(9),.scan-table td:nth-child(9){min-width:165px}.scan-scroll:focus-visible{outline:3px solid #9a6200;outline-offset:3px}@media(max-width:600px){.scan-scroll{padding-bottom:8px}.scan-scroll .scan-table{min-width:0;display:block;width:100%}.scan-table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}.scan-table tbody{display:block}.scan-table tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 12px;border:1px solid #dce5ed;border-radius:10px;padding:10px;margin:10px 0;background:white}.scan-table td,.scan-table td:nth-child(8),.scan-table td:nth-child(9),.scan-table td:first-child{min-width:0;overflow-wrap:anywhere;padding:8px 0}.scan-table td:before{content:attr(data-label);display:block;font-weight:700;color:#28445d;font-size:12px}.scan-table td:first-child,.scan-table td:nth-child(8),.scan-table td:nth-child(9){grid-column:1/-1}.scan-table td:last-child{border:0}}'
    _mg_context316.CSS += '\nbutton:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #d97706;outline-offset:3px}article form button,.toolbar .btn{margin:4px 4px 4px 0}.account-title{gap:12px;flex-wrap:wrap}@media(max-width:600px){article form button{width:100%;margin:4px 0}article p .btn{display:block;width:100%;margin:6px 0;text-align:center}.qdetails{overflow-wrap:anywhere}}'
    _mg_context316.CSS += '\n/* 2.9.3: shared console design, responsive and self-contained. */\n:root{--ink:#172b42;--muted:#4e6479;--line:#d8e2eb;--accent:#087b78;--nav:#102d45;--soft:#eef4f7}\nbody{background:#edf3f7;color:var(--ink);font-size:15px;line-height:1.55}header{background:var(--nav);border-bottom:0}.nav{max-width:1440px;padding:14px 28px;display:block}.brand{font-size:20px;letter-spacing:-.3px}.brand small{letter-spacing:1px;color:#b8d5e0}.mark{background:#b4eee4;color:#123b48;padding:6px 11px}.brand a{color:inherit;text-decoration:none}.nav-top{display:flex;justify-content:space-between;align-items:center;gap:12px}.nav-top form{margin:0}.nav-top button{background:transparent;border:1px solid #8da7b7;color:#fff;padding:6px 13px;margin:0}.nav nav{display:flex;gap:5px 8px;margin-top:12px;flex-wrap:wrap}.nav nav a{padding:9px 13px;border-radius:8px;line-height:1.25;color:#e3edf3;font-size:14px}.nav nav a[aria-current=page]{background:#d7f0eb;color:#153a48;text-decoration:none}.nav nav a:hover{background:#35556b;text-decoration:none}.nav nav a[aria-current=page]:hover{background:#d7f0eb}.skip{position:absolute;left:8px;top:-100px;background:#fff;color:#123b48;padding:12px;z-index:10}.skip:focus{top:8px}main{max-width:1440px;padding:24px 28px}.hero{background:#fff;color:var(--ink);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:none}.hero h1{font-size:clamp(26px,4vw,36px);letter-spacing:-.8px}.hero p{color:var(--muted);max-width:70ch}.hero .eyebrow{color:#08665f;letter-spacing:1.3px}.hero .btn{white-space:normal}.metrics{gap:10px;margin:14px 0;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}.metric{padding:15px;border-radius:12px;box-shadow:none}.metric span{font-size:12px;color:var(--muted)}.metric strong{font-size:29px;font-variant-numeric:tabular-nums;letter-spacing:-.5px}.metric a{color:var(--ink);font-size:12px;display:inline-block;margin-top:5px}.metric a:focus-visible{outline:3px solid #9a6200}.metric small{display:block;color:var(--muted);font-size:12px}.status-strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:16px 0}.status-strip a{color:#23455f;background:#fff;border:1px solid var(--line);padding:12px 14px;border-radius:10px;text-decoration:none;font-weight:650}.status-strip a:hover{text-decoration:underline}.status-strip strong{display:block;font-size:21px;color:#123c61}.status-strip .needs-action{border-left:4px solid #a86a09}.section-head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}.section-head h2{margin:0}section{border-radius:14px;box-shadow:none;padding:22px}article{background:#fff;border-radius:12px;padding:16px;border:1px solid var(--line)}.account-title h3{font-size:19px;letter-spacing:-.2px}.state{display:inline-block;padding:4px 10px;border-radius:7px;background:#e8eef5;color:#26435b;font-weight:700;font-size:12px}.state-good{background:#dff3ea;color:#075941}.state-warn{background:#fff0d3;color:#704600}.state-muted{background:#edf1f4;color:#425b70}.account-facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin:12px 0}.account-facts div{background:#f0f5f8;border-radius:8px;padding:10px;overflow-wrap:anywhere}.account-facts span{display:block;font-size:12px;color:var(--muted)}.account-facts strong{font-size:14px}.account-status{padding:10px 12px;border-left:3px solid #7b99ae;background:#f1f5f8;margin:10px 0}.account-status.needs-action{border-color:#b7791f;background:#fff6e2}details{margin-top:10px}summary{cursor:pointer;font-weight:700;color:#245069;padding:9px 0}details[open]>summary{margin-bottom:5px}form.action-panel{border-top:1px solid var(--line);padding-top:12px}.toolbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.btn,button{background:#075d75;line-height:1.35;border-radius:8px}.btn.secondary,button[value=simulate],button[value=pause],button[value=rescan],button[value=detect_junk],button[value=learn-ham],button[value=sync-stop]{background:#e5edf3;color:#1b405b}.btn.secondary:visited{color:#1b405b}.btn.secondary:hover{background:#d4e4ee;color:#15364d}button[value=delete],button[value=cancel]{background:#942c3c;color:white}button[value=activate_history],button[value=report-spam],button[value=restore-ham]{background:#075d75}table th{font-size:12px;letter-spacing:.15px}table td{font-variant-numeric:tabular-nums}table tbody tr:nth-child(even){background:#f8fafc}.scroll{border:1px solid var(--line);border-radius:9px}.scroll:focus-visible{outline:3px solid #9a6200;outline-offset:3px}.scan-table{min-width:920px}.filter-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;align-items:end}.filter-form label{margin:0}.filter-form button{margin:0}.empty-state{border:1px dashed #b6c8d7;border-radius:10px;padding:18px;color:var(--muted)}.pager{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:16px}.console-heading h1{font-size:clamp(26px,4vw,35px);letter-spacing:-.7px}.console-heading .muted{max-width:85ch}.qcard .row-actions{border-top:1px solid var(--line);padding-top:8px}.qcard .qdetails{margin:5px 0}.login{margin-top:clamp(12px,8vh,85px);border:1px solid var(--line);box-shadow:0 6px 30px #17314b10}.login h1{letter-spacing:-.5px}.login .brand{color:#123c61}\n@media(max-width:600px){main{padding:14px 12px}.nav{padding:12px}.nav nav{gap:4px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.nav nav a{font-size:13px;padding:8px 10px;min-height:44px}.hero,section{padding:16px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{padding:12px}.metric strong{font-size:25px}.status-strip{grid-template-columns:repeat(2,minmax(0,1fr))}.status-strip a{padding:10px}.account-facts{grid-template-columns:repeat(2,minmax(0,1fr))}.account-facts div{padding:8px}.filter-form{grid-template-columns:1fr}.scan-table{min-width:0}.toolbar .btn{flex:1;text-align:center}.nav-top button{min-width:72px}article{padding:12px}.row-actions button{width:100%}.pager .btn{min-width:100px}}\n@media(max-width:350px){.status-strip,.account-facts{grid-template-columns:1fr}.nav nav a{font-size:12px}}\n'
    _mg_context316.CSS += '\n@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{animation-duration:0.01ms!important;transition-duration:0.01ms!important}} input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid #925300;outline-offset:2px}.scroll{overscroll-behavior-inline:contain}\n.nav-more{margin:0;position:relative}.nav-more summary{padding:10px 12px;color:#e3edf3;font-size:14px;min-height:44px;border-radius:8px}.nav-more[open]>summary{margin:0;background:#35556b}.nav-extra{display:flex;flex-wrap:wrap;gap:4px;padding-top:5px}.nav-more[open]{flex-basis:100%}.pager a.btn.secondary,.toolbar a.btn.secondary{color:#1b405b}.pager{color:var(--ink)}.settings-panel{max-width:860px}.settings-panel form{max-width:680px}.settings-panel hr{display:block;border:0;border-top:1px solid var(--line);margin:24px 0}.wizard-panel .brand{display:none}@media(max-width:600px){.nav-more{grid-column:1/-1}.nav-more summary{font-size:13px}.nav-extra{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.nav-top .brand small{font-size:10px}.nav-top button{min-width:60px}.settings-panel{padding:14px}}'

    _mg_context316.CSS += "[hidden]{display:none!important}.toolbar>a:not(.btn){display:inline-flex;align-items:center;min-height:32px;padding:4px 6px}.bulk-toolbar{position:sticky;top:0;z-index:5;background:#fff;border:1px solid #c5d6e0;border-radius:10px;padding:8px 10px;margin:6px 0 12px;box-shadow:0 3px 8px #14263d12}.bulk-toolbar label{display:inline-flex;align-items:center;gap:6px;margin:4px 10px 4px 0;font-size:13px}.bulk-selection,.bulk-buttons{display:flex;align-items:center;flex-wrap:wrap;gap:6px}.bulk-selection span{font-size:13px;font-weight:650}.bulk-buttons button,.bulk-toolbar button{font-size:13px;margin:2px 0;padding:7px 10px;min-height:32px}.bulk-toolbar p{margin:4px 0}.bulk-toolbar summary{cursor:pointer;color:#075d75;font-weight:650;font-size:13px}.bulk-toolbar button:disabled{background:#e5ebf0;color:#46596b;cursor:not-allowed;opacity:1}.bulk-toolbar .bulk-danger:not(:disabled){background:#9e2838}.bulk-selected td{background:#e4f2f5!important}.bulk-fixed{position:sticky;top:0;z-index:5}.bulk-fixed .bulk-toolbar{position:static}.bulk-toolbar input[type=checkbox]{width:22px;height:22px}.bulk-toolbar [data-count]{color:#28445d}@media(max-width:600px){.bulk-toolbar,.bulk-fixed{position:sticky;top:0;max-height:45vh;overflow:auto}.bulk-fixed .bulk-toolbar{position:static;max-height:none;overflow:visible}.bulk-buttons button{flex:1 1 auto;min-width:0}.bulk-toolbar{padding:7px}.bulk-toolbar label{margin:3px 0}}"

    _mg_context316.CSS += """
    .nav nav{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
    .nav nav a,.nav-more summary{display:flex;align-items:center;min-height:44px}
    .nav-more[open]{flex:1 0 100%}
    .nav-more .nav-extra{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,215px),1fr));gap:16px;padding:12px 0}
    .nav-extra .nav-group{display:flex;flex-direction:column;align-items:stretch;min-width:0}
    .nav-extra strong{padding:6px 12px;color:#b9e5e3;font-size:.95rem}
    .nav .nav-extra a{color:#f4fafc;padding:6px 12px;line-height:1.35}
    .nav a[aria-current=page]{background:#e2f5f2;color:#123445}
    .nav a:hover,.nav summary:hover{background:#234e69;color:white}
    .nav .nav-more{padding:0;border:0;background:transparent}
    .nav summary:after{content:"";width:7px;height:7px;border:solid currentColor;border-width:0 2px 2px 0;transform:rotate(45deg);margin:0 3px 4px 11px}
    .nav details[open] summary:after{transform:rotate(225deg);margin-bottom:-2px}
    .mg-help,.mg-history,.mg-online{color:#163b50;background:#fff;border:1px solid #ccdce5;border-radius:10px;margin:12px 0 18px;padding:0 18px}
    :is(.mg-help,.mg-history,.mg-online)>summary{font-weight:650;cursor:pointer;padding:13px 0;color:#125e60}
    .mg-help{background:#f6fafb}.mg-help p,.mg-update p,.console-heading p{max-width:74ch}
    .mg-help p{margin:0 0 16px}.mg-help a,.mg-update a{text-decoration:underline;text-underline-offset:3px;color:#075d60}
    .mg-update form{display:grid;justify-items:start;gap:12px;padding:14px 0;min-width:0}
    .mg-update form>*{margin:0;max-width:100%;min-width:0}
    #mg-file-update{border-top:1px solid #d5e0e6;margin-top:18px;padding-top:20px}
    #mg-zip{width:100%;min-height:54px;padding:10px;border:1px dashed #598093;background:#f3f8fa;color:#163748}
    #mg-zip::file-selector-button{border:1px solid #9ab4c3;border-radius:6px;background:white;color:#0f455d;font:inherit;padding:8px 14px;cursor:pointer;margin-right:12px}
    .mg-update .mg-confirm{display:flex;gap:9px;align-items:baseline;font-weight:500;max-width:72ch}
    .mg-confirm input[type=checkbox]{flex:0 0 auto;width:18px;height:18px;accent-color:#096d68}
    #mg-file-note{color:#355669}#mg-file-note[data-error]{color:#972d20}
    .mg-online code{overflow-wrap:anywhere}
    main :is(input,textarea,select,form,section,article,.toolbar,.section-head){min-width:0;max-width:100%}
    main :is(h1,h2,h3){text-wrap:balance;line-height:1.25}main :is(h2,h3,section,article){scroll-margin-top:14px}
    main :is(td,th,code,button,label){overflow-wrap:anywhere}
    main .mg-table-frame,.mg-history table{overflow-x:auto;max-width:100%;display:block}
    .mg-table-frame:focus-visible,main :focus-visible{outline:3px solid #8a4c00;outline-offset:3px}
    .nav :focus-visible{outline:3px solid #ffcc77;outline-offset:1px}
    main :is(button,.btn){white-space:normal;min-height:42px}
    main .toolbar>.btn{flex:1 1 9rem;min-width:min(100%,8.5rem);margin:0;display:inline-flex;align-items:center;justify-content:center;text-align:center;line-height:1.35}
    main .toolbar.mg-quarantine-views{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,10rem),1fr));align-items:stretch}
    main .mg-quarantine-views>.btn{min-width:0;min-height:46px;padding:10px 6px;overflow-wrap:normal;word-break:normal;text-wrap:balance}
    @media(min-width:360px) and (max-width:740px){
      main .toolbar.mg-quarantine-views{grid-template-columns:repeat(2,minmax(0,1fr))}
      main .mg-quarantine-views>.btn:last-child:nth-child(odd){grid-column:1/-1}
    }
    .console-heading h1{font-size:clamp(1.55rem,3vw,2.1rem)}
    @media(max-width:720px){
      .nav nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:2px}
      .nav nav a,.nav .nav-more summary{white-space:normal;overflow-wrap:anywhere;font-size:14px;line-height:1.28;padding:8px}
      .nav-more{grid-column:1/-1}.nav-more .nav-extra{grid-template-columns:1fr 1fr;gap:6px}
      .nav-extra strong{padding:5px 8px;overflow-wrap:anywhere}
      .mg-update form button{width:100%}.mg-update input[type=file]{font-size:14px}
      main .mg-history{padding:0 12px}.mg-help{padding:0 14px}
      main :is(input:not([type=checkbox],[type=radio],[type=file]),textarea,select){font-size:16px}
    }
    """
    def console_nav(current='/'):
        primary = (('/', 'Panoramica'), ('/#accounts', 'Caselle'), ('/training', 'Spam e addestramento'), ('/quarantine', 'Quarantena'), ('/operations', 'Operazioni'), ('/updates','Aggiornamenti'))
        groups = (
            ('Caselle e accesso', (('/wizard', 'Nuova casella'),('/oauth', 'Accesso OAuth2'),('/security', 'Sicurezza accesso'),('/notifications','Notifiche'))),
            ('Filtri e protezione', (('/professional','Centro protezione'),('/policies','Regole per casella'),('/optimization','Filtri antispam'),('/antivirus','Antivirus'),('/threats','Minacce'))),
            ('Controlli e assistenza', (('/advisor','Analisi intelligente'),('/diagnostics','Diagnostica'),('/maintenance','Manutenzione'),('/analyzer','Analizza email (.eml)'))),
            ('Riepiloghi', (('/activity','Attività'),('/reports','Report'))))
        def links(items):
            return ''.join('<a href="'+url+'"'+(' aria-current="page"' if url==current else '')+'>'+label+'</a>' for url,label in items)
        active=next((label for group,items in groups for url,label in items if current==url),'')
        toggle='Impostazioni e strumenti'+(' · '+active if active else '')
        more=''.join('<div class="nav-group"><strong>'+group+'</strong>'+links(items)+'</div>' for group,items in groups)
        nav=links(primary)+'<details class="nav-more"><summary>'+toggle+'</summary><div class="nav-extra">'+more+'</div></details>'
        return '<a class="skip" href="#main">Salta al contenuto</a><header><div class="nav"><div class="nav-top"><div class="brand"><span class="mark" aria-hidden="true">✓</span><div><a href="/">MailGuard</a><small>Protezione posta · ' + _mg_context316.e(_mg_context316.VERSION) + '</small></div></div><form method="post" action="/logout">' + _mg_context316.csrf() + '<button>Esci</button></form></div><nav aria-label="Navigazione principale">' + nav + '</nav></div></header>'
    _mg_context316.console_nav = console_nav

    def indicator(label, value, url, attention=False):
        return '<a href="' + _mg_context316.e(url) + '"' + (' class="needs-action"' if attention and value else '') + '><strong>' + _mg_context316.e(value) + '</strong>' + _mg_context316.e(label) + '</a>'
    _mg_context316.indicator = indicator

    _mg_context316.CSS += '''
    :root{--radius:8px;--bad:#ad293c;--focus:0 0 0 3px #2454a244}
    .mg-overview{border:1px solid var(--line);border-radius:var(--radius);padding:.75rem;margin-block:1rem}
    .mg-overview summary{cursor:pointer;font-weight:650;min-height:44px;line-height:1.55;padding-block:.5rem}
    .mg-overview summary:focus-visible{box-shadow:var(--focus)}
    :is(input,textarea,select):user-invalid{border-color:var(--bad)}
    '''
    def dashboard_attention(c):
        errors = c.execute('SELECT COUNT(*) FROM failed_messages').fetchone()[0]
        moves = c.execute('SELECT COUNT(*) FROM move_intent').fetchone()[0]
        learns = c.execute('SELECT COUNT(*) FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)').fetchone()[0]
        jobs = c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()[0]
        suspect = c.execute("SELECT COUNT(*) FROM quarantine q JOIN accounts a ON a.id=q.account JOIN message_analysis ma ON ma.id=q.id WHERE q.folder='INBOX' AND q.state='INBOX' AND (q.score>=a.threshold OR CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.decision') END='move') AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd' AND NOT "+_mg_context316.handled_sql_v449()).fetchone()[0]
        return (errors, moves, learns, jobs, suspect)
    _mg_context316.dashboard_attention = dashboard_attention

    def attention_panel(counts):
        errors, moves, learns, jobs, suspect = counts
        return '<div class="section-head"><h2>Da controllare</h2><a href="/diagnostics">Apri diagnostica</a></div><div class="status-strip">' + _mg_context316.indicator('Sospetti da rivedere', suspect, '/quarantine?kind=suspect', True) + _mg_context316.indicator('Errori di analisi da riesaminare', errors, '/diagnostics', True) + _mg_context316.indicator('Spostamenti da verificare', moves, '/diagnostics', True) + _mg_context316.indicator('Apprendimenti da verificare', learns, '/diagnostics', True) + _mg_context316.indicator('Operazioni in corso', jobs, '/operations') + '</div>'
    _mg_context316.attention_panel = attention_panel

    def rspamd_ui_link():
        try:
            cfg = _mg_context316.json.loads(_mg_context316.WEB.read_text())
            authority = _mg_context316.REQUEST_HOST_V317.get()
            scheme = cfg['scheme']
            if scheme not in ('http', 'https') or authority not in cfg['hosts']:
                return ''
            parsed = _mg_context316.urllib.parse.urlsplit('//' + authority)
            host = parsed.hostname
            if not host or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                return ''
            if ':' in host:
                host = '[' + str(_mg_context316.ipaddress.IPv6Address(host)) + ']'
            elif not _mg_context316.re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host):
                return ''
            return '<a class="btn" href="' + _mg_context316.e(scheme + '://' + host + ':11334/') + '" rel="noreferrer">Apri WebUI Rspamd</a>'
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            return ''
    _mg_context316.rspamd_ui_link = rspamd_ui_link
    _mg_context316.STAT_FIELDS = {'scanned': 'Scansioni Rspamd', 'spam_count': 'Spam secondo Rspamd', 'ham_count': 'Non spam secondo Rspamd', 'learned': 'Apprendimenti Rspamd'}

    def native_stats():
        import http.client, socket

        class ControllerHTTP(http.client.HTTPConnection):

            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect('/run/iptm-rspamd/controller.sock')
        try:
            password = _mg_context316.Path('/etc/iptm-mailguard/rspamd-password').read_text().strip()
            with _mg_context316.contextlib.closing(ControllerHTTP('localhost', timeout=2)) as c:
                c.request('GET', '/stat', headers={'Password': password, 'Connection': 'close'})
                r = c.getresponse()
                raw = r.read(1048577)
                if r.status != 200 or len(raw) > 1048576:
                    return None
                v = _mg_context316.json.loads(raw)
            if not isinstance(v, dict) or v.get('error'):
                return None
            values = {k: v[k] for k in _mg_context316.STAT_FIELDS if type(v.get(k)) is int and 0 <= v[k] <= 2 ** 63 - 1}
            return values if values else None
        except (OSError, ValueError, TypeError, http.client.HTTPException):
            return None
    _mg_context316.native_stats = native_stats

    def native_stats_panel():
        values = _mg_context316.native_stats()
        if values is None:
            return '<p class="warning" role="status">Statistiche controller non disponibili. Verifica Rspamd e la credenziale esistente; nessun contatore inventato.</p>'
        return '<div class="metrics">' + ''.join(('<div class="metric"><span>' + _mg_context316.e(_mg_context316.STAT_FIELDS[k]) + '</span><strong>' + _mg_context316.e(n) + '</strong></div>' for k, n in values.items())) + '</div><p class="muted tiny">Contatori nativi del motore, non equivalenti ai messaggi unici né agli spostamenti IMAP di MailGuard.</p>'
    _mg_context316.native_stats_panel = native_stats_panel

    def performance_panel():
        with _mg_context316.PERF_LOCK:
            p = dict(_mg_context316.PERF)
        avg = '{:.2f} s'.format(p['engine_seconds'] / p['engine_count']) if p['engine_count'] else '—'
        return '<section><h2>Prestazioni scansione</h2><p class="muted">Due worker di scansione, due slot IDLE, lotti fino a 24 UID. Apprendimento Rspamd esclusivo. Protezione di emergenza RAM a 128 MiB; nessuna gestione adattiva delle risorse. Il budget per cartella è 40 s tra messaggi; un comando già in corso può superarlo.</p><div class="metrics">' + ''.join(('<div class="metric"><span>' + _mg_context316.e(k) + '</span><strong>' + _mg_context316.e(v) + '</strong></div>' for k, v in [('Lotto attuale', _mg_context316.batch_limit()), ('Tentativi motore', p['engine_count']), ('Tempo medio motore', avg), ('Attesa media lock motore', f"{p['engine_wait_seconds'] / p['engine_wait_count']:.2f} s" if p['engine_wait_count'] else '—'), ('Apertura media SQLite', f"{p['db_open_seconds'] / p['db_open_count'] * 1000:.1f} ms" if p['db_open_count'] else '—'), ('Tempo medio FETCH IMAP', f"{p['imap_body_seconds'] / p['imap_body_count']:.2f} s" if p['imap_body_count'] else '—'), ('FETCH in lotti', p['imap_body_batches']), ('FETCH risparmiati', p['imap_body_saved']), ('Turni cartelle rinviati', p['extra_deferred']), ('Tempo medio operazioni manuali', f"{p['manual_seconds'] / p['manual_count']:.2f} s" if p['manual_count'] else '—'), ('Verifiche antivirus', p['av_count']), ('Tempo medio antivirus', f"{p['av_seconds'] / p['av_count']:.2f} s" if p['av_count'] else '—'), ('Richieste IMAP risparmiate (stima netta)', p['metadata_saved']), ('Fallback metadati', p['metadata_fallbacks']), ('Ricerche UID riutilizzate', p['uid_cache_hits']), ('Token OAuth riutilizzati', p['token_cache_hits']), ('Analisi Rspamd', p['persistent_count']), ('Sessioni IMAP aperte', p['imap_opened']), ('Sessioni IMAP riutilizzate', p['imap_reused']), ('Analisi duplicate evitate', p['duplicate_scores']), ('Email elaborate dal riavvio', p['messages_done']), ('Sospensioni memoria (contatore storico)', p['memory_pauses'])])) + '</div><p class="muted tiny">Telemetria dal riavvio del servizio. Il tempo motore include elaborazione Rspamd, non rete IMAP o scritture SQLite. CPU e RAM sono gestite dal sistema; il pacchetto SSH rimuove le quote locali dei servizi dedicati. I limiti dei cgroup superiori restano in vigore. INBOX prioritaria: una scansione aggiuntiva ogni quattro cicli in arretrato. Cache Gmail dei risultati identici per sola lettura (10 minuti); non autorizza MOVE. Invalidata dal training eseguito tramite MailGuard. Modifiche dalla WebUI nativa possono riflettersi con ritardo entro la scadenza.</p></section>'
    _mg_context316.performance_panel = performance_panel

    def page(message='', session=None):
        with _mg_context316.db() as c:
            # One read snapshot for the overview, released before rendering HTML.
            c.execute('BEGIN')
            accounts = c.execute('''
                SELECT a.id,a.label,a.host,a.username,a.folder,a.threshold,a.enabled,
                       a.active,a.cursor,a.status,a.rev,COALESCE(s.inbox,1) AS inbox_enabled
                FROM accounts a LEFT JOIN scan_choices s ON s.account=a.id
                ORDER BY a.id''').fetchall()
            folder_counts = {a['id']: [] for a in accounts}
            progress = {a['id']: {} for a in accounts}
            if accounts:
                for row in c.execute('''
                        SELECT f.account,f.folder,f.checked,f.suspect,f.partial,f.errors,
                               f.status,f.cursor,f.last_scan
                        FROM scan_folders f JOIN accounts a ON a.id=f.account
                        ORDER BY f.account,f.folder'''):
                    folder_counts[row['account']].append(row)
                for row in c.execute('''
                        SELECT p.* FROM scan_progress p JOIN accounts a ON a.id=p.account
                        WHERE p.folder='INBOX' OR EXISTS (
                            SELECT 1 FROM scan_folders f
                            WHERE f.account=p.account AND f.folder=p.folder)'''):
                    progress[row['account']][row['folder']] = row
            moves = {r['account']: r for r in c.execute('SELECT * FROM move_statistics')}
            attention = _mg_context316.dashboard_attention(c)
            events = c.execute("SELECT events.*,COALESCE(accounts.label,'Account rimosso') AS label FROM events LEFT JOIN accounts ON accounts.id=events.account ORDER BY events.id DESC LIMIT 15").fetchall()
        out = ['<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Panoramica · MailGuard</title><style>' + _mg_context316.CSS + '</style></head><body>' + _mg_context316.console_nav('/') + '<main id="main" tabindex="-1"><div class="hero"><div><h1>Panoramica sicurezza</h1><p>Controlla le caselle. In simulazione puoi esaminare le decisioni del filtro prima di attivare gli spostamenti.</p></div><div class="toolbar"><a class="btn" href="/wizard">Aggiungi casella</a><a class="btn secondary" href="/">Aggiorna</a></div></div>']
        if not accounts:
            out.append('<section><h2>Inizia con una casella</h2><p>Collega una casella di prova, scegli le cartelle e controlla i risultati in simulazione prima di attivare il filtro.</p><a class="btn" href="/wizard">Configura la prima casella</a></section>')
        out.append('<div class="metrics">' + ''.join((f'<div class="metric"><span>{label}</span><strong>{value}</strong></div>' for label, value in [('Caselle', len(accounts)), ('Filtro attivo', sum((a['active'] and a['enabled'] for a in accounts))), ('In simulazione', sum((a['enabled'] and (not a['active']) for a in accounts))), ('Analisi complete*', sum(((progress[a['id']].get('INBOX') or {'checked': 0})['checked'] + sum((f['checked'] for f in folder_counts[a['id']])) for a in accounts))), ('Sospetti*', sum(((progress[a['id']].get('INBOX') or {'suspect': 0})['suspect'] + sum((f['suspect'] for f in folder_counts[a['id']])) for a in accounts)))])) + '</div><p class="muted tiny">* Conteggi delle scansioni correnti per cartella; la stessa email Gmail può appartenere a più etichette. INBOX: contatori persistenti a partire dalla 2.3.1 o dall’ultima nuova scansione.</p>')
        if message:
            out.append('<p role="alert" class="warning">' + _mg_context316.e(message) + '</p>')
        out.append('<details class="mg-overview"><summary>Storico spostamenti spam</summary><div class="metrics"><div class="metric"><span>Spam spostato automaticamente (dalla 2.8.4)</span><strong>' + str(sum((r['automatic'] for r in moves.values()))) + '</strong></div><div class="metric"><span>Spam spostato manualmente (dalla 2.8.4)</span><strong>' + str(sum((r['manual'] for r in moves.values()))) + '</strong></div></div></details>')
        out.append(_mg_context316.ai_protection_panel_v441())
        out.append(_mg_context316.attention_panel(attention))
        out.append('<div class="toolbar"><a class="btn" href="/professional">Centro Professional</a><a class="btn secondary" href="/notifications">Notifiche</a><a class="btn secondary" href="/policies">Politiche per casella</a><a class="btn secondary" href="/antivirus">Antivirus</a></div>')
        out.append('<section id="accounts"><h2>Caselle configurate</h2><details class="mg-help"><summary>Come leggere questa sezione</summary><p class="muted">Scegli le cartelle da controllare per ogni account. Solo INBOX può spostare spam automaticamente; le cartelle aggiuntive sono analizzate in sola lettura (anche con filtro attivo). Per i sospetti già analizzati in simulazione usa il riesame attivo o le azioni manuali in Quarantena. Il totale presente è rilevato dal server IMAP; le email ancora da analizzare sono mostrate quando l’intervallo è stato cercato completamente. I totali non sono una somma di email uniche. Nuova posta INBOX prioritaria alternata allo storico; quando le due code sono in corso il residuo esatto può non essere disponibile.</p></details>' + ('<p class="warning">Aggiornamento software in corso: scansione sospesa.</p>' if _mg_context316.maintenance() else '') + '<p><a class="btn" href="/">Aggiorna contatori</a> <span class="muted tiny">Analizza adesso anticipa il prossimo ciclo, senza interrompere la scansione in corso.</span></p>')
        if not accounts:
            out.append('<p>Nessuna casella configurata.</p>')
        if accounts and session is not None:
            nonce = _mg_context316.secrets.token_urlsafe(24)
            session['account_view'] = {'nonce': nonce, 'expires': _mg_context316.time.monotonic() + 900, 'rows': {a['id']: a['rev'] for a in accounts}}
            out.append('<form id="bulka" data-bulk="item_" class="bulk-fixed" method="post" action="/accounts/bulk">' + _mg_context316.csrf() + '<input type="hidden" name="nonce" value="' + _mg_context316.e(nonce) + '"><div class="bulk-toolbar" role="group" aria-label="Azioni sulle caselle"><div class="bulk-selection"><label hidden><input type="checkbox" data-master> Seleziona tutte</label><span data-count role="status" aria-live="polite">Seleziona le caselle</span></div><div class="bulk-buttons">' + ''.join('<button type="submit" data-bulk-action name="action" value="'+action+'">'+label+'</button>' for action,label in (('scan_now','Analizza adesso'),('pause','Metti in pausa'),('resume','Riprendi in simulazione'),('rescan','Riesamina lo storico'))) + '</div><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione</label></div></form>')
        for a in accounts:
            if session is not None:
                out.append('<label><input type="checkbox" form="bulka" name="item_' + str(a['id']) + '" value="1"> Seleziona ' + _mg_context316.e(a['label']) + '</label>')
            state = 'Pausa' if not a['enabled'] else 'Attivo INBOX' if a['active'] and a['inbox_enabled'] else 'Simulazione'
            state_class = 'state-muted' if not a['enabled'] else 'state-good' if state == 'Attivo INBOX' else 'state-warn'
            moved = moves.get(a['id'], {'automatic': 0, 'manual': 0, 'unknown_uid': 0})
            movement = f"""<p class="muted">MOVE accettati dal server dalla 2.8.4: automatici <strong>{moved['automatic']}</strong> · manuali <strong>{moved['manual']}</strong> · UID destinazione non noto {moved['unknown_uid']}. <a href="/quarantine?kind=suspect&amp;account={a['id']}">Sospetti ancora in INBOX</a></p>"""
            out.append(f'''<article><div class="account-title"><h3>{_mg_context316.e(a['label'])}</h3><span class="state {state_class}">{_mg_context316.e(state)}</span></div><p class="muted">{_mg_context316.e(a['username'])} · {_mg_context316.e(a['host'])}</p><div class="account-facts"><div><span>Cartella spam</span><strong>{_mg_context316.e(a['folder'])}</strong></div><div><span>Soglia spam</span><strong>{_mg_context316.e(a['threshold'])}</strong></div><div><span>Modalità</span><strong>{_mg_context316.e(state)}</strong></div></div><p class="account-status {('needs-action' if any((w in a['status'].lower() for w in ('errore', 'incerto', 'sospesa'))) else '')}" role="status">{_mg_context316.e(a['status'])}</p>{movement}{_mg_context316.folder_summary(a, folder_counts[a['id']], {}, progress[a['id']])}<p><a class="btn" href="/folders?id={a['id']}">Scegli cartelle da controllare</a> <a class="btn" href="/training?id={a['id']}">Apri Spam e addestramento</a></p><form class="action-panel" method="post">{_mg_context316.csrf()}<input type="hidden" name="id" value="{a['id']}"><input type="hidden" name="revision" value="{a['rev']}">{(_mg_context316.btn('scan_now', 'Analizza adesso') if a['enabled'] else '')}{(_mg_context316.btn('recover', 'Riprova connessione ora') if a['enabled'] and 'recovery automatico:' in a['status'] else '')}{(_mg_context316.btn('pause', 'Metti in pausa') if a['enabled'] else _mg_context316.btn('resume', 'Riprendi in simulazione'))}{(_mg_context316.btn('simulate', 'Solo simulazione') if a['active'] else '')}<details><summary>Attiva lo spostamento spam · altre azioni</summary><p class="muted tiny">La simulazione non sposta. Attiva dal cursore attuale conserva l’avanzamento; Riesamina INBOX riparte dall’inizio della posta in arrivo e sposta solo i messaggi completi sopra soglia. Rileva cartella verifica la destinazione senza spostare.</p><label><input type="checkbox" name="confirm" value="1"> Confermo l’azione scelta (attivazione, riesame, rilevamento cartella o rimozione)</label>{(_mg_context316.btn('activate', 'Attiva dal cursore attuale') if not a['active'] else '')}{_mg_context316.btn('activate_history', 'Riesamina INBOX e sposta lo spam')}{_mg_context316.btn('detect_junk', 'Rileva cartella spam del provider')}{_mg_context316.btn('rescan', 'Nuova scansione in simulazione')}{_mg_context316.btn('delete', 'Rimuovi account')}</details></form><details><summary>Aggiorna password o refresh token</summary><form method="post">{_mg_context316.csrf()}<input type="hidden" name="id" value="{a['id']}"><input type="hidden" name="revision" value="{a['rev']}"><label>Nuova credenziale<input type="password" name="secret" maxlength="8192" required autocomplete="new-password"></label>{_mg_context316.btn('credentials', 'Salva e torna in simulazione')}</form></details></article><hr>''')
        out.append('</section><section id="add"><h2>Aggiungi una casella</h2><p>Configurazione guidata in quattro passaggi. Inserisci il tuo indirizzo: MailGuard propone i parametri, verifica l’accesso e ti fa scegliere le cartelle prima della simulazione.</p><p><a class="btn" href="/wizard">Avvia configurazione guidata</a></p></section>')
        out.append('<section id="activity"><div class="section-head"><h2>Ultime attività</h2><a class="btn secondary" href="/activity">Apri registro e filtri</a></div><div class="scroll" tabindex="0" role="region" aria-label="Dati tabellari scorrevoli"><table><thead><tr><th>UTC</th><th>Account</th><th>UID</th><th>Score</th><th>Esito</th></tr></thead><tbody>')
        for r in events:
            out.append('<tr>' + ''.join(('<td>' + _mg_context316.e(r[k] if r[k] is not None else '—') + '</td>' for k in ('created', 'label', 'uid', 'score', 'action'))) + '</tr>')
        out.append('</tbody></table></div><p class="muted">Nessun corpo delle email conservato. Mittente e oggetto dei campioni sono cifrati. Per ripristinare un messaggio tracciabile, usa Quarantena. Per consultare tutta la cartella Spam del provider, usa Spam e addestramento. Non esporre questa interfaccia sulla WAN.</p></section><section><h2>Motore e prestazioni</h2><p>Statistiche, stato del motore, cache, risorse e recupero degli errori sono disponibili in Diagnostica.</p><div class="toolbar"><a class="btn" href="/diagnostics">Diagnostica</a> <a class="btn" href="/advisor">Analisi intelligente</a> ' + _mg_context316.rspamd_ui_link() + '</div></section><footer>MailGuard · Elaborazione locale · Nessun corpo email archiviato</footer></main></body></html>')
        return ''.join(out).replace('</body>','<script>'+_mg_context316.TRAINING_SCRIPT430+'</script></body>',1).encode()
    _mg_context316.page = page
