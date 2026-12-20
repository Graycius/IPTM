<?php
/* IPTM action domain: identity. Inherits the authenticated controller scope. */
switch ($a) {
case 'notify_save': case 'notify_test': {
            $S = S_get();
            $n = [
                'tg_token' => trim((string)($_POST['tg_token'] ?? '')),
                'tg_chat' => trim((string)($_POST['tg_chat'] ?? '')),
                'webhook' => trim((string)($_POST['webhook'] ?? '')),
                'ev' => array_values(array_intersect((array)($_POST['ev'] ?? []), ['apply', 'confirm', 'revert', 'rollback', 'login', 'loginfail', 'rulehit', 'ct_high', 'ct_incident', 'monitor_health'])),
                'rule_on' => !empty($_POST['rule_on']) ? 1 : 0,
                'rule_min' => max(1, min(1000000, (int)($_POST['rule_min'] ?? 20))),
                'rule_patterns' => trim((string)($_POST['rule_patterns'] ?? 'DROP,REJECT')),
            ];
            if (!preg_match('/^(\d{5,12}:[A-Za-z0-9_-]{30,50})?$/D', $n['tg_token']) || !preg_match('/^(-?\d{3,20})?$/D', $n['tg_chat']) || !preg_match('~^(https://[^\s\'"\\\\]{5,200})?$~D', $n['webhook'])) { flash('Dati di notifica non validi.', 'err'); break; }
            if ($n['rule_patterns'] !== '' && !preg_match('/^[A-Za-z0-9_,\-]{0,200}$/D', $n['rule_patterns'])) { flash('Pattern alert regole non validi (solo lettere, numeri, virgole).', 'err'); break; }
            if (!iptm_webhook_valid($n['webhook']) || (($n['tg_token'] === '') !== ($n['tg_chat'] === ''))) { flash('Destinazione webhook o coppia token/chat non valida.', 'err'); break; }
            if ($a === 'notify_test') {
                $results = notify('test', 'Notifica di prova da iptables-manager', $n);
                audit('notify_test ' . ($results && !in_array(false, $results, true) ? 'HTTP 2xx' : 'non riuscito'));
                if (!$results) flash('Nessun canale configurato per la prova.', 'err');
                foreach ($results as $channel => $ok) flash($channel . ($ok ? ': richiesta accettata (HTTP 2xx; recapito non verificato).' : ': richiesta fallita.'), $ok ? 'ok' : 'err');
                // No changes to settings, environment, alert counters or rule state.
            } else {
                $S['notify'] = $n; S_put($S); notify_env($n); rule_alerts_write($n);
                flash('Notifiche e alert regole salvati.');
            }
            break;
        }

        case 'user_add': {
            if (($_SESSION['role'] ?? 'viewer') !== 'admin') break; $n = trim((string)($_POST['user'] ?? '')); $pw = (string)($_POST['pw'] ?? ''); $U = users_get();
            if (!preg_match('/^[a-z0-9_.-]{2,20}$/D', $n) || isset($U[$n])) flash('Nome utente non valido o già esistente.', 'err'); elseif (strlen($pw) < MIN_PW) flash('Password troppo corta (min ' . MIN_PW . ').', 'err');
            else { $U[$n] = ['hash' => iptm_password_hash($pw), 'role' => in_array($_POST['role'] ?? '', ['admin', 'viewer'], true) ? $_POST['role'] : 'viewer', 'totp' => '', 'epoch' => bin2hex(random_bytes(16))]; users_put($U); flash("Utente $n creato."); } break;
        }
        case 'user_del': case 'user_role': case 'user_reset2fa': {
            if (($_SESSION['role'] ?? 'viewer') !== 'admin') break; $n = (string)($_POST['user'] ?? ''); $U = users_get(); if (!isset($U[$n])) break;
            $admins = count(array_filter($U, fn($u) => ($u['role'] ?? '') === 'admin'));
            if ($a === 'user_del') { if ($n === me() || (($U[$n]['role'] ?? '') === 'admin' && $admins < 2)) flash('Non puoi eliminare te stesso o l\'ultimo amministratore.', 'err'); else { unset($U[$n]); users_put($U); flash('Utente eliminato.'); } }
            elseif ($a === 'user_role') { $r = in_array($_POST['role'] ?? '', ['admin', 'viewer'], true) ? $_POST['role'] : 'viewer'; if ($r === 'viewer' && ($U[$n]['role'] ?? '') === 'admin' && $admins < 2) flash('Deve restare almeno un amministratore.', 'err'); else { if ($U[$n]['role'] !== $r) $U[$n]['epoch'] = bin2hex(random_bytes(16)); $U[$n]['role'] = $r; users_put($U); flash('Ruolo aggiornato.'); } }
            else { if (!iptm_password_verify((string)($_POST['old']??''),(string)($U[me()]['hash']??''))) {flash('Password amministratore errata.','err');break;} if ($n===me()) {flash('Usa Disattiva 2FA con password e codice corrente.','err');break;} $U[$n]['totp']=''; $U[$n]['epoch']=bin2hex(random_bytes(16)); unset($U[$n]['totp_last']); users_put($U); flash('2FA azzerata per ' . $n . '.'); } break;
        }
        case 'totp_start':
            $U=users_get(); if (!empty($U[me()]['totp'])) {flash('2FA già attiva.','err');break;}
            $_SESSION['totp_pend']=b32enc(random_bytes(20)); $_SESSION['totp_pend_until']=time()+600; break;
        case 'totp_on': {
            $U=users_get(); $sec=(string)($_SESSION['totp_pend']??'');
            $step=iptm_totp_step($sec,(string)($_POST['code']??''));
            if (iptm_password_verify((string)($_POST['old']??''),(string)($U[me()]['hash']??'')) && empty($U[me()]['totp']) && $step!==null && (int)($_SESSION['totp_pend_until']??0)>=time()) {
                $U[me()]['epoch']=bin2hex(random_bytes(16)); $U[me()]['totp']=$sec; $U[me()]['totp_last']=$step; users_put($U);
                unset($_SESSION['totp_pend'],$_SESSION['totp_pend_until']); flash('2FA attivata. Accedi nuovamente.');
            } else flash('Codice errato, scaduto o 2FA già attiva.','err'); break;
        }
        case 'totp_off': {
            $U=users_get(); $u=$U[me()]??[];
            $step=iptm_totp_step((string)($u['totp']??''),(string)($_POST['code']??''),(int)($u['totp_last']??-1));
            if ($step!==null && iptm_password_verify((string)($_POST['old']??''),(string)($u['hash']??''))) {
                $U[me()]['epoch']=bin2hex(random_bytes(16)); $U[me()]['totp']=''; unset($U[me()]['totp_last']); users_put($U); flash('2FA disattivata. Accedi nuovamente.');
            } else flash('Password o codice 2FA errato o già utilizzato. Attendi il prossimo codice.','err'); break;
        }
        case 'chpw': {
            $U = users_get(); $n = (string)($_POST['pw'] ?? '');
            if (!iptm_password_verify((string)($_POST['old'] ?? ''), (string)($U[me()]['hash'] ?? ''))) flash('Password attuale errata.', 'err'); elseif (strlen($n) < MIN_PW || $n !== ($_POST['pw2'] ?? '')) flash('Nuova password troppo corta o diversa dalla conferma.', 'err');
            else { $U[me()]['epoch']=bin2hex(random_bytes(16)); $U[me()]['hash'] = iptm_password_hash($n); users_put($U); flash('Password cambiata. Accedi nuovamente.'); } break;
        }
        case 'api_token_save': {
            $back = 'p=admin';
            $submitted = $_POST['api_token'] ?? null;
            if (!is_string($submitted) || (!empty($_POST['api_revoke']) && $submitted !== '') ||
                ($submitted === '' && ($_POST['api_revoke'] ?? null) !== '1') ||
                ($submitted !== '' && (!preg_match('/^[!-~]{24,4096}$/D', $submitted) || str_starts_with($submitted,'sha256:v1:')))) {
                flash('Per sostituire il token inserisci 24–4096 caratteri ASCII senza spazi. Per revocarlo lascia il campo vuoto e conferma la revoca.', 'err'); break;
            }
            api_token_set($submitted);
            flash('Token API salvato' . (api_token_get() === '' ? ' (API disabilitata)' : ''));
            break;
        }
        case 'api_token_gen': {
            $iptmIssuedToken = bin2hex(random_bytes(32));
            api_token_set($iptmIssuedToken);
            $back = 'p=admin'; break;
        }
        
}
