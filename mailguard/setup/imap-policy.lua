-- MailGuard dedicated IMAP scanner: no trusted SMTP envelope.
-- Keep the genuine module symbols registered for ARC and phishing dependencies.
local function no_smtp_context(task) return false end
rspamd_config:add_condition('SPF_CHECK', no_smtp_context)
rspamd_config:add_condition('DMARC_CHECK', no_smtp_context)
rspamd_config:add_condition('ARC_SIGNED', no_smtp_context)
-- SPF/DMARC-dependent allowlist rules may also emit inverse blacklist results.
-- Disable their callbacks, retaining the DKIM-only allowlist and ARC verification.
for _, symbol in ipairs({'WHITELIST_SPF', 'WHITELIST_SPF_DKIM', 'WHITELIST_DMARC'}) do
  rspamd_config:add_condition(symbol, no_smtp_context)
end
rspamd_config:register_symbol({
  name = 'MAILGUARD_IMAP_CONTEXT', type = 'normal', score = 0.0,
  callback = function(task)
    task:insert_result('MAILGUARD_IMAP_CONTEXT', 1.0)
  end
})
