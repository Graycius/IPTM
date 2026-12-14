def gmail_spam_destination_v320(client,msgid,folder,target_validity,inbox_validity):
    if type(msgid) is not int or not 0<msgid<2**64:
        return None
    try:
        C.ok(client.select(C.quote(folder),readonly=True))
        if C.response_int(client,'UIDVALIDITY')!=target_validity:
            return None
        data=C.ok(client.uid('SEARCH',None,'X-GM-MSGID',str(msgid)))
        if len(data)!=1 or not isinstance(data[0],bytes) or not C.re.fullmatch(rb'[1-9][0-9]{0,9}',data[0].strip()):
            return None
        uid=int(data[0])
        if not 1<=uid<=4294967295 or C.mg316_gmail_id(client,uid)!=msgid:
            return None
        return (target_validity,uid)
    except C.imaplib.IMAP4.abort:
        raise
    except (ValueError,RuntimeError,OSError,C.imaplib.IMAP4.error):
        return None
    finally:
        # The scan owns an INBOX read/write session. Never continue in Spam.
        C.ok(client.select('INBOX',readonly=False))
        if C.response_int(client,'UIDVALIDITY')!=inbox_validity:
            raise ValueError('UIDVALIDITY INBOX cambiata dopo MOVE')
