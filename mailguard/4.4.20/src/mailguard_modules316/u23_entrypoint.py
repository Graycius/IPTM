def bind(_mg_context316):

    def main():
        _mg_context316.logging.basicConfig(level=_mg_context316.logging.INFO, format='%(levelname)s %(message)s')
        parser = _mg_context316.argparse.ArgumentParser()
        parser.add_argument('--init', action='store_true')
        args = parser.parse_args()
        _mg_context316.init()
        if args.init:
            return
        cfg = _mg_context316.json.loads(_mg_context316.CONFIG.read_text())
        server = _mg_context316.Server(('127.0.0.1', _mg_context316.PORT), _mg_context316.Handler)
        server.cfg = cfg
        server.web = _mg_context316.json.loads(_mg_context316.WEB.read_text())
        _mg_context316.threading.Thread(target=_mg_context316.worker, daemon=True).start()
        _mg_context316.LOG.info('MailGuard pronto su loopback:%s', _mg_context316.PORT)
        server.serve_forever()
    _mg_context316.main = main
