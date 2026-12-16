#!/usr/bin/env python3
import pathlib,sys,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import operator_insights as a

class Broker(unittest.TestCase):
    def req(self,start=False):
        data={k:0 for k in a.MAILGUARD_NUMBERS};data.update({k:False for k in a.MAILGUARD_FLAGS});data['worker_healthy']=True
        return dict(created=int(time.time()),start=start,data=data)
    def test_contract(self):
        r=self.req();self.assertEqual(a.mailguard_request(r),r['data'])
        for bad in (dict(r,url='http://bad'),dict(r,data=dict(r['data'],prompt='x')),dict(r,created=0),dict(r,start=1)):
            with self.assertRaises(ValueError):a.mailguard_request(bad)
    def test_native_priority(self):
        with patch.object(a,'aactive',side_effect=lambda u:u=='iptm-advisor'),patch.object(a,'local_start') as start:
            self.assertEqual(a.mailguard_diagnose(self.req(True))['state'],'busy');start.assert_not_called()
    def test_periodic_never_starts(self):
        with patch.object(a,'aactive',return_value=False),patch.object(a,'metrics',return_value={'available_mb':900}),patch.object(a,'require_no_browser_upload'),patch.object(a,'aload',return_value={'model':'remembered'}),patch.object(a,'local_start') as start:
            self.assertEqual(a.mailguard_diagnose(self.req())['state'],'native');start.assert_not_called()
    def test_shared_runtime_already_active(self):
        with patch.object(a,'aactive',side_effect=lambda u:u==a.LOCAL_UNIT),patch.object(a,'metrics',return_value={'available_mb':900}),patch.object(a,'require_no_browser_upload'),patch.object(a,'aload',return_value={'model':'test','owner':'iptm'}),patch.object(a,'managed_key',return_value='b'*64),patch.object(a,'ahttp',return_value={'choices':[{'message':{'content':'ok '+('b'*64)}}]}) as request,patch.object(a,'local_start') as start,patch.object(a,'release_shared_runtime') as stop:
            result=a.mailguard_diagnose(self.req(True));self.assertEqual(result['state'],'ready');self.assertNotIn('b'*64,result['answer']);start.assert_not_called();stop.assert_not_called();self.assertEqual(request.call_args.args[0],'http://127.0.0.1:8080/v1/chat/completions')
    def test_never_stop_user_runtime(self):
        with patch.object(a,'aload',return_value={'owner':'iptm'}),patch.object(a,'aactive') as active,patch.object(a,'asave') as save:
            a.release_shared_runtime();active.assert_not_called();save.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
