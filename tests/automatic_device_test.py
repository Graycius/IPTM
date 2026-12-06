import pathlib,importlib.util,json,unittest,tempfile,os
p=pathlib.Path(__file__).resolve().parents[1]/'extensions'/'aggregate_observer.py'
spec=importlib.util.spec_from_file_location('observer',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class DeviceTests(unittest.TestCase):
    def test_sample(self):
        mac='02:00:00:00:00:01'
        rows=[{'dev':'eth1','dst':ip,'lladdr':mac,'state':['STALE']} for ip in ['192.0.2.1','2001:0db8::1','fe80::1']]
        rows += [{'dev':'eth0','dst':'192.0.2.2','lladdr':mac,'state':['REACHABLE']},{'dev':'eth1','dst':'192.0.2.3','lladdr':mac,'state':['FAILED']}]
        s=m.neighbor_sample(json.dumps(rows),'eth1',100)
        self.assertEqual(s,{'at':100,'items':{mac:['192.0.2.1','2001:db8::1']}})
    def test_retention(self):
        h=[{'at':100+i*3600,'items':{}} for i in range(24)]
        self.assertEqual(m.device_update(h,{'at':h[-1]['at']+300,'items':{}}),h)
        self.assertEqual(len(m.device_update(h,{'at':100+24*3600,'items':{}})),24)
        with self.assertRaises(ValueError):m.device_update(h+h,{'at':100+48*3600,'items':{}})
    def test_topology(self):
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                self.assertFalse(m.device_topology_matches(fd,'eth1'))
                p=pathlib.Path(d)/'settings.json'
                p.write_text(json.dumps({'lan_if':'eth1','wan_if':'eth0','single_nic':0}))
                self.assertTrue(m.device_topology_matches(fd,'eth1'))
                self.assertFalse(m.device_topology_matches(fd,'eth0'))
                p.write_text(json.dumps({'lan_if':'eth1','wan_if':'eth1','single_nic':1}))
                self.assertFalse(m.device_topology_matches(fd,'eth1'))
            finally:os.close(fd)
    def test_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(m.persist(d,None,name=m.DEVICE_NAME,updater=m.device_update,enabled=m.collect_enabled_devices))
            self.assertFalse((pathlib.Path(d)/m.DEVICE_NAME).exists())
if __name__=='__main__':unittest.main()
