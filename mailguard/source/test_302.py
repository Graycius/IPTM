import unittest
from unittest.mock import Mock
import mailguard as m

class Scheduler302(unittest.TestCase):
 def test_persistent_request_coalesces_until_changed(self):
  seen={}
  self.assertEqual(m.new_scan_requests([(1,2,100)],seen),{1})
  self.assertEqual(m.new_scan_requests([(1,2,100)],seen),set())
  self.assertEqual(m.new_scan_requests([(1,2,101)],seen),{1})
  self.assertEqual(m.new_scan_requests([],seen),set())
  self.assertEqual(m.new_scan_requests([(1,2,101)],seen),{1})
 def test_idle_slot_fairness(self):
  accounts=[dict(id=i,rev=1,status='In pari') for i in range(1,7)]
  due={(i,1):10 for i in range(1,5)}
  pending={}; executor=Mock()
  m.idle_schedule(executor,accounts,pending,due,20)
  self.assertEqual(list(pending)[:2],[(5,1),(6,1)])
  self.assertEqual(len(pending),m.IDLE_WORKERS)
 def test_idle_eof_before_continuation(self):
  c=Mock(spec=['capability','select','sock','send','readline','shutdown'])
  c.capability.return_value=('OK',[b'IDLE']);c.select.return_value=('OK',[b'1']);c.readline.return_value=b''
  self.assertEqual(m.idle_notification(c),'closed');c.shutdown.assert_called_once()
 def test_idle_socket_error_backoff(self):
  c=Mock(spec=['capability','select','sock','send','readline','shutdown'])
  c.capability.return_value=('OK',[b'IDLE']);c.select.return_value=('OK',[b'1']);c.readline.side_effect=ConnectionResetError()
  self.assertEqual(m.idle_notification(c),'error');c.shutdown.assert_called_once()
