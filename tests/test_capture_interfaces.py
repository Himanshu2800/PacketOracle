import sys, unittest
from types import ModuleType, SimpleNamespace
from unittest.mock import patch, Mock
from live.interfaces import capture_interfaces, resolve_capture_interface


def adapter(name, ident, ip, index, valid=True):
    return SimpleNamespace(name=name, description=name, network_name=ident, ip=ip, index=index, is_valid=lambda:valid)


class CaptureInterfacesTests(unittest.TestCase):
    def setUp(self):
        self.wifi=adapter('Intel(R) Wi-Fi 6 AX201 160MHz',r'\Device\NPF_{FAKE-GUID}', '192.168.1.5',14)
        self.loop=adapter('Software Loopback Interface 1','loopback','127.0.0.1',1)
        self.invalid=adapter('Inactive adapter','bad','0.0.0.0',20,False)
        scapy=ModuleType('scapy'); scapy_all=ModuleType('scapy.all'); scapy_interfaces=ModuleType('scapy.interfaces')
        scapy_all.conf=SimpleNamespace(ifaces={x.network_name:x for x in [self.wifi,self.loop,self.invalid]})
        self.resolve=Mock(return_value=self.wifi);scapy_interfaces.resolve_iface=self.resolve
        self.modules=patch.dict(sys.modules,{'scapy':scapy,'scapy.all':scapy_all,'scapy.interfaces':scapy_interfaces});self.modules.start();self.addCleanup(self.modules.stop)
        self.conf=scapy_all.conf
    def test_friendly_labels_and_stable_capture_ids(self):
        rows,error=capture_interfaces();self.assertIsNone(error);self.assertEqual(len(rows),2)
        self.assertEqual(rows[0]['id'],self.wifi.network_name);self.assertEqual(rows[0]['label'],'Intel(R) Wi-Fi 6 AX201 160MHz (192.168.1.5)');self.assertEqual(rows[0]['index'],14)
    def test_resolve_actual_adapter(self):
        self.assertIs(resolve_capture_interface(self.wifi.network_name),self.wifi);self.resolve.assert_called_once_with(self.wifi.network_name)
    def test_no_phantom_socket_interfaces(self):
        self.conf.ifaces={};rows,error=capture_interfaces();self.assertEqual(rows,[]);self.assertIn('No usable Scapy',error)
    def test_invalid_adapter_rejected(self):
        self.resolve.return_value=self.invalid
        with self.assertRaises(ValueError):resolve_capture_interface('bad')
