"""HTTP/API integration exercises actual worker subprocesses and upload paths."""
import importlib.util, json, tempfile, time, unittest
from pathlib import Path
from ctf.generate_fixtures import pcap, packet

@unittest.skipUnless(importlib.util.find_spec('fastapi') and importlib.util.find_spec('httpx'),'GUI test dependencies missing')
class ConsoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from console.app import app,TOKEN
        cls.client=TestClient(app,base_url='http://127.0.0.1',headers={'X-Console-Token':TOKEN})
        cls.client.__enter__();cls.tmp=tempfile.TemporaryDirectory();cls.path=Path(cls.tmp.name)/'sample.pcap'
        pcap(cls.path,[packet(b'CTF{console_fixture}')]+[packet(b'',proto=6,dport=i+100,flags=2) for i in range(20)])
    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None,None,None);cls.tmp.cleanup()
    def create(self):return self.client.post('/api/cases').json()['id']
    def upload(self,c):
        r=self.client.put(f'/api/cases/{c}/upload/capture?name=sample.pcap',content=self.path.read_bytes());self.assertEqual(r.status_code,200,r.text)
    def run_case(self,mode,**options):
        c=self.create();self.upload(c);r=self.client.post(f'/api/cases/{c}/start',json=dict(mode=mode,**options));self.assertEqual(r.status_code,200,r.text)
        for _ in range(150):
            d=self.client.get(f'/api/cases/{c}').json()
            if d['status'] not in ('running','stopping'):break
            time.sleep(.05)
        self.assertEqual(d['status'],'complete',d);return c,d
    def test_ctf_upload_and_worker(self):
        c,d=self.run_case('ctf',question='find flag');self.assertIn('CTF{console_fixture}',d['report']['answer']['values']);self.assertEqual(d['preview']['rows'][0]['frame'],1)
        self.assertEqual(self.client.get(f'/api/cases/{c}/download/report').status_code,200)
    def test_unsupported_question_preserves_recovered_flag(self):
        _,d=self.run_case('ctf',question='What is the incident ticket number?')
        self.assertEqual(d['report']['answer']['status'],'unsupported')
        self.assertEqual(d['report']['flags'][0]['value'],'CTF{console_fixture}')
        self.assertEqual(d['report']['flags'][0]['frames'],[1])
    def test_generic_solve_request(self):
        _,d=self.run_case('ctf',question='Solve this challenge!')
        self.assertEqual(d['report']['answer']['values'],['CTF{console_fixture}'])
    def test_dfir_worker_and_export(self):
        c,d=self.run_case('dfir',parser='native');self.assertEqual(d['report']['capture_stats']['packets_seen'],21);self.assertTrue(d['report']['timeline']);self.assertTrue(d['report']['session_analysis']['sessions']);r=self.client.get(f'/api/cases/{c}/export/wazuh');self.assertEqual(r.status_code,200);self.assertEqual(json.loads(r.text.splitlines()[0])['rule'],'PORT_SCAN')
    def test_live_replay(self):
        c,d=self.run_case('live',replay=True,window=30);self.assertEqual(d['live_source'],'replay');self.assertEqual(d['live']['totals']['packets'],21);self.assertGreater(d['live']['totals']['alerts'],0);self.assertEqual(self.client.get(f'/api/cases/{c}/download/live').status_code,200)
    def test_malformed_upload(self):
        c=self.create();r=self.client.put(f'/api/cases/{c}/upload/capture',content=b'bad');self.assertEqual(r.status_code,400);self.assertEqual(self.client.delete(f'/api/cases/{c}').status_code,200)
    def test_cross_origin_and_token(self):
        self.assertEqual(self.client.get('/api/capabilities',headers={'X-Console-Token':''}).status_code,403);self.assertEqual(self.client.get('/api/capabilities',headers={'Origin':'https://evil.example'}).status_code,403);self.assertEqual(self.client.get('/',headers={'Host':'evil.example'}).status_code,403)
    def test_live_requires_authorization(self):
        c=self.create();r=self.client.post(f'/api/cases/{c}/start',json={'mode':'live','replay':False,'authorized':False,'interface':'lo'});self.assertEqual(r.status_code,400);self.assertIn('authorization',r.text)
    def test_artifact_path_validation(self):
        c=self.create();self.assertEqual(self.client.get(f'/api/cases/{c}/artifacts/options.json').status_code,404)
    def test_home_static(self):
        r=self.client.get('/');self.assertEqual(r.status_code,200);self.assertIn('PacketOracle',r.text);self.assertIn('Content-Security-Policy',r.headers);self.assertEqual(self.client.get('/app.js').status_code,200)

    def test_static_encoding_and_motion(self):
        from unittest.mock import patch
        original=Path.read_text
        def windows_default(path,*args,**kwargs):
            if not args and kwargs.get('encoding') is None:
                kwargs['encoding']='cp1252'
            return original(path,*args,**kwargs)
        with patch.object(Path,'read_text',windows_default):
            r=self.client.get('/')
            self.assertEqual(r.status_code,200)
            self.assertIn('charset=utf-8',r.headers['content-type'].lower())
            self.assertIn('Automatic - Scapy if installed',r.text)
            self.assertIn('radar-sweep',r.text)
            for path in ('/app.js','/style.css'):
                resp=self.client.get(path)
                self.assertEqual(resp.status_code,200)
                self.assertIn('charset=utf-8',resp.headers['content-type'].lower())
                self.assertNotIn('\ufffd',resp.text)
