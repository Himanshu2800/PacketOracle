"""Run the public-mode API in a separate interpreter to preserve local test state."""
import os
import subprocess
import sys
import textwrap
import unittest

@unittest.skipUnless(sys.platform=='linux','Public worker uses Linux resource limits')
class PublicWebTests(unittest.TestCase):
    def test_anonymous_sessions_and_offline_analysis(self):
        script=textwrap.dedent("""
            import re, tempfile, time
            from pathlib import Path
            from fastapi.testclient import TestClient
            from console.app import app, CASES, expire_cases
            from ctf.generate_fixtures import pcap, packet
            with TestClient(app,base_url='http://127.0.0.1:8765') as a:
                b=TestClient(app,base_url='http://127.0.0.1:8765')
                for client in (a,b):
                    page=client.get('/')
                    assert page.status_code==200,page.text
                    assert 'Anonymous web workspace' in page.text
                    client.headers['X-Console-Token']=re.search(r'name="console-token" content="([^"]+)"',page.text)[1]
                assert a.get('/api/capabilities').json()['public']
                assert a.get('/api/capabilities',headers={'Origin':'https://evil.example'}).status_code==403
                assert a.get('/api/capabilities',headers={'X-Console-Token':'invalid'}).status_code==403
                c=a.post('/api/cases').json()['id']
                u='/api/cases/'+c
                assert b.get(u).status_code==404
                assert b.delete(u).status_code==404
                assert b.get(u+'/download/report').status_code==404
                assert b.put(u+'/upload/capture',content=b'bad').status_code==404
                assert b.get('/api/cases').json()==[]
                assert a.post(u+'/start',json={'mode':'live','replay':False}).status_code==400
                assert a.put(u+'/upload/tls',content=b'secret').status_code==400
                with tempfile.TemporaryDirectory() as d:
                    p=Path(d)/'test.pcap';pcap(p,[packet(b'CTF{anonymous_fixture}')])
                    assert a.put(u+'/upload/capture',content=p.read_bytes()).status_code==200
                r=a.post(u+'/start',json={'mode':'ctf','stego':False})
                assert r.status_code==200,r.text
                for _ in range(200):
                    r=a.get(u).json()
                    if r['status'] not in ('running','stopping'):break
                    time.sleep(.05)
                assert r['status']=='complete',r
                assert 'CTF{anonymous_fixture}' in r['report']['answer']['values'],r
                assert not (CASES[c]['root']/'capture.pcap').exists()
                assert a.get(u+'/download/report').status_code==200
                CASES[c]['expires']=0
                expire_cases()
                assert a.get(u).status_code==404
                b.close()
        """)
        env={**os.environ,'PACKETORACLE_PUBLIC_ORIGIN':'http://127.0.0.1:8765'}
        result=subprocess.run([sys.executable,'-c',script],env=env,capture_output=True,text=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
