import tempfile,unittest,re
from pathlib import Path
from ctf.engine import analyze,scan,FLAG
from ctf.benchmark import run
from ctf.generate_fixtures import generate,packet,pcap

class CTFTests(unittest.TestCase):
    def test_45_case_corpus(self):
        with tempfile.TemporaryDirectory() as d:
            generate(Path(d));r=run(Path(d)/'manifest.json');self.assertEqual(r['total'],45);self.assertEqual(r['passed'],45)
    def test_custom_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'custom.pcap';pcap(p,[packet(b'CHAL{test_value}')]);r=analyze(p,prefix='CHAL');self.assertEqual(r['answer']['values'],['CHAL{test_value}'])
    def test_academy_default_prefix_with_repeated_noise(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'academy.pcap'
            noise=packet(b'gc2VjcmV0OiBwaWNvQ1RGe',6)
            pcap(p,[noise]*500+[packet(b'academy{regression_example_123}',6)]+[noise]*500)
            r=analyze(p)
            self.assertEqual(r['answer']['values'],['academy{regression_example_123}'])
            self.assertEqual(r['answer']['frames'],[501])
    def test_ambiguity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'two.pcap';pcap(p,[packet(b'CTF{one}'),packet(b'CTF{two}')]);self.assertEqual(analyze(p)['answer']['status'],'ambiguous')
    def test_truncated_capture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.pcap';pcap(p,[packet(b'hello')]);p.write_bytes(p.read_bytes()[:-1]);self.assertRaises(ValueError,analyze,p)
    def test_decode_budget(self):
        self.assertEqual(scan(b'Q1RGe2hlbGxvfQ==',re.compile(FLAG),budget=[0,100]),[])
