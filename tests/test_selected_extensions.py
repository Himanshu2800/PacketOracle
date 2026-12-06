import io,struct,tempfile,unittest
from pathlib import Path
from ctf.generate_fixtures import pcap,packet
from ctf.engine import analyze
from ctf.tls import parse_rows
from ctf.wireless import decode
from live.__main__ import Windows,replay
from core.threat_detector import DetectionConfig

def wifi_pcap(path,frames,link=105):
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,link))
        for i,b in enumerate(frames):f.write(struct.pack('<IIII',1700000000+i,0,len(b),len(b))+b)
def beacon(ssid=b'TrainingLab',channel=6):
    return b'\x80\x00\x00\x00'+b'\xff'*6+bytes.fromhex('020000000001')*2+b'\x00\x00'+b'\x00'*8+b'\x64\x00\x11\x00'+bytes([0,len(ssid)])+ssid+bytes([3,1,channel,48,2,1,0])
def image_flag(value):
    from PIL import Image
    bits=[int(b) for x in value for b in f'{x:08b}'];pixels=bytearray([128]*768)
    for i,b in enumerate(bits):pixels[i]|=b
    im=Image.frombytes('RGB',(16,16),bytes(pixels));out=io.BytesIO();im.save(out,format='PNG');return out.getvalue()

class SelectedTests(unittest.TestCase):
    def test_wireless_ssid(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'wireless.pcap';wifi_pcap(p,[beacon()]);r=analyze(p,'Which SSID?');self.assertEqual(r['answer']['values'],['TrainingLab']);self.assertEqual(r['answer']['frames'],[1]);self.assertEqual(r['wireless']['networks'][0]['security'],'RSN advertised')
    def test_radiotap_channel(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'radio.pcap';wifi_pcap(p,[b'\x00\x00\x08\x00\x00\x00\x00\x00'+beacon(channel=11)],127);self.assertEqual(analyze(p,'Wi-Fi channel?')['answer']['values'],['11'])
    def test_protected(self):
        b=b'\x08\x40'+b'\x00'*22+b'\xaa\xaa\x03\x00\x00\x00\x08\x00'+packet(b'CTF{not_plain}')[14:];r=decode(105,b);self.assertTrue(r['protected']);self.assertNotIn('ip',r)
    def test_cleartext_wifi(self):
        b=b'\x08\x00'+b'\x00'*22+b'\xaa\xaa\x03\x00\x00\x00\x08\x00'+packet(b'CTF{wifi_clear}')[14:]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'wifi.pcap';wifi_pcap(p,[b]);self.assertEqual(analyze(p)['answer']['values'],['CTF{wifi_clear}'])
    def test_stego(self):
        try:import PIL
        except ImportError:self.skipTest('Pillow absent')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'image.pcap';pcap(p,[packet(image_flag(b'CTF{pixel_evidence}'))]);r=analyze(p,stego=True);self.assertIn('CTF{pixel_evidence}',r['answer']['values']);self.assertTrue(any('LSB' in f['source'] for f in r['flags']))
    def test_tls_rows(self):
        self.assertEqual(list(parse_rows(['7\t43:54:46:7b:78:7d','bad\t11','8\tzz'])),[(7,b'CTF{x}')])
    def test_replay(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'r.pcap';pcap(p,[packet(b'',proto=6,dport=i+1,flags=2) for i in range(20)]);out=[];replay(p,Windows(30,100,100,DetectionConfig()),out.append);self.assertEqual(len(out),1);self.assertEqual(out[0]['stats']['parsed'],20);self.assertTrue(out[0]['alerts']);self.assertTrue(out[0]['complete'])
    def test_replay_drop(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'r.pcap';pcap(p,[packet(b'')]*4);out=[];replay(p,Windows(30,2,100,DetectionConfig()),out.append);self.assertEqual(out[0]['stats']['application_drops'],2);self.assertFalse(out[0]['complete'])
