"""Generate small labeled synthetic PCAPs with Scapy for end-to-end validation."""
import argparse
from pathlib import Path
from core.evidence import atomic_json


def generate(out):
    from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, wrpcap
    out.mkdir(parents=True,exist_ok=False)
    manifest=[]
    def save(name, packets, labels):
        for t,p in packets:p.time=1700000000+t
        wrpcap(str(out/name),[p for _,p in packets]);manifest.append({'pcap':name,'labels':labels})
    def tcp(sport=40000,dport=443,flags='A',src='10.0.0.1',dst='192.0.2.44',seq=0,payload=b''):
        p=Ether()/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags=flags,seq=seq)
        return p/Raw(payload) if payload else p
    save('normal.pcap',[(0,tcp()),(0.35,tcp(seq=1,payload=b'hello'))],[])
    save('beacon.pcap',[(i*10,tcp(seq=i,payload=b'x')) for i in range(6)],['C2_BEACON'])
    save('scan.pcap',[(i*.2,tcp(dport=2000+i,flags='S')) for i in range(15)],['PORT_SCAN'])
    save('repeated-starts.pcap',[(i*.2,tcp(sport=41000+i,dport=22,flags='S')) for i in range(5)],['BRUTE_FORCE'])
    save('icmp.pcap',[(i*.01,Ether()/IP(src='10.0.0.1',dst='192.0.2.44')/ICMP(seq=i)) for i in range(30)],['ICMP_FLOOD'])
    save('dns.pcap',[(i*.2,Ether()/IP(src='10.0.0.1',dst='192.0.2.44')/UDP(sport=42000,dport=53)/DNS(id=i,qd=DNSQR(qname=b'a'*50+b'.'+b'b'*30+b'.test'))) for i in range(5)],['DNS_TUNNELING'])
    atomic_json(manifest,out/'manifest.json')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',type=Path);a=p.parse_args();generate(a.directory)


if __name__=='__main__':main()
