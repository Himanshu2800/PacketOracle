import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from ctf.capture import records
from ctf.generate_fixtures import packet, pcap
from tools.ctu_benchmark import score_capture


class CTUBenchmarkTests(unittest.TestCase):
    def test_counts_only_observable_c2_records_with_c2_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / 'sample.pcap'
            ratings = Path(tmp) / 'sample.binetflow'
            pcap(capture, [
                packet(b'one', src='10.0.0.1', dst='8.8.8.8', sport=40001, dport=80),
                packet(b'two', src='10.0.0.1', dst='8.8.8.8', sport=40002, dport=80),
                packet(b'three', src='10.0.0.1', dst='8.8.8.8', sport=40003, dport=80),
            ])
            _, stamp, _, _ = next(records(capture))
            when = datetime.fromtimestamp(stamp, timezone.utc)
            start = when.strftime('%Y/%m/%d %H:%M:%S.%f')
            ratings.write_text(
                'StartTime,Dur,Proto,SrcAddr,Sport,DstAddr,Dport,Label\n'
                + '\n'.join(f'{start},1,udp,10.0.0.1,{port},8.8.8.8,80,{label}'
                            for port, label in ((40001, 'flow=From-Botnet-V1-UDP-CC1'),
                                                (40002, 'flow=From-Botnet-V1-UDP-CC1'),
                                                (40003, 'flow=From-Normal'),
                                                (40004, 'flow=From-Botnet-V1-UDP-CC1')))
                + '\n', encoding='utf-8')
            findings = [
                dict(protocol='UDP', source='8.8.8.8', source_port=80,
                     destination='10.0.0.1', destination_port=port,
                     start_utc=when.isoformat(), end_utc=when.isoformat(),
                     findings=[dict(rule=rule)])
                for port, rule in ((40001, 'C2_BEACON'), (40002, 'C2_ENDPOINT_CONNECTION'),
                                   (40003, 'PORT_SCAN'))
            ]
            result = score_capture(capture, ratings, {'timeline': findings}, ZoneInfo('UTC'))
        self.assertEqual((result['matched_c2'], result['observable_c2'], result['labeled_c2']),
                         (1, 2, 3))
        self.assertEqual((result['normal_c2_matches'], result['observable_normal']), (0, 1))
        self.assertEqual(result['context_only_c2_matches'], 1)
