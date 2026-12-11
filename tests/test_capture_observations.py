from types import SimpleNamespace
import unittest

from core.capture_observations import CaptureObservations, cross_domain_post_groups, mqtt_connect
from core.flow_manager import build_flows
from core.http_metadata import request_metadata
from core.threat_detector import DetectionConfig
from core.triage_groups import cross_domain_post_incidents


def packet(frame, payload, *, response=False, sport=50000, dport=80, timestamp=None):
    source, destination = '10.0.0.1', '8.8.8.8'
    if response:
        source, destination = destination, source
        sport, dport = dport, sport
    return SimpleNamespace(frame=frame, frames=(), scope=(), data=payload, flags=0,
                           src=source, dst=destination, sport=sport, dport=dport,
                           timestamp=frame if timestamp is None else timestamp)


class CaptureObservationsTests(unittest.TestCase):
    def test_cross_domain_posts_count_unique_flow_host_pairs(self):
        rows = []
        for index, path in enumerate(('0001', 'ab2c', 'dddd', 'e5f6')):
            host = f'site{index}.example'
            request = (f'POST /{path}/ HTTP/1.1\r\nHost: {host}\r\nUser-Agent: client\r\n'
                       'Content-Length: 40000\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n')
            rows.append(dict(src='10.0.0.1', dst='8.8.8.8', sport=40000 + index, dport=80,
                             protocol='TCP', time=index, length=100, frame=index + 1,
                             http_request=request_metadata(request.encode())))
        self.assertEqual(cross_domain_post_groups(build_flows(rows[:3]))['total_groups'], 0)
        [group] = cross_domain_post_groups(build_flows(rows + rows))['cross_domain_post_groups']
        self.assertEqual(group['distinct_hostnames'], 4)
        self.assertEqual(group['observed_flow_host_pairs'], 4)
        self.assertEqual(group['sample_evidence_frames'], [1, 2, 3, 4])

    def test_post_incident_requires_repeated_hosts_and_multiple_addresses(self):
        group = dict(client='10.0.0.1', destination_port=80, distinct_hostnames=6,
                     repeated_hostnames=4, distinct_destination_addresses=4, distinct_flows=24,
                     first_seen=1, last_seen=45, sample_evidence_frames=[1, 2])
        for field, value in (('repeated_hostnames', 3), ('distinct_destination_addresses', 1),
                             ('distinct_flows', 19)):
            with self.subTest(field=field):
                self.assertEqual(cross_domain_post_incidents(
                    {'cross_domain_post_groups': [{**group, field: value}]}), [])
        [incident] = cross_domain_post_incidents({'cross_domain_post_groups': [group]})
        self.assertEqual(incident['unique_flow_count'], 24)
        self.assertEqual(incident['behavior_evidence']['sample_evidence_frames'], [1, 2])

    def test_attachment_requires_matching_get_and_complete_headers(self):
        observer = CaptureObservations()
        response = (b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n'
                    b'Content-Length: 16\r\nContent-Disposition: attachment; filename="sample.exe"\r\n\r\n')
        observer.observe(packet(1, response, response=True))
        observer.observe(packet(2, b''), ({'host': 'example.test', 'method': 'GET', 'user_agent': 'PowerShell'}, [2], 2))
        observer.observe(packet(3, response[:-4], response=True))
        observer.observe(packet(4, response, response=True, sport=50001))
        self.assertEqual(observer.attachments, [])
        observer.observe(packet(5, response + b'MZ', response=True))
        observer.observe(packet(6, response, response=True))
        self.assertEqual(len(observer.attachments), 1)
        self.assertEqual(observer.attachments[0]['request_frames'], [2])
        self.assertEqual(observer.attachments[0]['response_frames'], [5])
        self.assertTrue(observer.attachments[0]['mz_magic'])
        self.assertEqual(observer.attachments[0]['content_type'], 'application/octet-stream')
        self.assertEqual(observer.attachments[0]['user_agent'], 'PowerShell')

    def test_mqtt_connection_cadence_and_duplicate_ports(self):
        payload = bytes.fromhex('10 0c 00 04 4d 51 54 54 04 02 00 3c 00 00')
        observer = CaptureObservations()
        self.assertFalse(mqtt_connect(payload[:-1]))
        for n in range(8):
            connect = packet(n + 1, payload, sport=50000 + n, dport=1883, timestamp=n * 975)
            observer.observe(connect)
            observer.observe(connect)
        [cadence] = observer.report(DetectionConfig())['periodic_mqtt']
        self.assertEqual(cadence['severity'], 'informational')
        self.assertEqual(cadence['median_interval_seconds'], 975)
        self.assertEqual(cadence['distinct_connections'], 8)

    def test_cleartext_executable_reference_retains_frames_and_discards_query(self):
        observer = CaptureObservations()
        first = b'[update]\r\nurl=http://downloads.example.test:8080/update.exe?token=redacted\r\n'
        second = b'md5=' + b'a' * 32 + b'\r\n'
        chunks = b''.join(f'{len(part):x}\r\n'.encode() + part + b'\r\n' for part in (first, second))
        head = (b'HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n')
        request = ({'host': 'updates.example.test', 'method': 'GET'}, [7], 7)
        observer.observe(packet(7, b''), request)
        observer.observe(packet(8, head + chunks[:-4], response=True))
        self.assertEqual(observer.update_references, [])
        observer.observe(packet(7, b''), request)
        observer.observe(packet(9, head + chunks + b'0\r\n\r\n', response=True))
        self.assertEqual(observer.report(DetectionConfig())['http_update_references'], [{
            'manifest_host': 'updates.example.test', 'download_host': 'downloads.example.test',
            'download_port': 8080, 'filename': 'update.exe', 'declared_md5': 'a' * 32,
            'client': '10.0.0.1', 'server': '8.8.8.8', 'request_frames': [7], 'response_frames': [9],
        }])
