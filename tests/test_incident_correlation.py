import unittest

from core.triage_groups import correlate_incidents, group_findings


def event(identifier, findings, client='10.0.0.1'):
    return dict(finding_id=identifier, source=client, destination='8.8.8.8', protocol='TCP',
                start_utc='2026-01-01T00:00:00Z', end_utc='2026-01-01T00:00:01Z',
                findings=[dict(rule=rule, metrics=metrics) for rule, metrics in findings])


class IncidentCorrelationTests(unittest.TestCase):
    def test_same_client_and_host_download_precedes_callbacks(self):
        host = 'example.test'
        download = event('download', [('HTTP_EXECUTABLE_DOWNLOAD', dict(http_host=host, response_time=100))])
        callbacks = [event(str(t), [
            ('HTTP_REPEATED_POST', dict(http_host=host, request_time=t)),
            ('HTTP_PERIODIC_POST', dict(http_host=host, request_time=t, evidence_frames=[t])),
            ('CROSS_FLOW_BEACON', {}),
        ]) for t in (50, 200, 400, 600)]
        different_client = event('different', [
            (f['rule'], f['metrics']) for f in callbacks[1]['findings']], client='10.0.0.2')
        [incident] = correlate_incidents([download, *callbacks, different_client])
        self.assertEqual(incident['severity'], 'high')
        self.assertEqual(incident['sample_flow_finding_ids'], ['200', '400', '600', 'download'])
        self.assertEqual(incident['periodic_evidence_frames'], [200, 400, 600])
        self.assertEqual(correlate_incidents([download, *callbacks[:3]]), [])
        for callback in callbacks[1:]:
            for finding in callback['findings'][:2]:
                finding['metrics']['request_time'] += 6 * 3600
        [delayed] = correlate_incidents([download, *callbacks])
        self.assertEqual((delayed['severity'], delayed['score']), ('medium', .65))
        group = next(g for g in group_findings(callbacks)['groups'] if g['rule'] == 'HTTP_CALLBACK')
        self.assertEqual(group['flow_count'], 4)
        self.assertEqual(len(group['rules']), 3)
