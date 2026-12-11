import unittest
from core.http_metadata import request_metadata
from core.intel import Intel
from test_detection import analyze, packet, rules

class HttpDetectionTests(unittest.TestCase):
    def rows(self,n=10,version='1.0',spacing=1):
        for i in range(n):
            yield dict(packet(i*spacing,sport=40000+i,dport=80),frame=i+1,http_request=request_metadata(f'POST / HTTP/{version}\r\nHost: example.test:80\r\n\r\n'.encode()))

    def test_header_validation(self):
        self.assertEqual(request_metadata(b'POST /x HTTP/1.0\r\nHost: Example.Test:8080\r\n\r\nsecret'),{'host':'example.test','method':'POST','version':'1.0'})
        for payload in (b'POST / HTTP/1.0\r\nHost: example.test',b'POST / HTTP/1.0\r\nHost: x.test\r\nHost: y.test\r\n\r\n',b'not HTTP',b'POST / HTTP/1.0\r\nHost: 8.8.8.8\r\n\r\n'):
            self.assertIsNone(request_metadata(payload))
    def test_opaque_query_requires_multiple_connections_with_replies(self):
        query = 'A%7nEe34%%v66321' * 5
        request = f'GET /pixel.png?{query} HTTP/1.1\r\nHost: example.test\r\nCache-Control: no-cache\r\n\r\n'
        metadata = request_metadata(request.encode())
        self.assertTrue(metadata['opaque_callback_query'])
        self.assertNotIn('opaque_callback_query', request_metadata(request.replace('%', 'F').encode()))
        self.assertNotIn('opaque_callback_query',
                         request_metadata(request.replace('Cache-Control:', 'User-Agent:').encode()))

        rows = []
        for index in range(2):
            stamp, port = index * 10, 43000 + index
            rows.append(dict(packet(stamp, sport=port, dport=80), http_request=metadata))
            rows.append(dict(packet(stamp + 1, src='8.8.8.8', dst='10.0.0.1', sport=80, dport=port),
                             payload_length=100))
        rule = 'HTTP_OPAQUE_QUERY_CALLBACK'
        self.assertIn(rule, rules(analyze(rows)))
        self.assertNotIn(rule, rules(analyze(rows[:2])))
        self.assertNotIn(rule, rules(analyze(rows[::2])))

    def test_opaque_callback_context_requires_two_recent_same_host_anchors(self):
        query = 'A%7nEe34%%v66321' * 5
        rows = []
        for stamp, port, host, target in (
            (0, 43000, 'example.test', f'/pixel.png?{query}'),
            (6, 43001, 'example.test', f'/pixel.png?{query}'),
            (31, 43002, 'example.test', '/update'),
            (33, 43003, 'other.test', '/update'),
            (52, 43004, 'example.test', '/update'),
        ):
            request = f'GET {target} HTTP/1.1\r\nHost: {host}\r\nCache-Control: no-cache\r\n\r\n'
            rows.append(dict(packet(stamp, sport=port, dport=80), frame=port,
                             http_request=request_metadata(request.encode())))
            rows.append(dict(packet(stamp + .5, src='8.8.8.8', dst='10.0.0.1', sport=80, dport=port),
                             payload_length=100))
        matches = {key[2] for key, flow in analyze(rows).items()
                   if any(item['rule'] == 'C2_HTTP_ENDPOINT_ACTIVITY' for item in flow['findings'])}
        self.assertEqual(matches, {43002})

    def test_referrer_links_exact_prior_callback_for_same_client(self):
        query = 'A%7nEe34%%v66321' * 5
        target = f'/pixel.png?{query}'
        anchor = request_metadata(
            f'GET {target} HTTP/1.1\r\nHost: example.test\r\nCache-Control: no-cache\r\n\r\n'.encode()
        )
        rows = []
        for stamp, port in ((0, 43000), (1, 43001)):
            rows.append(dict(packet(stamp, sport=port, dport=80), http_request=anchor, frame=port))
            rows.append(dict(packet(stamp + .5, src='8.8.8.8', dst='10.0.0.1', sport=80, dport=port),
                             payload_length=100))
        for stamp, port, client, url in (
            (3, 43002, '10.0.0.1', f'http://example.test{target}'),
            (4, 43003, '10.0.0.2', f'http://example.test{target}'),
            (5, 43004, '10.0.0.1', f'http://example.test{target}different'),
            (130, 43005, '10.0.0.1', f'http://example.test{target}'),
        ):
            meta = request_metadata(
                f'GET /asset.png HTTP/1.1\r\nHost: assets.test\r\nReferer: {url}\r\n\r\n'.encode()
            )
            rows.append(dict(packet(stamp, src=client, dst='1.1.1.1', sport=port, dport=80),
                             http_request=meta, frame=port))
            rows.append(dict(packet(stamp + .5, src='1.1.1.1', dst=client, sport=80, dport=port),
                             payload_length=100))

        flows = analyze(rows)
        matches = {key[2]: finding for key, flow in flows.items() for finding in flow['findings']
                   if finding['rule'] == 'C2_HTTP_REFERRER_LINK'}
        self.assertEqual(set(matches), {43002})
        self.assertEqual(matches[43002]['metrics']['evidence_frames'], [43001, 43002])

    def test_generic_cross_flow(self):
        flows=analyze(self.rows()); self.assertEqual(rules(flows),{'HTTP_REPEATED_POST'})
        for f in flows.values(): self.assertIn('evidence_frame',f['findings'][0]['metrics'])
    def test_single_flow_retransmission_not_threshold(self):
        one=next(self.rows()); self.assertNotIn('HTTP_REPEATED_POST',rules(analyze([one]*30)))
    def test_negative_cases(self):
        for rows in (self.rows(9),self.rows(version='1.1')):
            self.assertNotIn('HTTP_REPEATED_POST',rules(analyze(rows)))
    def test_periodic_posts_across_destination_ips(self):
        rows = list(self.rows(spacing=240))
        for row in rows[::2]:
            row['dst'] = '1.1.1.1'
        flows = analyze(rows)
        self.assertEqual(rules(flows), {'HTTP_PERIODIC_POST'})
        for flow in flows.values():
            self.assertEqual(flow['findings'][0]['metrics']['median_interval_seconds'], 240)

    def test_irregular_long_interval_posts(self):
        rows = list(self.rows(spacing=240))
        rows[-1]['time'] += 600
        self.assertNotIn('HTTP_PERIODIC_POST', rules(analyze(rows)))

    def test_exact_domain_intel(self):
        flows=analyze(self.rows(1)); intel=Intel([{'type':'domain','indicator':'EXAMPLE.test','label':'lab'}]); matches=intel.enrich(flows)
        self.assertEqual(len(matches),1); self.assertEqual(rules(flows),{'IOC_DOMAIN_MATCH'})
        self.assertEqual(matches[0]['matches'][0]['host'],'example.test')
        self.assertEqual(Intel([{'type':'domain','indicator':'other.test'}]).enrich(analyze(self.rows(1))),[])

    def test_recurring_compact_form_posts_require_distinct_connections_and_responses(self):
        def traffic(paths, replies=True):
            for i, path in enumerate(paths):
                stamp, port = i * 60, 41000 + i
                payload = (f'POST {path} HTTP/1.1\r\nHost: example.test\r\n'
                           'Content-Type: application/x-www-form-urlencoded\r\n'
                           'Content-Length: 27\r\n\r\n').encode()
                yield dict(packet(stamp, src='9.9.9.9', sport=port, dport=80),
                           frame=i + 1, http_request=request_metadata(payload))
                if replies:
                    yield dict(packet(stamp + .5, src='8.8.8.8', dst='9.9.9.9', sport=80, dport=port),
                               payload_length=100)
        self.assertIn('HTTP_RECURRING_FORM_POST', rules(analyze(traffic(['/check'] * 12))))
        self.assertNotIn('HTTP_RECURRING_FORM_POST', rules(analyze(traffic(['/check'] * 12, False))))
        self.assertNotIn('HTTP_RECURRING_FORM_POST', rules(analyze(traffic([f'/route/{i}' for i in range(12)]))))

    def test_recurring_query_distinguishes_unrelated_paths_and_browser_headers(self):
        def traffic(second_route, browser=False):
            for i in range(12):
                stamp, sport = i * 60, 41000 + i
                host = 'primary.test' if i < 8 else 'alias.test'
                route = '/check' if i < 8 else second_route
                header = 'Cookie: session=opaque\r\n' if browser else ''
                payload = (f'GET {route}?id={i} HTTP/1.1\r\nHost: {host}\r\n'
                           f'User-Agent: sample-client\r\n{header}\r\n').encode()
                yield dict(packet(stamp, sport=sport, dport=80), frame=i + 1,
                           http_request=request_metadata(payload))
                yield dict(packet(stamp + 1, src='8.8.8.8', dst='10.0.0.1', sport=80, dport=sport),
                           payload_length=100)

        for route, browser, expected in (('/check', False, 12), ('/other', False, 8), ('/check', True, 0)):
            flows = analyze(traffic(route, browser))
            actual = sum('HTTP_RECURRING_QUERY' in {f['rule'] for f in flow['findings']}
                         for flow in flows.values())
            self.assertEqual(actual, expected)

    def test_alias_requires_two_shared_repeated_routes(self):
        def requests(alias_routes):
            entries = [('primary.test', '/check')] * 8 + [('primary.test', '/next')] * 3
            entries.extend(('alias.test', route) for route in alias_routes for _ in range(3))
            for i, (host, route) in enumerate(entries):
                stamp, sport = i * 60, 41000 + i
                payload = (f'GET {route}?id={i} HTTP/1.1\r\nHost: {host}\r\n'
                           'User-Agent: sample-client\r\n\r\n').encode()
                yield dict(packet(stamp, sport=sport, dport=80),
                           http_request=request_metadata(payload))
                yield dict(packet(stamp + 1, src='8.8.8.8', dst='10.0.0.1',
                                  sport=80, dport=sport), payload_length=100)

        for routes, expected in ((('/check', '/next'), 17), (('/check', '/other'), 14)):
            flows = analyze(requests(routes))
            actual = sum('HTTP_RECURRING_QUERY' in {f['rule'] for f in flow['findings']}
                         for flow in flows.values())
            self.assertEqual(actual, expected)
