"""Deterministic triage grouping; groups are not confirmed incidents."""
def group_findings(timeline):
    groups={}
    for e in timeline:
        for f in e.get('findings',[]):
            host=f.get('metrics',{}).get('http_host')
            key=(e['source'],e['destination'],e['protocol'],f['rule'],host)
            g=groups.setdefault(key,dict(source=key[0],destination=key[1],protocol=key[2],rule=key[3],host=host,
                flow_count=0,first_utc=e['start_utc'],last_utc=e['end_utc'],sample_finding_ids=[]))
            g['flow_count']+=1;g['first_utc']=min(g['first_utc'],e['start_utc']);g['last_utc']=max(g['last_utc'],e['end_utc'])
            if len(g['sample_finding_ids'])<5:g['sample_finding_ids'].append(e['finding_id'])
    rows=sorted(groups.values(),key=lambda g:(-g['flow_count'],g['source'],g['destination'],g['rule'],g['host'] or ''))
    return dict(total_groups=len(rows),groups=rows[:1000],note='Groups consolidate repetitive rule matches by endpoint pair, protocol and HTTP host. A flow may appear in multiple groups; groups are not confirmed incidents. Full findings remain in the timeline.')
