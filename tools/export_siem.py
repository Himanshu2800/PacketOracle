"""Offline JSON-lines exports; no network access or credentials."""
import argparse
import json
from pathlib import Path
from core.evidence import validate_output


def events(report):
    evidence = (report.get('evidence') or {}).get('sha256')
    for event in report['timeline']:
        for finding in event['findings']:
            yield {'event_id': event['finding_id']+':'+finding['rule'], 'timestamp':event['start_utc'],
                   'evidence_sha256':evidence, 'source_ip':event['source'], 'destination_ip':event['destination'],
                   'source_port':event['source_port'], 'destination_port':event['destination_port'],
                   'protocol':event['protocol'].lower(), 'rule':finding['rule'], 'severity':finding['severity'],
                   'score':finding['score'], 'reason':finding['reason'], 'technique':finding['candidate_attack_technique'],
                   'metrics':finding['metrics'], 'intel_matches':event.get('intel_matches',[]), 'dataset':'pcap.triage'}


def ecs(row):
    src, dst = {'ip':row['source_ip']}, {'ip':row['destination_ip']}
    if row['source_port'] is not None:
        src['port'] = row['source_port']
    if row['destination_port'] is not None:
        dst['port'] = row['destination_port']
    obj = {'@timestamp':row['timestamp'], 'ecs':{'version':'8.11.0'},
           'event':{'id':row['event_id'], 'kind':'alert', 'category':['network'], 'type':['info'], 'dataset':'pcap.triage',
                    'reason':row['reason']}, 'source':src, 'destination':dst,
           'network':{'transport':row['protocol']}, 'rule':{'name':row['rule']},
           'pcap':{'evidence_sha256':row['evidence_sha256'], 'score':row['score'], 'severity':row['severity'],
                   'candidate_attack_technique':row['technique'], 'metrics':row['metrics'], 'intel_matches':row['intel_matches']}}
    return obj


def serialize(report, format):
    for row in events(report):
        if format == 'elastic-bulk':
            yield {'index':{'_index':'pcap-triage', '_id':row['event_id']}}
        yield ecs(row) if format in ('ecs','elastic-bulk') else row


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('report',type=Path); p.add_argument('output',type=Path)
    p.add_argument('--format',choices=['ecs','elastic-bulk','wazuh','sentinel'],required=True)
    a=p.parse_args(); validate_output(a.report,a.output)
    report=json.loads(a.report.read_text(encoding='utf-8'))
    if report.get('schema_version') not in ('2.0','2.1'):
        p.error('Expected a forensic report schema 2.x')
    a.output.parent.mkdir(parents=True,exist_ok=True)
    # Exclusive create; report stays untouched. Remove partial output on failure.
    with a.output.open('x',encoding='utf-8') as f:
        try:
            for row in serialize(report,a.format):
                f.write(json.dumps(row,allow_nan=False)+'\n')
        except BaseException:
            f.close(); a.output.unlink(); raise
    print(a.output)


if __name__=='__main__':
    main()
