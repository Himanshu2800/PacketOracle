"""Offline network forensic triage CLI."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from core.evidence import fingerprint, validate_output
from core.pcap_reader import iter_pcap
from core.packet_analyzer import iter_parsed
from core.flow_manager import build_flows
from core.feature_engine import extract_flow_features
from core.threat_detector import DetectionConfig, analyze_behaviors, detect_cross_flow_patterns
from core.report_generator import save_report
from core.sessions import SessionTracker
from core.intel import Intel


def main(argv=None, *, capture_name=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == '--gui':
        from console.__main__ import main as gui_main
        return gui_main(argv[1:])
    if argv and argv[0] == '--live':
        from live.__main__ import main as live_main
        return live_main(argv[1:])
    if argv and argv[0] == '--ctf':
        from ctf.__main__ import main as ctf_main
        return ctf_main(argv[1:])
    parser = argparse.ArgumentParser(description='Offline PCAP network forensic triage')
    parser.add_argument('pcap_path', nargs='?')
    parser.add_argument('-o', '--output', default='reports/forensic_report.json')
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--no-geoip', action='store_true')
    parser.add_argument('--config', type=Path, help='JSON object overriding detection thresholds')
    parser.add_argument('--max-packets', type=int, default=1_000_000)
    parser.add_argument('--max-flows', type=int, default=100_000)
    parser.add_argument('--max-file-mib', type=int, default=1024)
    parser.add_argument('--sessions', action='store_true', help='Collect bounded transport session evidence')
    parser.add_argument('--session-idle', type=int, default=120)
    parser.add_argument('--max-sessions', type=int, default=10000)
    parser.add_argument('--session-buffer-mib', type=int, default=16)
    parser.add_argument('--intel', type=Path, help='Offline JSON IP/CIDR or exact HTTP domain indicator feed')
    args = parser.parse_args(argv)
    try:
        path = Path(args.pcap_path or input('Enter PCAP file path: ').strip())
        if min(args.max_packets, args.max_flows, args.max_file_mib) <= 0:
            raise ValueError('Resource limits must be positive')
        if not path.is_file() or path.stat().st_size > args.max_file_mib * 1024**2:
            raise ValueError('Input is not a regular file or exceeds the file size limit')
        validate_output(path, args.output)
        if args.config:
            validate_output(args.config, args.output)
        if Path(args.output).exists() and not args.overwrite:
            raise FileExistsError('Report already exists; choose a new path or use --overwrite')
        overrides = json.loads(args.config.read_text(encoding='utf-8')) if args.config else {}
        if not isinstance(overrides, dict):
            raise ValueError('Detection configuration must be a JSON object')
        cfg = DetectionConfig(**overrides)
        if args.intel:
            validate_output(args.intel, args.output)
        intel = Intel.load(args.intel) if args.intel else None
        tracker = SessionTracker(args.session_idle, args.max_sessions, args.session_buffer_mib*1024**2) if args.sessions else None
        before = fingerprint(path)
        stats = dict(packets_seen=0, packets_parsed=0, packets_skipped=0)
        def observed():
            for packet in iter_parsed(iter_pcap(path, args.max_packets), stats, include_transport=bool(tracker)):
                if tracker:
                    tracker.observe(packet)
                    packet.pop('transport_payload', None)
                yield packet
        flows = build_flows(observed(), args.max_flows)
        if fingerprint(path) != before:
            raise ValueError('Input changed during analysis; report not written')
        analyzed = detect_cross_flow_patterns(analyze_behaviors(extract_flow_features(flows), cfg), cfg)
        intel_matches = intel.enrich(analyzed) if intel else []
        validate_output(path, args.output)
        report = save_report(analyzed, args.output, evidence={**before, 'filename': capture_name or before['filename']}, capture_stats=stats,
                             config=asdict(cfg), geo=not args.no_geoip, overwrite=args.overwrite,
                             sessions=tracker.report() if tracker else None, intel_matches=intel_matches,
                             intel_enabled=bool(intel))
        print(f"Packets: {stats['packets_seen']} | parsed: {stats['packets_parsed']} | flows: {len(flows)}")
        print(f"Suspicious flows: {sum(f['behavior'] != 'NORMAL' for f in analyzed.values())}")
        print(f'Report: {report}')
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        # CLI boundary: avoid partial report or traceback on malformed/unreadable input.
        print(f'Analysis failed: {exc or type(exc).__name__}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
