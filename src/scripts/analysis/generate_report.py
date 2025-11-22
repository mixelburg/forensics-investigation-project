#!/usr/bin/env python3
"""Generate forensic_report.md combining summaries and selected CSV excerpts.
Inputs (defaults, override via CLI flags):
  --access-summary (default analysis/access_summary.txt)
  --auth-summary (default analysis/auth_summary.txt)
  --correlation-summary (default analysis/correlation_summary.txt)
  --evidence-hashes (default evidence_hashes.csv)
  --bf-csv (default analysis/auth_bruteforce_candidates.csv)
  --hotspots-csv (default analysis/access_ip_uri_hotspots.csv)
Output:
  --report-out (default forensic_report.md)
"""
import os, datetime, argparse


def parse_args():
    ap = argparse.ArgumentParser(description='Generate forensic report (markdown) from analysis outputs')
    ap.add_argument('--access-summary', default='analysis/access_summary.txt')
    ap.add_argument('--auth-summary', default='analysis/auth_summary.txt')
    ap.add_argument('--correlation-summary', default='analysis/correlation_summary.txt')
    ap.add_argument('--evidence-hashes', default='evidence_hashes.csv')
    ap.add_argument('--bf-csv', default='analysis/auth_bruteforce_candidates.csv')
    ap.add_argument('--hotspots-csv', default='analysis/access_ip_uri_hotspots.csv')
    ap.add_argument('--report-out', default='forensic_report.md')
    ap.add_argument('--out-dir', default='.', help='Directory for final report output (prefix for --report-out if relative)')
    return ap.parse_args()


def head_file(path: str, limit: int = 25):
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, newline='', encoding='utf-8', errors='ignore') as f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            out.append(line.rstrip('\n'))
    return out


def main():
    args = parse_args()
    report_path = args.report_out if os.path.isabs(args.report_out) else os.path.join(args.out_dir, args.report_out)
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    sections = [
        ('Web Access Log Findings', args.access_summary),
        ('Authentication Log Findings', args.auth_summary),
        ('Correlation Summary', args.correlation_summary),
    ]

    with open(report_path, 'w', encoding='utf-8') as out:
        out.write('# Forensic Investigation Report\n\n')
        out.write(f'Date Generated: {now}\n\n')
        out.write('## Scope\nAnalysis of provided log and network capture artifacts to identify indicators of compromise (IoCs).\n\n')
        out.write('## Data Sources\n')
        for label,path in [
            ('Web Access Events CSV', 'parsed/access_events.csv'),
            ('Authentication Events CSV', 'parsed/auth_events.csv'),
            ('Package Events CSV', 'parsed/dpkg_events.csv'),
            ('Timeline CSV', 'timeline.csv'),
            ('PCAP Summary Directory', 'pcap_summary/'),
            ('Hash Inventory CSV', args.evidence_hashes)
        ]:
            out.write(f'- {label}: {path}\n')
        out.write('\n## Methodology\nStructured log analysis: baseline establishment; anomaly detection (traffic spikes, repeated resource access, suspicious URIs/user-agents); authentication review (failed vs. successful logins); correlation across sources; reporting.\n\n')

        for title, path in sections:
            if os.path.isfile(path):
                out.write(f'## {title}\n')
                out.write('```\n')
                with open(path, 'r', encoding='utf-8', errors='ignore') as f: out.write(f.read())
                out.write('\n```\n\n')

        out.write('## Indicators of Compromise (Preliminary)\n')
        if os.path.isfile(args.bf_csv):
            out.write('### Brute Force Candidates\n```\n'); out.write('\n'.join(head_file(args.bf_csv,50))); out.write('\n```\n')
        if os.path.isfile(args.hotspots_csv):
            out.write('### Access Hotspots\n```\n'); out.write('\n'.join(head_file(args.hotspots_csv,50))); out.write('\n```\n')

        out.write('\n## File Integrity Inventory (excerpt)\n```\n'); out.write('\n'.join(head_file(args.evidence_hashes,25))); out.write('\n```\n(Truncated; see full file)\n\n')

        out.write('## Recommended Next Steps\n')
        for step in [
            'Cross-check suspicious IPs/domains against threat intelligence feeds.',
            'Validate any unexpected user-agent strings against known scanners.',
            'Review PCAP flows for periodic beaconing or anomalous outbound destinations.',
            'Perform integrity diff on frequently accessed application files.',
            'Correlate package install times with suspect activity windows.',
            'Extend analysis to system, error, and WAF logs for broader context.'
        ]:
            out.write(f'- {step}\n')
    print(f'Report generated: {report_path}')


if __name__ == '__main__':
    main()
