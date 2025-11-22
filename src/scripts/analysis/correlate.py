#!/usr/bin/env python3
"""Correlate suspicious IPs across access & auth analyses and extract events from timeline.
Inputs:
  timeline.csv
  analysis/auth_bruteforce_candidates.csv
  analysis/access_ip_uri_hotspots.csv
Env / Args:
  --timeline / TIMELINE_FILE (default timeline.csv)
  --bf-file / BF_FILE (default analysis/auth_bruteforce_candidates.csv)
  --hotspot-file / HOTSPOT_FILE (default analysis/access_ip_uri_hotspots.csv)
  --suspect-ips / SUSPECT_IPS (comma/space-separated additional IPs)
Outputs:
  analysis/correlation_events.csv
  analysis/correlation_summary.txt
"""
import os, csv, argparse, sys

def parse_args():
    env=os.environ
    ap=argparse.ArgumentParser(description='Correlate suspicious IPs')
    ap.add_argument('--timeline', default=env.get('TIMELINE_FILE','timeline.csv'))
    ap.add_argument('--bf-file', default=env.get('BF_FILE','analysis/auth_bruteforce_candidates.csv'))
    ap.add_argument('--hotspot-file', default=env.get('HOTSPOT_FILE','analysis/access_ip_uri_hotspots.csv'))
    ap.add_argument('--suspect-ips', default=env.get('SUSPECT_IPS',''))
    ap.add_argument('--out-dir', default=env.get('OUT_DIR','analysis'), help='Directory to write correlation outputs')
    return ap.parse_args()

def load_ips(path, col_index):
    ips=set()
    if not os.path.isfile(path): return ips
    with open(path,newline='',encoding='utf-8',errors='ignore') as f:
        r=csv.reader(f)
        next(r,None)
        for row in r:
            if len(row)>col_index and row[col_index]: ips.add(row[col_index])
    return ips

def main():
    args=parse_args()
    out_dir=args.out_dir
    os.makedirs(out_dir, exist_ok=True)
    suspicious=set()
    suspicious |= load_ips(args.bf_file,1)  # ip column in brute force file (user,ip,...)
    suspicious |= load_ips(args.hotspot_file,0)  # ip column in hotspot file
    if args.suspect_ips:
        for ip in args.suspect_ips.replace(',', ' ').split():
            suspicious.add(ip.strip())
    timeline=args.timeline
    if not os.path.isfile(timeline):
        print(f'Timeline not found: {timeline}', file=sys.stderr); sys.exit(2)
    out_events=os.path.join(out_dir,'correlation_events.csv')
    extracted=0
    with open(timeline,newline='',encoding='utf-8',errors='ignore') as src, open(out_events,'w',newline='',encoding='utf-8') as dst:
        r=csv.reader(src); w=csv.writer(dst)
        header=next(r,None)
        if not header:
            print('Empty timeline', file=sys.stderr); sys.exit(0)
        w.writerow(header)
        for row in r:
            if len(row)<5: continue
            src_ip=row[4]; dst_ip=row[5]
            if src_ip in suspicious or dst_ip in suspicious:
                w.writerow(row); extracted+=1
    summary_path=os.path.join(out_dir,'correlation_summary.txt')
    with open(summary_path,'w',encoding='utf-8') as out:
        out.write('CORRELATION SUMMARY\n')
        out.write(f'Timeline: {timeline}\n')
        out.write(f'Suspicious IP Count: {len(suspicious)}\n')
        out.write(f'Events Extracted: {extracted}\n\n')
        out.write('Suspicious IPs:\n')
        if suspicious:
            for ip in sorted(suspicious): out.write(f'  {ip}\n')
        else:
            out.write('  (none)\n')
    print(f'Correlation complete: {summary_path}')

if __name__=='__main__':
    main()
