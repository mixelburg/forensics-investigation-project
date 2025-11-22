#!/usr/bin/env python3
"""Analyze web access events CSV for anomalies & potential IoCs.
Inputs:
  parsed/access_events.csv (columns: timestamp,source,event,user,src_ip,dst_ip,method,uri,status,bytes,package,version,arch,raw)
Outputs (written under analysis/):
  access_summary.txt
  access_ip_uri_hotspots.csv    ip,uri,count
  access_status_distribution.csv status,count
  access_minutes.csv            minute,count
  access_minutes_spikes.csv     minute,count,avg,threshold
  access_suspicious_uris.csv    uri,count
  access_useragents_top.csv     user_agent,count
  access_useragents_rare.csv    user_agent,count
  access_top_ips.csv            ip,count
Env / Args:
  --access-file / ACCESS_FILE (default parsed/access_events.csv)
  --out-dir / OUT_DIR (default analysis)
  --hotspot-threshold / HOTSPOT_THRESHOLD (default 20)
  --spike-factor / SPIKE_FACTOR (default 2.5)
  --susp-uri-regex / SUSP_URI_REGEX (default regex of common probes)
  --rare-ua-max / RARE_UA_MAX (default 1)
  --top-limit / TOP_LIMIT (default 20)
"""
import os, csv, re, argparse, sys
from collections import defaultdict

def parse_args():
    ap = argparse.ArgumentParser(description="Analyze access events")
    env = os.environ
    ap.add_argument('--access-file', default=env.get('ACCESS_FILE','parsed/access_events.csv'))
    ap.add_argument('--out-dir', default=env.get('OUT_DIR','analysis'), help='Directory to write analysis outputs')
    ap.add_argument('--hotspot-threshold', type=int, default=int(env.get('HOTSPOT_THRESHOLD','20')))
    ap.add_argument('--spike-factor', type=float, default=float(env.get('SPIKE_FACTOR','2.5')))
    ap.add_argument('--susp-uri-regex', default=env.get('SUSP_URI_REGEX', r'(admin|login|phpmyadmin|\.php(\?|$)|\.asp(\?|$)|\.exe|\.sh|\.pl|\.cgi|\.zip|\.tar|\.bak|/\.git|/wp-admin|/wp-login\.php|\.env|/sql|\.sql|/backup|/old|/test|/debug)'))
    ap.add_argument('--rare-ua-max', type=int, default=int(env.get('RARE_UA_MAX','1')))
    ap.add_argument('--top-limit', type=int, default=int(env.get('TOP_LIMIT','20')))
    return ap.parse_args()

UA_SUSP_PATTERN = re.compile(r'(curl|wget|python-requests|sqlmap|nmap|nikto|masscan|hydra|zgrab|dirbuster|acunetix|fimap|wpscan)', re.I)
UA_EXTRACT_PATTERN = re.compile(r'"[^"]*"\s+"([^"]+)"$')  # last quoted field assumption

def main():
    args = parse_args()
    infile = args.access_file
    out_dir = args.out_dir
    if not os.path.isfile(infile):
        print(f"Input not found: {infile}", file=sys.stderr); sys.exit(2)
    os.makedirs(out_dir, exist_ok=True)
    # Aggregators
    ip_count = defaultdict(int); ip_uri = defaultdict(int); status_count = defaultdict(int)
    minute_count = defaultdict(int); uri_count = defaultdict(int); susp_uri = defaultdict(int)
    ua_count = defaultdict(int); susp_ua = defaultdict(int); method_count = defaultdict(int); total = 0
    susp_uri_regex = re.compile(args.susp_uri_regex)

    with open(infile, newline='', encoding='utf-8', errors='ignore') as f:
        reader = csv.reader(f); header = next(reader, None)
        if not header: print("Empty access events file", file=sys.stderr); sys.exit(0)
        for row in reader:
            if len(row) < 14: continue
            ts, _, _, _, src_ip, _dst_ip, method, uri, status, bytes_val, *_rest, raw = row
            minute = ts[:16]
            ip_count[src_ip] += 1; ip_uri[f"{src_ip}|{uri}"] += 1; status_count[status] += 1
            minute_count[minute] += 1; uri_count[uri] += 1
            if susp_uri_regex.search(uri): susp_uri[uri] += 1
            m = UA_EXTRACT_PATTERN.search(raw)
            if m:
                ua = m.group(1).strip()
                if ua:
                    ua_count[ua] += 1
                    if UA_SUSP_PATTERN.search(ua): susp_ua[ua] += 1
            method_count[method] += 1; total += 1
    avg = (sum(minute_count.values()) / len(minute_count)) if minute_count else 0.0
    spike_threshold = avg * args.spike_factor

    # Helper write
    def write_csv(path, header, rows):
        with open(path,'w',newline='',encoding='utf-8') as f:
            w=csv.writer(f); w.writerow(header); w.writerows(rows)

    # Hotspots
    hotspots = [(k.split('|')[0], k.split('|')[1], c) for k,c in ip_uri.items() if c >= args.hotspot_threshold]
    write_csv(os.path.join(out_dir,'access_ip_uri_hotspots.csv'),['ip','uri','count'], sorted(hotspots, key=lambda x:x[2], reverse=True))
    write_csv(os.path.join(out_dir,'access_status_distribution.csv'),['status','count'], sorted(status_count.items(), key=lambda x:x[1], reverse=True))
    write_csv(os.path.join(out_dir,'access_minutes.csv'),['minute','count'], sorted(minute_count.items()))
    # Spikes
    spikes = [(m,c,f"{avg:.2f}",f"{spike_threshold:.2f}") for m,c in minute_count.items() if c > spike_threshold]
    write_csv(os.path.join(out_dir,'access_minutes_spikes.csv'),['minute','count','avg','threshold'], sorted(spikes, key=lambda x:x[1], reverse=True))
    write_csv(os.path.join(out_dir,'access_suspicious_uris.csv'),['uri','count'], sorted(susp_uri.items(), key=lambda x:x[1], reverse=True))
    write_csv(os.path.join(out_dir,'access_useragents_top.csv'),['user_agent','count'], sorted(ua_count.items(), key=lambda x:x[1], reverse=True))
    rare_rows = [(ua,c) for ua,c in ua_count.items() if c <= args.rare_ua_max]
    write_csv(os.path.join(out_dir,'access_useragents_rare.csv'),['user_agent','count'], sorted(rare_rows, key=lambda x:x[1]))
    write_csv(os.path.join(out_dir,'access_top_ips.csv'),['ip','count'], sorted(ip_count.items(), key=lambda x:x[1], reverse=True))

    # Summary
    summary_path = os.path.join(out_dir,'access_summary.txt')
    with open(summary_path,'w',encoding='utf-8') as out:
        out.write("ACCESS LOG ANALYSIS SUMMARY\n")
        out.write(f"Input: {infile}\n")
        out.write(f"Output Dir: {out_dir}\n")
        out.write(f"Total Requests: {total}\n")
        out.write(f"Hotspot Threshold: {args.hotspot_threshold}\n")
        out.write(f"Spike Factor: {args.spike_factor}\n")
        out.write(f"Average Requests/Minute: {avg:.2f}\n")
        out.write(f"Spike Threshold: {spike_threshold:.2f}\n\n")
        def section(t): out.write(f"== {t} ==\n")
        section("Top Status Codes")
        for status,cnt in sorted(status_count.items(), key=lambda x:x[1], reverse=True)[:args.top_limit]: out.write(f"  {status}: {cnt}\n")
        out.write("\n")
        section("Minute Spikes")
        if spikes:
            for m,c,a,thr in sorted(spikes, key=lambda x:x[1], reverse=True): out.write(f"  {m}: {c} (avg {a} thr {thr})\n")
        else: out.write("  (none)\n")
        out.write("\n")
        section("Suspicious URIs")
        if susp_uri:
            for uri,cnt in sorted(susp_uri.items(), key=lambda x:x[1], reverse=True)[:args.top_limit]: out.write(f"  {uri}: {cnt}\n")
        else: out.write("  (none)\n")
        out.write("\n")
        section("Suspicious User-Agents")
        if susp_ua:
            for ua,c in sorted(susp_ua.items(), key=lambda x:x[1], reverse=True): out.write(f"  {ua}: {c}\n")
        else: out.write("  (none)\n")
        out.write("\n")
        section("Rare User-Agents")
        if rare_rows:
            for ua,c in rare_rows[:args.top_limit]: out.write(f"  {ua}: {c}\n")
        else: out.write("  (none)\n")
        out.write("\n")
        section("Top IPs")
        for ip,c in sorted(ip_count.items(), key=lambda x:x[1], reverse=True)[:args.top_limit]: out.write(f"  {ip}: {c}\n")
        out.write("\n")
        section("Hotspot IP+URI")
        if hotspots:
            for ip,uri,c in hotspots[:args.top_limit]: out.write(f"  {ip} {uri}: {c}\n")
        else: out.write("  (none)\n")
        out.write("\n")
        section("Method Distribution")
        for m,c in sorted(method_count.items(), key=lambda x:x[1], reverse=True): out.write(f"  {m}: {c}\n")
        out.write("\nNotes:\n  - Hotspots may indicate enumeration, scraping, or exploitation attempts.\n")
        out.write("  - Minute spikes could correlate with automated scans or DoS bursts.\n")
        out.write("  - Suspicious URIs reflect common probing of admin, backup, or config endpoints.\n")
        out.write("  - Rare UAs sometimes represent custom tools/scripts.\n")
    print(f"Access analysis complete: {summary_path}")
if __name__ == '__main__':
    main()
