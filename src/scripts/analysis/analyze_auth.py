#!/usr/bin/env python3
"""Analyze authentication events for brute-force indicators and sudo usage.
Input: parsed/auth_events.csv
Outputs under analysis/:
  auth_summary.txt
  auth_failed_ip_user.csv (user,ip,failed_count)
  auth_bruteforce_candidates.csv (user,ip,failed_count,success_count,first_fail_ts,last_fail_ts,first_success_ts)
  auth_sudo_counts.csv (user,sudo_count)
Env / Args:
  --auth-file / AUTH_FILE (default parsed/auth_events.csv)
  --fail-threshold / FAIL_THRESHOLD (default 5)
"""
import os, csv, argparse, sys
from collections import defaultdict

def parse_args():
    env=os.environ
    ap=argparse.ArgumentParser(description='Analyze auth events')
    ap.add_argument('--auth-file', default=env.get('AUTH_FILE','parsed/auth_events.csv'))
    ap.add_argument('--out-dir', default=env.get('OUT_DIR','analysis'), help='Directory to write analysis outputs')
    ap.add_argument('--fail-threshold', type=int, default=int(env.get('FAIL_THRESHOLD','5')))
    return ap.parse_args()

def main():
    args=parse_args()
    infile=args.auth_file
    out_dir=args.out_dir
    if not os.path.isfile(infile):
        print(f"Input not found: {infile}", file=sys.stderr); sys.exit(2)
    os.makedirs(out_dir, exist_ok=True)
    fails=defaultdict(int); succ=defaultdict(int); success_events=[]
    first_fail={}; last_fail={}; first_succ={}; sudo=defaultdict(int); total_events=0
    with open(infile,newline='',encoding='utf-8',errors='ignore') as f:
        reader=csv.reader(f); header=next(reader,None)
        if not header: sys.exit(0)
        for row in reader:
            if len(row)<14: continue
            ts=row[0]; event=row[2]; user=row[3]; ip=row[4]
            if event=='FAILED_LOGIN':
                key=(user,ip); fails[key]+=1; first_fail.setdefault(key,ts); last_fail[key]=ts
            elif event in ('SUCCESS_LOGIN','SUCCESS_KEY'):
                key=(user,ip); succ[key]+=1; first_succ.setdefault(key,ts)
                if user and ip: success_events.append((ts,user,ip,event))
            elif event=='SUDO': sudo[user]+=1
            total_events+=1
    def write_csv(path, header, rows):
        with open(path,'w',newline='',encoding='utf-8') as f:
            w=csv.writer(f); w.writerow(header); w.writerows(rows)
    write_csv(os.path.join(out_dir,'auth_failed_ip_user.csv'),['user','ip','failed_count'], sorted([(u,i,c) for (u,i),c in fails.items()], key=lambda x:x[2], reverse=True))
    brute_rows=[]
    for key,fc in fails.items():
        sc=succ.get(key,0)
        if fc>=args.fail_threshold and sc>0:
            u,i=key; brute_rows.append([u,i,fc,sc,first_fail[key],last_fail[key], first_succ.get(key,'')])
    write_csv(os.path.join(out_dir,'auth_bruteforce_candidates.csv'),['user','ip','failed_count','success_count','first_fail_ts','last_fail_ts','first_success_ts'], sorted(brute_rows, key=lambda x:x[2], reverse=True))
    write_csv(os.path.join(out_dir,'auth_sudo_counts.csv'),['user','sudo_count'], sorted(sudo.items(), key=lambda x:x[1], reverse=True))
    total_failed=sum(fails.values()); total_success=sum(succ.values())
    summary_path=os.path.join(out_dir,'auth_summary.txt')
    with open(summary_path,'w',encoding='utf-8') as out:
        out.write('AUTH LOG ANALYSIS SUMMARY\n')
        out.write(f'Input: {infile}\n')
        out.write(f'Output Dir: {out_dir}\n')
        out.write(f'Total Events: {total_events}\n')
        out.write(f'Total Failed Logins: {total_failed}\n')
        out.write(f'Total Successful Logins: {total_success}\n')
        out.write(f'Fail Threshold: {args.fail_threshold}\n\n')
        out.write('== Brute Force Candidates ==\n')
        if brute_rows:
            for row in brute_rows:
                out.write(f"  {row[0]} {row[1]} failed={row[2]} success={row[3]} first_fail={row[4]} last_fail={row[5]} first_success={row[6]}\n")
        else:
            if total_failed == 0:
                out.write('  (none) - no FAILED_LOGIN events observed in log; brute force attempts absent or not recorded.\n')
            else:
                out.write(f'  (none) - {total_failed} failed attempts found but none met threshold {args.fail_threshold} AND later succeeded from same IP/user pair.\n')
        out.write('\n== Successful Remote Logins ==\n')
        if success_events:
            for ts,u,ip,etype in success_events[:50]: out.write(f'  {ts} {u}@{ip} {etype}\n')
        else: out.write('  (none)\n')
        out.write('\n== Top Failed (user,ip,count) ==\n')
        for u,i,c in sorted([(u,i,c) for (u,i),c in fails.items()], key=lambda x:x[2], reverse=True)[:20]: out.write(f'  {u},{i},{c}\n')
        out.write('\n== Sudo Usage Counts ==\n')
        for u,c in sorted(sudo.items(), key=lambda x:x[1], reverse=True): out.write(f'  {u}: {c}\n')
    print(f'Auth analysis complete: {summary_path}')
if __name__=='__main__':
    main()
