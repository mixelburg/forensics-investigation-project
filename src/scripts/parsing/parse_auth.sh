#!/usr/bin/env bash
# Parse auth.log for SSH and sudo related events into normalized CSV.
# Usage: ./parse_auth.sh [input_dir] [output_dir]
# Set YEAR_OVERRIDE to force year if logs span multiple years.
set -euo pipefail
IN_DIR="${1:-.}"
OUT_DIR="${2:-parsed}"
INFILE="$IN_DIR/auth.log"
OUTFILE="$OUT_DIR/auth_events.csv"
mkdir -p "$OUT_DIR"
if [ ! -f "$INFILE" ]; then
  echo "Input file '$INFILE' not found" >&2
  exit 1
fi
YEAR=${YEAR_OVERRIDE:-$(date +%Y)}
printf "timestamp,source,event,user,src_ip,dst_ip,method,uri,status,bytes,package,version,arch,raw\n" > "$OUTFILE"
# Month mapping associative via awk function.
# Example lines:
# Nov 15 12:34:56 host sshd[123]: Failed password for invalid user test from 1.2.3.4 port 54321 ssh2
# Nov 15 12:35:10 host sshd[123]: Accepted password for user1 from 1.2.3.4 port 54322 ssh2
# Nov 15 12:35:11 host sshd[124]: Accepted publickey for user1 from 1.2.3.4 port 54322 ssh2
# Nov 15 12:36:01 host sudo:   user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/apt update
awk -v YEAR="$YEAR" '
function month_num(m){split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",a," ");for(i=1;i<=12;i++) if(a[i]==m) return sprintf("%02d",i); return "00"}
{
  raw=$0; gsub(/,/,";",raw);
  mon=$1; day=$2; time=$3;
  if(day ~ /^[0-9]+$/){ dayp=sprintf("%02d", day) } else { dayp=day }
  ts=YEAR"-"month_num(mon)"-"dayp"T"time;
  # Failed password
  if(index($0,"Failed password for ")){
    user=""; ip="";
    if(match($0,/Failed password for (invalid user )?([^ ]+) from ([0-9.]+)/,a)){user=a[2]; ip=a[3];}
    printf "%s,auth.log,FAILED_LOGIN,%s,%s,,,,,,,,%s\n", ts, user, ip, raw;
    next;
  }
  # Accepted password
  if(index($0,"Accepted password for ")){
    if(match($0,/Accepted password for ([^ ]+) from ([0-9.]+)/,b)){user=b[1]; ip=b[2];}
    printf "%s,auth.log,SUCCESS_LOGIN,%s,%s,,,,,,,,%s\n", ts, user, ip, raw;
    next;
  }
  # Accepted publickey
  if(index($0,"Accepted publickey for ")){
    if(match($0,/Accepted publickey for ([^ ]+) from ([0-9.]+)/,c)){user=c[1]; ip=c[2];}
    printf "%s,auth.log,SUCCESS_KEY,%s,%s,,,,,,,,%s\n", ts, user, ip, raw;
    next;
  }
  # sudo events
  if(index($0,"sudo:") && match($0,/sudo: *([^ ]+) *:/,s)){
    user=s[1];
    printf "%s,auth.log,SUDO,%s,,,,,,,,,,%s\n", ts, user, raw;
    next;
  }
}
' "$INFILE" >> "$OUTFILE"
echo "Auth events parsed to $OUTFILE (rows: $(($(wc -l < "$OUTFILE") - 1)))"
