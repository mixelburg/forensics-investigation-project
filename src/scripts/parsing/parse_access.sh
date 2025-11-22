#!/usr/bin/env bash
# Parse web server access.log (Apache/Nginx combined) into normalized CSV.
# Usage: ./parse_access.sh [input_dir] [output_dir]
set -euo pipefail
IN_DIR="${1:-.}"
OUT_DIR="${2:-parsed}"
INFILE="$IN_DIR/access.log"
OUTFILE="$OUT_DIR/access_events.csv"
mkdir -p "$OUT_DIR"
if [ ! -f "$INFILE" ]; then
  echo "Input file '$INFILE' not found" >&2
  exit 1
fi
printf "timestamp,source,event,user,src_ip,dst_ip,method,uri,status,bytes,package,version,arch,raw\n" > "$OUTFILE"
# Pattern: IP - - [DD/Mon/YYYY:HH:MM:SS +TZ] "METHOD URI HTTP/X.X" STATUS BYTES "ref" "UA"
awk '
function monnum(m){split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",a," ");for(i=1;i<=12;i++) if(a[i]==m) return sprintf("%02d",i); return "00"}
match($0,/^([^ ]+) [^ ]+ [^ ]+ \[([0-9]{2})\/([A-Za-z]{3})\/([0-9]{4}):([0-9:]{8}) ([^\]]+)\] "([A-Z]+) ([^ "]+) [^"]+" ([0-9]{3}) ([0-9]+|-)/,a){
  ip=a[1]; day=a[2]; mon=a[3]; year=a[4]; time=a[5]; tz=a[6]; method=a[7]; uri=a[8]; status=a[9]; bytes=a[10];
  mnum=monnum(mon); ts=year"-"mnum"-"day"T"time tz;
  raw=$0; gsub(/,/,";",raw);
  printf "%s,access.log,HTTP_REQUEST,,%s,,%s,%s,%s,%s,,,,%s\n", ts, ip, method, uri, status, bytes, raw;
}' "$INFILE" >> "$OUTFILE"
echo "Access events parsed to $OUTFILE (rows: $(($(wc -l < "$OUTFILE") - 1)))"
