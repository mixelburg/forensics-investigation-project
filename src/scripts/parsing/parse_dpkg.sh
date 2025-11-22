#!/usr/bin/env bash
# Parse dpkg.log into normalized CSV of package actions.
# Usage: ./parse_dpkg.sh [input_dir] [output_dir]
set -euo pipefail
IN_DIR="${1:-.}"
OUT_DIR="${2:-parsed}"
INFILE="$IN_DIR/dpkg.log"
OUTFILE="$OUT_DIR/dpkg_events.csv"
mkdir -p "$OUT_DIR"
if [ ! -f "$INFILE" ]; then
  echo "Input file '$INFILE' not found" >&2
  exit 1
fi
printf "timestamp,source,event,user,src_ip,dst_ip,method,uri,status,bytes,package,version,arch,raw\n" > "$OUTFILE"
awk 'match($0,/^([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9:]{8}) ([a-z]+) ([^:]+):([^ ]+) (.*)$/ ,a){
  date=a[1]; time=a[2]; action=a[3]; pkg=a[4]; arch=a[5]; rest=a[6];
  gsub(/,/,";",rest);
  ts=date"T"time;
  # Attempt extract version (first token of rest)
  split(rest,b," "); ver=b[1];
  printf "%s,dpkg.log,PKG_ACTION,,,%s,%s,,,,%s,%s,%s,%s\n", ts, "", action, "", pkg, ver, arch, rest;
}' "$INFILE" >> "$OUTFILE"
echo "DPKG events parsed to $OUTFILE"
