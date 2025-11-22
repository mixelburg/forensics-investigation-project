#!/usr/bin/env bash
# Combine parsed CSV event files into unified timeline sorted by timestamp.
# Usage: ./build_timeline.sh [parsed_dir] [output_dir]
set -euo pipefail
PARSED_DIR="${1:-parsed}"
OUT_DIR="${2:-.}"
OUT="$OUT_DIR/timeline.csv"
if [ ! -d "$PARSED_DIR" ]; then
  echo "Parsed directory '$PARSED_DIR' not found" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
header="timestamp,source,event,user,src_ip,dst_ip,method,uri,status,bytes,package,version,arch,raw"
printf "%s\n" "$header" > "$OUT.tmp"
shopt -s nullglob
for f in "$PARSED_DIR"/*_events.csv; do
  tail -n +2 "$f" >> "$OUT.tmp"
done
sort -t, -k1,1 "$OUT.tmp" > "$OUT"
rm "$OUT.tmp"
echo "Unified timeline written to $OUT (rows: $(($(wc -l < "$OUT") - 1)))"
