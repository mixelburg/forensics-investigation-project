#!/usr/bin/env bash
# Generate protocol and flow summaries for each PCAP in input dir.
# Usage: ./pcap_summary.sh [input_dir] [output_dir]
set -euo pipefail
IN_DIR="${1:-PCAPS}"
OUT_DIR="${2:-pcap_summary}"
mkdir -p "$OUT_DIR"
if [ ! -d "$IN_DIR" ]; then
  echo "PCAP directory '$IN_DIR' not found" >&2
  exit 1
fi
if command -v tshark >/dev/null 2>&1; then
  echo "Using tshark for deep summaries" >&2
  for f in "$IN_DIR"/*.pcap; do
    [ -e "$f" ] || continue
    base=$(basename "$f" .pcap)
    proto_out="$OUT_DIR/${base}.protocols.txt"
    flow_out="$OUT_DIR/${base}.flows.csv"
    meta_out="$OUT_DIR/${base}.capinfos.txt"
    tshark -r "$f" -q -z io,phs > "$proto_out" 2>&1 || true
    printf "frame_time,src_ip,dst_ip,proto,src_port,dst_port\n" > "$flow_out"
    tshark -r "$f" -T fields -e frame.time -e ip.src -e ip.dst -e ip.proto -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport 2>/dev/null | \
      awk -F'\t' '{
        t=$1; src=$2; dst=$3; proto=$4; sp=$5; dp=$6; usp=$7; udp=$8;
        port_src=(sp!=""?sp:usp); port_dst=(dp!=""?dp:udp);
        gsub(/,/,";",t);
        printf "%s,%s,%s,%s,%s,%s\n", t, src, dst, proto, port_src, port_dst;
      }' >> "$flow_out"
    if command -v capinfos >/dev/null 2>&1; then
      capinfos "$f" > "$meta_out" 2>&1 || true
    fi
  done
else
  echo "tshark not found; falling back to limited tcpdump summary" >&2
  for f in "$IN_DIR"/*.pcap; do
    [ -e "$f" ] || continue
    base=$(basename "$f" .pcap)
    flow_out="$OUT_DIR/${base}.flows.txt"
    tcpdump -nn -r "$f" -c 200 > "$flow_out" 2>&1 || echo "tcpdump failed for $f" >> "$flow_out"
  done
fi
echo "PCAP summaries written to $OUT_DIR"
