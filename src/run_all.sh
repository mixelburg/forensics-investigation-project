#!/usr/bin/env bash
# Orchestrate full forensic extraction workflow.
# Usage: ./run_all.sh [input_dir] [out_root]
set -euo pipefail
PYTHON_CMD="$(command -v python3 || command -v python || echo python)"
IN_DIR="${1:-PCAPS}"
OUT_ROOT="${2:-.}"
PARSED_DIR="$OUT_ROOT/parsed"
ANALYSIS_DIR="$OUT_ROOT/analysis"
PCAP_SUMMARY_DIR="$OUT_ROOT/pcap_summary"
TIMELINE_OUT_DIR="$OUT_ROOT"
HASH_OUT_DIR="$OUT_ROOT"

mkdir -p "$PARSED_DIR" "$ANALYSIS_DIR" "$PCAP_SUMMARY_DIR" "$TIMELINE_OUT_DIR" "$HASH_OUT_DIR"

#echo "[1] Hashing files"; ./scripts/parsing/hash_inventory.sh "$IN_DIR" "$HASH_OUT_DIR"
#echo "[2] Parsing auth.log"; ./scripts/parsing/parse_auth.sh "$IN_DIR" "$PARSED_DIR"
#echo "[3] Parsing access.log"; ./scripts/parsing/parse_access.sh "$IN_DIR" "$PARSED_DIR"
#echo "[4] Parsing dpkg.log"; ./scripts/parsing/parse_dpkg.sh "$IN_DIR" "$PARSED_DIR"
#echo "[5] Building timeline"; ./scripts/parsing/build_timeline.sh "$PARSED_DIR" "$TIMELINE_OUT_DIR"
#echo "[6] Summarizing PCAPs"; ./scripts/parsing/pcap_summary.sh "$IN_DIR" "$PCAP_SUMMARY_DIR"

"$PYTHON_CMD" ./scripts/analysis/analyze_access.py --access-file "$PARSED_DIR/access_events.csv" --out-dir "$ANALYSIS_DIR"

"$PYTHON_CMD" ./scripts/analysis/analyze_auth.py --auth-file "$PARSED_DIR/auth_events.csv" --out-dir "$ANALYSIS_DIR"

"$PYTHON_CMD" ./scripts/analysis/correlate.py --timeline "$TIMELINE_OUT_DIR/timeline.csv" --out-dir "$ANALYSIS_DIR"

"$PYTHON_CMD" ./scripts/analysis/generate_report.py     --access-summary "$ANALYSIS_DIR/access_summary.txt" \
                                                 --auth-summary "$ANALYSIS_DIR/auth_summary.txt" \
                                                 --correlation-summary "$ANALYSIS_DIR/correlation_summary.txt" \
                                                 --evidence-hashes "$HASH_OUT_DIR/evidence_hashes.csv" \
                                                 --bf-csv "$ANALYSIS_DIR/auth_bruteforce_candidates.csv" \
                                                 --hotspots-csv "$ANALYSIS_DIR/access_ip_uri_hotspots.csv" \
                                                 --report-out "$OUT_ROOT/forensic_report.md" \
                                                 --out-dir "$OUT_ROOT"
