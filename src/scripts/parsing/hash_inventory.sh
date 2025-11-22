#!/usr/bin/env bash
# hash_inventory.sh
# Generate a CSV integrity inventory (SHA256) for files in a target directory.
# Usage: ./hash_inventory.sh [input_dir] [output_dir] [-r]
set -euo pipefail
recurse=false
# Parse flags at end (support either position; simple approach: parse known flags first)
# Collect non-flag args
args=()
for arg in "$@"; do
  case "$arg" in
    -r) recurse=true ;;
    *) args+=("$arg") ;;
  esac
done
IN_DIR="${args[0]:-.}"
OUT_DIR="${args[1]:-./}"
OUT_DIR=${OUT_DIR%/}
OUTPUT_FILE="$OUT_DIR/evidence_hashes.csv"
if [ ! -d "$IN_DIR" ]; then
  echo "Directory '$IN_DIR' not found" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
# Detect hash command
hash_cmd=""
if command -v sha256sum >/dev/null 2>&1; then
  hash_cmd="sha256sum"
elif command -v openssl >/dev/null 2>&1; then
  hash_cmd="openssl sha256"
fi
TMP="${OUTPUT_FILE}.tmp"
printf "file_path,filename,size_bytes,mtime_iso8601,sha256\n" > "$TMP"
if $recurse; then depth_args=(); else depth_args=( -maxdepth 1 ); fi
while IFS= read -r -d '' f; do
  if size=$(stat -c %s "$f" 2>/dev/null); then :; else size=$(wc -c <"$f"); fi
  if mtime=$(stat -c %y "$f" 2>/dev/null); then mtime_iso=$(echo "$mtime" | awk '{dt=$1"T"$2; sub(/\.[0-9]+/,"",dt); print dt"Z"}'); else mtime_iso=""; fi
  if [ -n "$hash_cmd" ]; then
    if [ "$hash_cmd" = "sha256sum" ]; then hash_val=$(sha256sum "$f" | awk '{print $1}'); else hash_val=$(openssl sha256 "$f" | awk -F'= ' '{print $2}'); fi
  else
    if command -v certutil >/dev/null 2>&1; then hash_val=$(certutil -hashfile "$f" SHA256 | awk '/^[0-9A-Fa-f]{64}$/ {print toupper($0)}'); else hash_val=$(powershell -NoProfile -Command "(Get-FileHash -Algorithm SHA256 -LiteralPath '$f').Hash" 2>/dev/null || echo ""); fi
  fi
  base=$(basename "$f"); fp_escaped=${f//,/;}; base_escaped=${base//,/;}
  printf '%s,%s,%s,%s,%s\n' "$fp_escaped" "$base_escaped" "$size" "$mtime_iso" "$hash_val" >> "$TMP"
done < <(find "$IN_DIR" "${depth_args[@]}" -type f -print0)
mv "$TMP" "$OUTPUT_FILE"
echo "Hash inventory written: $OUTPUT_FILE"; echo "Rows: $(($(wc -l < "$OUTPUT_FILE") - 1))";
