#!/usr/bin/env bash
# Runs npm-update-audit on every pair in ${PAIRS:-pairs.txt} and stores one JSON report each.
set -u
BIN=${BIN:-npm-update-audit}
while read -r name a b; do
  f="${OUT:-out}/$(echo "$name" | tr '/@' '__')_${a}_${b}.json"
  [ -s "$f" ] && continue
  echo "$name $a $b"
done < ${PAIRS:-pairs.txt} | xargs -P 10 -L 1 bash -c 'f="${OUT:-out}/$(echo "$0" | tr "/@" "__")_$1_$2.json"; "$BIN" --min-age 0 --format json pkg "$0" "$1" "$2" > "$f" 2>"$f.err"; true'
