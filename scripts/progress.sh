#!/usr/bin/env bash
# Read-only progress summary: counts ticked vs total tasks per phase file.
# The checkboxes in plans/phase-*.md are the source of truth; this just summarizes.
set -euo pipefail

cd "$(dirname "$0")/.."

total_done=0
total_all=0
printf '%-34s %s\n' "Phase file" "done / total"
printf '%-34s %s\n' "----------" "------------"
for f in plans/phase-*.md; do
  [ -e "$f" ] || continue
  done=$(grep -cE '^- \[x\]' "$f" || true)
  todo=$(grep -cE '^- \[ \]' "$f" || true)
  all=$((done + todo))
  total_done=$((total_done + done))
  total_all=$((total_all + all))
  printf '%-34s %d / %d\n' "$(basename "$f")" "$done" "$all"
done
printf '%-34s %s\n' "----------" "------------"
printf '%-34s %d / %d\n' "TOTAL" "$total_done" "$total_all"
