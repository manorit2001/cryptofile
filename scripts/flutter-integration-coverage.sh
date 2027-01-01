#!/usr/bin/env bash
set -euo pipefail
awk -F'[:,]' -v platform="$1" -v minimum="${2:-0}" '
  /^DA:[0-9]+,[0-9]+(,|\r?$)/ { total++; hit+=($3+0>0) }
  END {
    if (!total) { print "No Flutter integration lines for " platform; exit 1 }
    printf "Flutter integration lines (%s): %d/%d (%.2f%%)\n",platform,hit,total,100*hit/total
    exit (100*hit < minimum*total)
  }' client/coverage/native.info | tee -a "$GITHUB_STEP_SUMMARY"
