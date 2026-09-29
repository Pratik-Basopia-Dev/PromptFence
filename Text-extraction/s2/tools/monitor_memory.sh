#!/bin/bash
# monitor_memory.sh — Real-time memory monitoring for pfextractd
#
# Usage:
#   ./tools/monitor_memory.sh              # auto-finds pfextractd PID
#   ./tools/monitor_memory.sh <PID>        # monitor a specific PID
#   ./tools/monitor_memory.sh > mem.csv    # save to CSV for analysis
#
# Start the daemon first, then run this script.
# Inject files from another terminal — this script logs every 200ms.

set -e

PID=${1:-$(pgrep pfextractd | head -1)}

if [ -z "$PID" ] || [ ! -d "/proc/$PID" ]; then
    echo "ERROR: pfextractd not running. Start it first."
    echo "Usage: $0 [PID]"
    exit 1
fi

echo "Monitoring PID $PID ($(cat /proc/$PID/comm 2>/dev/null))"
echo "Press Ctrl+C to stop"
echo ""

# CSV header
echo "timestamp_ms,elapsed_s,rss_kb,peak_kb,heap_kb,threads,swap_kb"

START=$(date +%s%N)

while [ -d "/proc/$PID" ]; do
    NOW=$(date +%s%N)
    ELAPSED_MS=$(( (NOW - START) / 1000000 ))
    ELAPSED_S=$(echo "scale=1; $ELAPSED_MS / 1000" | bc)

    RSS=$(grep VmRSS /proc/$PID/status 2>/dev/null | awk '{print $2}')
    PEAK=$(grep VmPeak /proc/$PID/status 2>/dev/null | awk '{print $2}')
    HEAP=$(grep VmData /proc/$PID/status 2>/dev/null | awk '{print $2}')
    THREADS=$(grep Threads /proc/$PID/status 2>/dev/null | awk '{print $2}')
    SWAP=$(grep VmSwap /proc/$PID/status 2>/dev/null | awk '{print $2}')

    if [ -z "$RSS" ]; then
        echo "# Process $PID exited"
        break
    fi

    echo "${ELAPSED_MS},${ELAPSED_S},${RSS},${PEAK},${HEAP},${THREADS},${SWAP:-0}"

    sleep 0.2
done
