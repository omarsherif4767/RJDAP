#!/usr/bin/env bash
# RJDAP - run every scenario on Linux with REAL tc/netem on the loopback interface.
#
#   sudo ./run_experiments.sh                 # 7 scenarios x 5 runs, pcap for runs 1-2
#   sudo ./run_experiments.sh --quick         # small workload, 2 runs (fast check)
#   sudo REPEAT=10 ./run_experiments.sh       # more runs
#   sudo SCENARIOS="baseline crash loss10 delay150" ./run_experiments.sh   # only these
#
# Exit code: 0 if every run of every scenario passed its acceptance checks, 1 otherwise.
#
# Why sudo: tc needs root, and tcpdump needs root to write the pcap files.
# Every scenario applies its qdisc, calls run_experiments.py with --impairment none
# (so the Python proxy is NOT used, the kernel does the loss/delay), then removes the qdisc.
# All runs go into one results folder; runs.csv, summary.csv/md and plots/ are rebuilt
# after each scenario.
#
# Note: netem's random loss is not seeded by these commands, so loss patterns differ
# between runs. That is one reason we repeat every scenario at least 5 times and
# report min / median / max.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"
DEV="${DEV:-lo}"
SERVER_PORT="${SERVER_PORT:-9500}"
REPEAT="${REPEAT:-5}"
SEED="${SEED:-7}"
OUT="${OUT:-$HERE/results/$(date +%Y%m%d-%H%M%S)_linux_netem_seed$SEED}"
EXTRA=("$@")          # e.g. --quick, --tasks 500

if [[ $EUID -ne 0 ]]; then
    echo "Please run with sudo (tc and tcpdump need root)." >&2
    exit 1
fi
command -v tc >/dev/null || { echo "tc not found (install iproute2)" >&2; exit 1; }

clear_qdisc() { tc qdisc del dev "$DEV" root 2>/dev/null || true; }
trap clear_qdisc EXIT INT TERM

apply_scenario() {
    clear_qdisc
    case "$1" in
        baseline|crash) ;;                                       # no impairment
        loss05) tc qdisc add dev "$DEV" root netem loss 5% ;;
        loss10) tc qdisc add dev "$DEV" root netem loss 10% ;;
        loss15) tc qdisc add dev "$DEV" root netem loss 15% ;;
        loss20) tc qdisc add dev "$DEV" root netem loss 20% ;;
        delay150)
            # Delay ONLY packets leaving the server (UDP source port = SERVER_PORT):
            # prio qdisc with 3 bands, netem on band 3, filter sends server packets to band 3.
            tc qdisc add dev "$DEV" root handle 1: prio
            tc qdisc add dev "$DEV" parent 1:3 handle 30: netem delay 150ms
            tc filter add dev "$DEV" protocol ip parent 1:0 prio 3 u32 \
                match ip protocol 17 0xff match ip sport "$SERVER_PORT" 0xffff flowid 1:3
            ;;
        *) echo "unknown scenario $1" >&2; exit 1 ;;
    esac
    echo "### $1: $(tc qdisc show dev "$DEV" | tr '\n' ' ')"
}

SCENARIO_LIST="${SCENARIOS:-baseline crash loss10 delay150 loss05 loss15 loss20}"
FAILED=()
mkdir -p "$OUT"
for scenario in $SCENARIO_LIST; do
    apply_scenario "$scenario"
    tc qdisc show dev "$DEV" > "$OUT/qdisc_$scenario.txt"
    # keep going after a failed scenario (so the qdisc is cleared and the other
    # scenarios still run), but remember it for the exit code
    if ! "$PY" "$HERE/run_experiments.py" --impairment none --server-port "$SERVER_PORT" \
        --scenarios "$scenario" --repeat "$REPEAT" --seed "$SEED" --out "$OUT" \
        ${EXTRA[@]+"${EXTRA[@]}"}; then
        echo "!!! $scenario had a failed check (see runs.csv)"
        FAILED+=("$scenario")
    fi
    clear_qdisc
done

# results were written as root: give them back to the user who called sudo
if [[ -n "${SUDO_USER:-}" ]]; then chown -R "$SUDO_USER": "$OUT"; fi
echo "Done. Results in $OUT"
if (( ${#FAILED[@]} )); then
    echo "FAILED scenarios: ${FAILED[*]}" >&2
    exit 1
fi
echo "ALL SCENARIOS PASSED"
