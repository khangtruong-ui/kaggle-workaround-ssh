#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Kaggle Notebook Cell Blocker (Pure Bash, Zero CPU)
# Holds an .ipynb cell open until signaled with SIGTERM/SIGINT (or --stop).
# ==============================================================================

PID_FILE="${BLOCKER_PID_FILE:-/tmp/kaggle-ssh-blocker.pid}"
QUIET=false
ACTION="block"

print_help() {
    cat <<EOF
Usage: $0 [options]

Blocks the current process (e.g. a Kaggle/Colab .ipynb cell) with near-zero CPU
usage until killed cleanly, allowing the notebook session to finish.

Options:
  --stop, --unblock   Send SIGTERM to the running blocker so the cell exits cleanly
  --status            Check whether a blocker process is currently running
  --pid-file <path>   Custom PID file (default: /tmp/kaggle-ssh-blocker.pid)
  --quiet, -q         Suppress informational output
  -h, --help          Show this help
EOF
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --stop|--unblock) ACTION="stop" ;;
        --status) ACTION="status" ;;
        --pid-file)
            [[ "$#" -lt 2 ]] && { echo "Missing value for --pid-file" >&2; exit 1; }
            PID_FILE="$2"; shift ;;
        --quiet|-q) QUIET=true ;;
        -h|--help) print_help; exit 0 ;;
        *) echo "Unknown option: $1" >&2; print_help >&2; exit 1 ;;
    esac
    shift
done

is_running() {
    if [[ -f "$PID_FILE" ]]; then
        local pid
        pid="$(cat "$PID_FILE" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    fi
    return 1
}

if [[ "$ACTION" == "status" ]]; then
    if pid="$(is_running)"; then
        echo "[blocker] Running (PID: $pid, PID file: $PID_FILE)"
        exit 0
    else
        echo "[blocker] Not running."
        exit 1
    fi
fi

if [[ "$ACTION" == "stop" ]]; then
    if pid="$(is_running)"; then
        kill -TERM "$pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 0.2
        done
        rm -f "$PID_FILE"
        if [[ "$QUIET" != true ]]; then
            echo "[blocker] Sent SIGTERM to PID $pid. Notebook cell unblocked."
        fi
        exit 0
    else
        rm -f "$PID_FILE"
        echo "[blocker] No running blocker found." >&2
        exit 1
    fi
fi

# Ignore SIGHUP and SIGPIPE so detached terminals / closed pipes never end the block early.
trap '' HUP PIPE

SLEEP_PID=""
cleanup() {
    if [[ -n "$SLEEP_PID" ]]; then
        kill "$SLEEP_PID" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
    if [[ "$QUIET" != true ]]; then
        echo "[blocker] Received stop signal, unblocking cell cleanly."
    fi
    exit 0
}
trap cleanup INT TERM

echo "$$" > "$PID_FILE"

if [[ "$QUIET" != true ]]; then
    echo "[blocker] Holding notebook cell open (PID: $$)."
    echo "[blocker] To stop & end session from your SSH shell, run:"
    echo "          bash $(basename "$0") --stop   (or: kaggle-ssh-blocker --stop, or: kill $$)"
fi

while true; do
    sleep 86400 &
    SLEEP_PID=$!
    wait "$SLEEP_PID" || true
done
