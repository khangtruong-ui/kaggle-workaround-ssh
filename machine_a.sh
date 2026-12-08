#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Machine A (Local Laptop / Server)
# Generates separate SSH keys for Machine B (Relay) and Machine C (Target),
# and connects through Machine B via SSH ProxyCommand (end-to-end encrypted).
# Compatible with bash 3.2+ (macOS and Linux).
# ==============================================================================

SSH_DIR="${HOME}/.ssh"
KEY_B="${SSH_DIR}/kaggle_relay_b_ed25519"
KEY_C="${SSH_DIR}/kaggle_target_c_ed25519"
B_KNOWN_HOSTS="${SSH_DIR}/known_hosts"
C_KNOWN_HOSTS="${SSH_DIR}/kaggle_c_known_hosts"

B_HOST=""
B_PORT="22"
B_USER="sshrelay"
C_PORT="2222"
C_USER="root"
ALIAS_NAME=""
FORCE=false
RESET_HOSTKEY=false
USE_TMUX=false
TMUX_SESSION="kaggle"
AUTO_RECONNECT=false
EXTRA_SSH_ARGS=()
WAIT_INTERVAL="5"
WAIT_TIMEOUT="0"
WAIT_BEFORE_EXEC=false
EXEC_CMD=""
QUIET=false
NO_STDIN=false

print_help() {
    cat <<EOF
Usage: $0 <command> [options]

Commands:
  init            Generate Machine A SSH keys (for Machine B & Machine C)
  show-keys       Print existing public keys for copy-pasting
  connect         SSH to Machine C through Machine B (ProxyCommand)
  wait            Wait until Machine C is reachable through Machine B, then echo ready & exit 0
  exec            Run an immediate non-interactive command on Machine C (clean stdout, agent-friendly)
  config          Save/update an SSH alias in ~/.ssh/config (enables ssh/scp/VS Code)
  reset-hostkey   Clear saved Machine C host key for a tunnel port (after Kaggle restart)

Options:
  --b-host <ip>         Machine B (GCP VM) public IP or hostname
  --b-port <port>       Machine B SSH port (default: 22)
  --b-user <user>       Machine B forwarding-only user (default: sshrelay)
  --c-port <port>       Tunnel port on Machine B mapped to Machine C (default: 2222)
  --c-user <user>       Username on Machine C (default: root on Kaggle)
  --key-b <path>        Override key for Machine B (default: ~/.ssh/kaggle_relay_b_ed25519)
  --key-c <path>        Override key for Machine C (default: ~/.ssh/kaggle_target_c_ed25519)
  --alias <name>        SSH config alias name for 'config' (default: kaggle-c)
  --tmux                Attach/create persistent tmux session on Machine C (survives drops!)
  --tmux-session <name> tmux session name (default: kaggle; implies --tmux)
  --reconnect           Auto-reconnect on random network drops (exit 255); Ctrl+B D / exit quits
  --trust-new-c-host    Clear old [127.0.0.1]:<c-port> host key before connecting
  -c, --cmd <cmd>       Remote command string for 'exec' (alternative to '-- <cmd...>')
  --wait                With 'exec', wait for Machine C to come online before executing
  --interval <sec>      Poll interval in seconds for 'wait' / 'exec --wait' (default: 5)
  --timeout <sec>       Max seconds to wait (0 = wait forever, default: 0)
  -n, --no-stdin        Redirect stdin from /dev/null in 'exec'
  -q, --quiet           Suppress status/progress messages on stderr
  --force               Overwrite existing keys during 'init'
  -h, --help            Show this help

Examples:
  $0 init
  $0 connect --b-host 34.12.34.56 --c-port 2222 --tmux --reconnect
  $0 connect --b-host 34.12.34.56 --c-port 2222 --trust-new-c-host
  $0 wait --b-host 34.12.34.56 --c-port 2222 --c-user root --trust-new-c-host
  $0 exec --b-host 34.12.34.56 --c-port 2222 --c-user root --trust-new-c-host -- "nvidia-smi"
  $0 exec --b-host 34.12.34.56 --c-port 2222 --c-user root --trust-new-c-host --wait -c "hostname && nvidia-smi"
  $0 config --alias kaggle1 --b-host 34.12.34.56 --c-port 2222
EOF
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "[!] Missing required command: $1" >&2
        exit 1
    }
}

ensure_ssh_dir() {
    mkdir -p "$SSH_DIR"
    chmod 700 "$SSH_DIR"
    touch "$C_KNOWN_HOSTS"
    chmod 600 "$C_KNOWN_HOSTS"
}

generate_key_if_needed() {
    local key_path="$1"
    local comment="$2"
    if [[ -f "$key_path" ]] && [[ "$FORCE" != true ]]; then
        echo "[*] Keeping existing key: $key_path"
        return 0
    fi
    rm -f "$key_path" "${key_path}.pub"
    ssh-keygen -t ed25519 -N "" -C "$comment" -f "$key_path" -q
    chmod 600 "$key_path"
    chmod 644 "${key_path}.pub"
    echo "[+] Generated key: $key_path"
}

print_public_keys() {
    if [[ ! -f "${KEY_B}.pub" ]] || [[ ! -f "${KEY_C}.pub" ]]; then
        echo "[!] Keys not found. Run '$0 init' first." >&2
        exit 1
    fi
    echo ""
    echo "========================================================================"
    echo " MACHINE A PUBLIC KEYS (Copy & paste manually when asked)"
    echo "========================================================================"
    echo ""
    echo "[1] Machine B (GCP Relay) Public Key — paste into machine_b.sh:"
    echo "------------------------------------------------------------------------"
    cat "${KEY_B}.pub"
    echo "------------------------------------------------------------------------"
    echo ""
    echo "[2] Machine C (Kaggle/Colab) Public Key — paste into machine_c.sh:"
    echo "------------------------------------------------------------------------"
    cat "${KEY_C}.pub"
    echo "------------------------------------------------------------------------"
    echo ""
    echo "[i] Security note: Key [1] only opens the relay tunnel on Machine B."
    echo "    Key [2] authenticates end-to-end to Machine C (never stored on B)."
    echo ""
}

cmd_init() {
    require_cmd ssh-keygen
    ensure_ssh_dir
    local host_label
    host_label="$(hostname -s 2>/dev/null || hostname || echo local)"
    generate_key_if_needed "$KEY_B" "machine-a-${host_label}-to-b"
    generate_key_if_needed "$KEY_C" "machine-a-${host_label}-to-c"
    print_public_keys
}

clear_c_hostkey() {
    local quiet_mode="${1:-}"
    ensure_ssh_dir
    if [[ -f "$C_KNOWN_HOSTS" ]]; then
        ssh-keygen -R "[127.0.0.1]:${C_PORT}" -f "$C_KNOWN_HOSTS" >/dev/null 2>&1 || true
        if [[ "$quiet_mode" != "quiet" ]]; then
            echo "[*] Cleared saved Machine C host key for [127.0.0.1]:${C_PORT}"
        fi
    fi
}

validate_connect_prereqs() {
    require_cmd ssh
    ensure_ssh_dir
    if [[ -z "$B_HOST" ]]; then
        echo "[!] --b-host <GCP_VM_IP> is required." >&2
        exit 1
    fi
    if [[ ! -f "$KEY_B" ]] || [[ ! -f "$KEY_C" ]]; then
        echo "[!] SSH keys missing ($KEY_B / $KEY_C). Run '$0 init' first." >&2
        exit 1
    fi
}

build_proxy_cmd() {
    local mode="${1:-interactive}"
    local timeout_s="${2:-10}"
    local batch_opts=""
    if [[ "$mode" == "batch" ]]; then
        batch_opts=" -o BatchMode=yes -o LogLevel=ERROR"
    fi
    printf "ssh -i '%s' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile='%s'%s -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes -o ConnectTimeout=%s -p '%s' -W %%h:%%p '%s@%s'" \
        "$KEY_B" "$B_KNOWN_HOSTS" "$batch_opts" "$timeout_s" "$B_PORT" "$B_USER" "$B_HOST"
}

validate_uint() {
    local val="$1"
    local min_val="$2"
    local name="$3"
    if [[ ! "$val" =~ ^[0-9]+$ ]] || [[ "$val" -lt "$min_val" ]]; then
        echo "[!] Invalid ${name} '${val}'. Must be an integer >= ${min_val}." >&2
        exit 1
    fi
}

wait_for_machine_c() {
    local emit_ready_stdout="${1:-true}"
    validate_uint "$WAIT_INTERVAL" 1 "--interval"
    validate_uint "$WAIT_TIMEOUT" 0 "--timeout"

    local proxy_cmd
    proxy_cmd="$(build_proxy_cmd batch 5)"

    local start_ts last_heartbeat
    start_ts="$(date +%s)"
    last_heartbeat="$start_ts"

    if [[ "$QUIET" != true ]]; then
        if [[ "$WAIT_TIMEOUT" -gt 0 ]]; then
            echo "[*] Waiting for Machine C (${C_USER}@127.0.0.1:${C_PORT} via ${B_USER}@${B_HOST}:${B_PORT}, timeout ${WAIT_TIMEOUT}s)..." >&2
        else
            echo "[*] Waiting for Machine C (${C_USER}@127.0.0.1:${C_PORT} via ${B_USER}@${B_HOST}:${B_PORT})..." >&2
        fi
    fi

    local err_file
    err_file="$(mktemp)"
    trap 'rm -f "${err_file:-}"; exit 130' INT TERM

    while true; do
        if [[ "$RESET_HOSTKEY" == true ]]; then
            clear_c_hostkey quiet
        fi

        local remote_host=""
        local rc=0
        remote_host="$(
            ssh -T -n \
                -i "$KEY_C" \
                -o IdentitiesOnly=yes \
                -o BatchMode=yes \
                -o LogLevel=ERROR \
                -o ConnectTimeout=5 \
                -o ServerAliveInterval=5 \
                -o ServerAliveCountMax=2 \
                -o TCPKeepAlive=yes \
                -o StrictHostKeyChecking=accept-new \
                -o UserKnownHostsFile="$C_KNOWN_HOSTS" \
                -o ProxyCommand="$proxy_cmd" \
                -p "$C_PORT" \
                "${C_USER}@127.0.0.1" \
                "hostname 2>/dev/null || echo ready" 2>"$err_file"
        )" || rc=$?

        if [[ "$rc" -eq 0 ]]; then
            local elapsed
            elapsed=$(( $(date +%s) - start_ts ))
            remote_host="$(printf '%s' "$remote_host" | tr -d '\r\n')"
            [[ -n "$remote_host" ]] || remote_host="unknown"
            rm -f "$err_file"
            trap - INT TERM
            if [[ "$emit_ready_stdout" == true ]]; then
                echo "MACHINE_C_READY c_host=${remote_host} c_user=${C_USER} c_port=${C_PORT} b_host=${B_HOST} waited=${elapsed}s"
            elif [[ "$QUIET" != true ]]; then
                echo "[+] Machine C ready (${remote_host}, waited ${elapsed}s)" >&2
            fi
            return 0
        fi

        if [[ "$RESET_HOSTKEY" != true ]] && grep -q "REMOTE HOST IDENTIFICATION HAS CHANGED" "$err_file" 2>/dev/null; then
            echo "[!] Machine C host key changed for [127.0.0.1]:${C_PORT}. Re-run with --trust-new-c-host." >&2
            rm -f "$err_file"
            trap - INT TERM
            return 2
        fi

        local now elapsed
        now="$(date +%s)"
        elapsed=$(( now - start_ts ))
        if [[ "$WAIT_TIMEOUT" -gt 0 ]] && [[ "$elapsed" -ge "$WAIT_TIMEOUT" ]]; then
            echo "[!] Timed out after ${elapsed}s waiting for Machine C (${C_USER}@127.0.0.1:${C_PORT} via ${B_HOST})." >&2
            rm -f "$err_file"
            trap - INT TERM
            return 124
        fi

        if [[ "$QUIET" != true ]] && [[ $(( now - last_heartbeat )) -ge 60 ]]; then
            echo "[*] Still waiting for Machine C... (${elapsed}s elapsed)" >&2
            last_heartbeat="$now"
        fi

        local sleep_s="$WAIT_INTERVAL"
        if [[ "$WAIT_TIMEOUT" -gt 0 ]]; then
            local remaining=$(( WAIT_TIMEOUT - elapsed ))
            if [[ "$remaining" -lt "$sleep_s" ]]; then
                sleep_s="$remaining"
            fi
        fi
        if [[ "$sleep_s" -gt 0 ]]; then
            sleep "$sleep_s" || { rm -f "$err_file"; trap - INT TERM; return 130; }
        fi
    done
}

cmd_wait() {
    validate_connect_prereqs
    wait_for_machine_c true
}

cmd_exec() {
    validate_connect_prereqs

    if [[ -n "$EXEC_CMD" ]] && [[ "${#EXTRA_SSH_ARGS[@]}" -gt 0 ]]; then
        echo "[!] Pass either '-c <cmd>' or '-- <cmd...>', not both." >&2
        exit 1
    fi

    local remote_cmd=()
    if [[ -n "$EXEC_CMD" ]]; then
        remote_cmd=("$EXEC_CMD")
    elif [[ "${#EXTRA_SSH_ARGS[@]}" -gt 0 ]]; then
        remote_cmd=("${EXTRA_SSH_ARGS[@]}")
    else
        echo "[!] 'exec' requires a remote command. Pass '-- <cmd...>' or '-c \"<cmd>\"'." >&2
        exit 1
    fi

    if [[ "$WAIT_BEFORE_EXEC" == true ]]; then
        wait_for_machine_c false || return $?
    elif [[ "$RESET_HOSTKEY" == true ]]; then
        clear_c_hostkey quiet
    fi

    local proxy_cmd
    proxy_cmd="$(build_proxy_cmd batch 10)"

    local ssh_cmd=(ssh -T)
    if [[ "$NO_STDIN" == true ]]; then
        ssh_cmd+=(-n)
    fi
    ssh_cmd+=(
        -i "$KEY_C"
        -o IdentitiesOnly=yes
        -o BatchMode=yes
        -o LogLevel=ERROR
        -o ServerAliveInterval=10
        -o ServerAliveCountMax=3
        -o TCPKeepAlive=yes
        -o ConnectTimeout=10
        -o StrictHostKeyChecking=accept-new
        -o UserKnownHostsFile="$C_KNOWN_HOSTS"
        -o ProxyCommand="$proxy_cmd"
        -p "$C_PORT"
        "${C_USER}@127.0.0.1"
    )

    exec "${ssh_cmd[@]}" "${remote_cmd[@]}"
}

cmd_connect() {
    validate_connect_prereqs
    if [[ "$RESET_HOSTKEY" == true ]]; then
        clear_c_hostkey
    fi

    local proxy_cmd
    proxy_cmd="$(build_proxy_cmd interactive 10)"

    echo "[*] Connecting: Machine A -> ${B_USER}@${B_HOST}:${B_PORT} -> ${C_USER}@127.0.0.1:${C_PORT}"
    echo "[i] If Machine C restarted and its host key changed, re-run with --trust-new-c-host"

    local ssh_base=(
        ssh
        -i "$KEY_C"
        -o IdentitiesOnly=yes
        -o ServerAliveInterval=10
        -o ServerAliveCountMax=3
        -o TCPKeepAlive=yes
        -o ConnectTimeout=10
        -o StrictHostKeyChecking=accept-new
        -o UserKnownHostsFile="$C_KNOWN_HOSTS"
        -o ProxyCommand="$proxy_cmd"
        -p "$C_PORT"
    )

    local ssh_extra_opts=()
    local remote_cmd=()
    if [[ "${#EXTRA_SSH_ARGS[@]}" -gt 0 ]]; then
        case "${EXTRA_SSH_ARGS[0]}" in
            -*) ssh_extra_opts=("${EXTRA_SSH_ARGS[@]}") ;;
            *) remote_cmd=("${EXTRA_SSH_ARGS[@]}") ;;
        esac
    fi
    if [[ "$USE_TMUX" == true ]]; then
        local safe_sess
        safe_sess="$(printf '%s' "$TMUX_SESSION" | tr -cd 'A-Za-z0-9._-')"
        [[ -n "$safe_sess" ]] || safe_sess="kaggle"
        ssh_base+=(-t)
        remote_cmd=("if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s '${safe_sess}'; else exec \"\${SHELL:-/bin/bash}\" -l; fi")
    fi

    if [[ "$AUTO_RECONNECT" != true ]]; then
        exec "${ssh_base[@]}" \
            ${ssh_extra_opts[@]+"${ssh_extra_opts[@]}"} \
            "${C_USER}@127.0.0.1" \
            ${remote_cmd[@]+"${remote_cmd[@]}"}
    fi

    echo "[i] Auto-reconnect enabled (detach tmux with Ctrl+B then D, or type 'exit' to quit)."
    local stop_loop=false
    trap 'stop_loop=true' INT TERM
    while [[ "$stop_loop" != true ]]; do
        local rc=0
        "${ssh_base[@]}" \
            ${ssh_extra_opts[@]+"${ssh_extra_opts[@]}"} \
            "${C_USER}@127.0.0.1" \
            ${remote_cmd[@]+"${remote_cmd[@]}"} || rc=$?
        if [[ "$rc" -eq 0 ]] || [[ "$stop_loop" == true ]]; then
            break
        fi
        echo ""
        echo "[!] Connection dropped (exit ${rc}). Reconnecting in 3s... (Ctrl+C to stop)"
        sleep 3 || break
    done
    trap - INT TERM
}

cmd_config() {
    ensure_ssh_dir
    if [[ -z "$B_HOST" ]]; then
        echo "[!] --b-host <GCP_VM_IP> is required." >&2
        exit 1
    fi
    local alias_name="${ALIAS_NAME:-kaggle-c}"
    local config_file="${SSH_DIR}/config"
    local begin_marker="# BEGIN kaggle-workaround-ssh:${alias_name}"
    local end_marker="# END kaggle-workaround-ssh:${alias_name}"

    touch "$config_file"
    chmod 600 "$config_file"

    # Remove previous block for this alias if present (portable awk)
    local tmp_file
    tmp_file="$(mktemp)"
    awk -v start="$begin_marker" -v stop="$end_marker" '
        $0 == start { skip=1; next }
        $0 == stop  { skip=0; next }
        !skip { print }
    ' "$config_file" > "$tmp_file"

    cat >> "$tmp_file" <<EOF
${begin_marker}
Host ${alias_name}
    HostName 127.0.0.1
    Port ${C_PORT}
    User ${C_USER}
    IdentityFile ${KEY_C}
    IdentitiesOnly yes
    UserKnownHostsFile ${C_KNOWN_HOSTS}
    StrictHostKeyChecking accept-new
    ServerAliveInterval 10
    ServerAliveCountMax 3
    TCPKeepAlive yes
    ProxyCommand ssh -i ${KEY_B} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=${B_KNOWN_HOSTS} -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o TCPKeepAlive=yes -p ${B_PORT} -W %h:%p ${B_USER}@${B_HOST}
${end_marker}
EOF

    mv "$tmp_file" "$config_file"
    chmod 600 "$config_file"
    echo "[+] Saved SSH alias '${alias_name}' to ${config_file}"
    echo "    You can now run:  ssh ${alias_name}"
    echo "    Or copy files:    scp file.py ${alias_name}:/kaggle/working/"
}

if [[ "$#" -lt 1 ]]; then
    print_help
    exit 1
fi

COMMAND="$1"
shift

case "$COMMAND" in
    -h|--help) print_help; exit 0 ;;
esac

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --b-host) B_HOST="$2"; shift ;;
        --b-port) B_PORT="$2"; shift ;;
        --b-user) B_USER="$2"; shift ;;
        --c-port) C_PORT="$2"; shift ;;
        --c-user) C_USER="$2"; shift ;;
        --key-b) KEY_B="$2"; shift ;;
        --key-c) KEY_C="$2"; shift ;;
        --alias) ALIAS_NAME="$2"; shift ;;
        --tmux) USE_TMUX=true ;;
        --tmux-session) USE_TMUX=true; TMUX_SESSION="$2"; shift ;;
        --reconnect|--resilient) AUTO_RECONNECT=true ;;
        --trust-new-c-host|--reset-hostkey) RESET_HOSTKEY=true ;;
        -c|--cmd) EXEC_CMD="$2"; shift ;;
        --wait) WAIT_BEFORE_EXEC=true ;;
        --interval) WAIT_INTERVAL="$2"; shift ;;
        --timeout) WAIT_TIMEOUT="$2"; shift ;;
        -n|--no-stdin) NO_STDIN=true ;;
        -q|--quiet) QUIET=true ;;
        --force) FORCE=true ;;
        -h|--help) print_help; exit 0 ;;
        --) shift; EXTRA_SSH_ARGS=("$@"); break ;;
        *) echo "[!] Unknown option: $1" >&2; print_help >&2; exit 1 ;;
    esac
    shift
done

case "$COMMAND" in
    init) cmd_init ;;
    show-keys) print_public_keys ;;
    connect) cmd_connect ;;
    wait) cmd_wait ;;
    exec|run) cmd_exec ;;
    config) cmd_config ;;
    reset-hostkey) clear_c_hostkey ;;
    *) echo "[!] Unknown command: $COMMAND" >&2; print_help >&2; exit 1 ;;
esac
