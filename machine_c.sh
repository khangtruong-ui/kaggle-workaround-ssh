#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Machine C (Kaggle / Colab / Remote GPU/TPU Instance)
# 1. Installs openssh-server/client if needed (--install-only exits after this)
# 2. Accepts Machine A public key(s) via CLI flags (no interactive stdin needed)
# 3. Starts an isolated sshd listening ONLY on 127.0.0.1:<local_port>
# 4. Generates an ephemeral Machine C ed25519 key for authenticating to Machine B
# 5. Launches a background auto-reconnecting reverse SSH tunnel to Machine B
# 6. Supports --add-key to append new public keys anytime without restarting
# 7. Optionally runs blocker.sh to keep the .ipynb cell alive until stopped
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${KAGGLE_SSH_STATE_DIR:-${HOME}/.kaggle-workaround-ssh}"
C_KEY="${STATE_DIR}/c_to_b_ed25519"
C_KNOWN_HOSTS="${STATE_DIR}/b_known_hosts"
HOST_KEY="${STATE_DIR}/ssh_host_ed25519_key"
AUTH_KEYS="${STATE_DIR}/authorized_keys"
SSHD_CFG="${STATE_DIR}/sshd_config"
SSHD_PID_FILE="${STATE_DIR}/sshd.pid"
SSHD_LOG_FILE="${STATE_DIR}/sshd.log"
TUNNEL_PID_FILE="${STATE_DIR}/tunnel.pid"
TUNNEL_LOG_FILE="${STATE_DIR}/tunnel.log"

B_HOST=""
B_PORT="22"
B_USER="sshrelay"
REMOTE_PORT="2222"
LOCAL_PORT="2222"
WAIT_FOR_ENTER=false
RUN_BLOCKER=false
REGEN_KEY=false
AUTH_KEYS_FILE_ARG=""
AUTH_KEYS_ARGS=()
ADD_KEYS_ONLY_ARGS=()
ACTION="start"

print_help() {
    cat <<EOF
Usage: $0 [options]

Options:
  --install-only                 Install openssh-server/client & blocker link, then exit
  --b-host <ip>                  Machine B (GCP VM) public IP or hostname (required to start)
  --b-port <port>                Machine B SSH port (default: 22)
  --b-user <user>                Machine B forwarding-only user (default: sshrelay)
  --remote-port <port>           Reverse tunnel port on Machine B 127.0.0.1 (default: 2222)
  --local-port <port>            Local isolated sshd port on Machine C (default: 2222)
  --authorized-key <pubkey>      Authorize a Machine A public key (repeatable; safe to re-run)
  --authorized-keys-file <path>  File with Machine A public keys
  --add-key <pubkey>             Append a new Machine A public key immediately without restarting
  --wait                         Pause for Enter after printing Machine C's key (TTY only)
  --no-wait                      Do not pause for Enter (default; background loop retries)
  --regen-key                    Regenerate Machine C's ephemeral keypair
  --block, -b                    After starting background tunnel, run blocker.sh to hold cell
  --status                       Show status of isolated sshd & background reverse tunnel
  --stop                         Stop background reverse tunnel & isolated sshd
  -h, --help                     Show this help

Kaggle .ipynb Examples:
  # Cell 1 (install once):
  !bash kaggle-workaround-ssh/machine_c.sh --install-only

  # Cell 2 (start/re-run anytime with Machine A's Key [2]):
  !bash kaggle-workaround-ssh/machine_c.sh --b-host 34.12.34.56 --remote-port 2222 --authorized-key "ssh-ed25519 AAAA..."

  # Add another Machine A public key later without restarting the tunnel:
  !bash kaggle-workaround-ssh/machine_c.sh --add-key "ssh-ed25519 AAAA..."
EOF
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --install-only) ACTION="install" ;;
        --b-host) B_HOST="$2"; shift ;;
        --b-port) B_PORT="$2"; shift ;;
        --b-user) B_USER="$2"; shift ;;
        --remote-port) REMOTE_PORT="$2"; shift ;;
        --local-port) LOCAL_PORT="$2"; shift ;;
        --authorized-key) AUTH_KEYS_ARGS+=("$2"); shift ;;
        --authorized-keys-file) AUTH_KEYS_FILE_ARG="$2"; shift ;;
        --add-key|--add-authorized-key) ACTION="add-key"; ADD_KEYS_ONLY_ARGS+=("$2"); shift ;;
        --wait) WAIT_FOR_ENTER=true ;;
        --no-wait) WAIT_FOR_ENTER=false ;;
        --regen-key) REGEN_KEY=true ;;
        --block|-b) RUN_BLOCKER=true ;;
        --status) ACTION="status" ;;
        --stop) ACTION="stop" ;;
        -h|--help) print_help; exit 0 ;;
        *) echo "[!] Unknown option: $1" >&2; print_help >&2; exit 1 ;;
    esac
    shift
done

is_pid_alive() {
    local pid_file="$1"
    if [[ -f "$pid_file" ]]; then
        local pid
        pid="$(cat "$pid_file" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    fi
    return 1
}

stop_services() {
    if pid="$(is_pid_alive "$TUNNEL_PID_FILE")"; then
        pkill -P "$pid" 2>/dev/null || true
        kill "$pid" 2>/dev/null || true
        echo "[*] Stopped background reverse tunnel (PID: $pid)"
    fi
    rm -f "$TUNNEL_PID_FILE"

    if pid="$(is_pid_alive "$SSHD_PID_FILE")"; then
        kill "$pid" 2>/dev/null || true
        echo "[*] Stopped isolated sshd (PID: $pid)"
    fi
    rm -f "$SSHD_PID_FILE"
}

ensure_openssh() {
    local need_pkgs=()
    if [[ ! -x /usr/sbin/sshd ]] || ! command -v ssh >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
        need_pkgs+=(openssh-server openssh-client)
    fi
    if ! command -v tmux >/dev/null 2>&1; then
        need_pkgs+=(tmux)
    fi
    if [[ "${#need_pkgs[@]}" -eq 0 ]]; then
        return 0
    fi
    echo "[*] Installing packages: ${need_pkgs[*]}..."
    if [[ "$(id -u)" -eq 0 ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq "${need_pkgs[@]}"
    elif command -v sudo >/dev/null 2>&1; then
        sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo apt-get install -y -qq "${need_pkgs[@]}"
    else
        echo "[!] Cannot install ${need_pkgs[*]} without root/sudo." >&2
        exit 1
    fi
}

install_blocker_cmd() {
    [[ -f "${SCRIPT_DIR}/blocker.sh" ]] || return 0
    chmod +x "${SCRIPT_DIR}/blocker.sh" 2>/dev/null || true

    local dest_dirs=("/usr/local/bin" "/usr/bin")
    for d in "${dest_dirs[@]}"; do
        if [[ -d "$d" ]]; then
            if [[ -w "$d" ]]; then
                cp -f "${SCRIPT_DIR}/blocker.sh" "${d}/kaggle-ssh-blocker" 2>/dev/null && chmod 755 "${d}/kaggle-ssh-blocker" 2>/dev/null || true
            elif [[ "$(id -u)" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
                sudo cp -f "${SCRIPT_DIR}/blocker.sh" "${d}/kaggle-ssh-blocker" 2>/dev/null && sudo chmod 755 "${d}/kaggle-ssh-blocker" 2>/dev/null || true
            fi
        fi
    done

    mkdir -p "${HOME}/.local/bin"
    cp -f "${SCRIPT_DIR}/blocker.sh" "${HOME}/.local/bin/kaggle-ssh-blocker"
    chmod 755 "${HOME}/.local/bin/kaggle-ssh-blocker"

    local path_line='export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"'
    for rc in "${HOME}/.bashrc" "${HOME}/.profile"; do
        touch "$rc"
        if ! grep -Fq "$path_line" "$rc" 2>/dev/null; then
            printf '\n%s\n' "$path_line" >> "$rc"
        fi
    done
}

validate_pubkey() {
    local raw="$1"
    local clean
    clean="$(printf '%s' "$raw" | tr -d '\r\n' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if [[ ! "$clean" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+([[:space:]]+.*)?$ ]]; then
        return 1
    fi
    printf '%s\n' "$clean" | ssh-keygen -l -f - >/dev/null 2>&1 || return 1
    printf '%s' "$clean"
}

add_authorized_key() {
    local clean
    if ! clean="$(validate_pubkey "$1")"; then
        echo "[!] Rejected invalid public key line." >&2
        return 1
    fi
    touch "$AUTH_KEYS"
    chmod 600 "$AUTH_KEYS"
    if ! grep -Fxq "$clean" "$AUTH_KEYS" 2>/dev/null; then
        printf '%s\n' "$clean" >> "$AUTH_KEYS"
        echo "[+] Added authorized public key (total: $(wc -l < "$AUTH_KEYS"))."
    else
        echo "[*] Public key already authorized (total: $(wc -l < "$AUTH_KEYS"))."
    fi
    return 0
}

if [[ "$ACTION" == "install" ]]; then
    ensure_openssh
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    install_blocker_cmd
    echo "[+] Machine C dependencies installed and ready."
    exit 0
fi

if [[ "$ACTION" == "stop" ]]; then
    stop_services
    exit 0
fi

if [[ "$ACTION" == "status" ]]; then
    if pid="$(is_pid_alive "$SSHD_PID_FILE")"; then
        echo "[+] Isolated sshd: RUNNING (PID: $pid, listening on 127.0.0.1:${LOCAL_PORT})"
    else
        echo "[-] Isolated sshd: STOPPED"
    fi
    if pid="$(is_pid_alive "$TUNNEL_PID_FILE")"; then
        echo "[+] Reverse tunnel supervisor: RUNNING (PID: $pid)"
    else
        echo "[-] Reverse tunnel supervisor: STOPPED"
    fi
    if [[ -f "$AUTH_KEYS" ]]; then
        echo "[i] Authorized Machine A keys: $(wc -l < "$AUTH_KEYS")"
    fi
    if [[ -f "${C_KEY}.pub" ]]; then
        echo "[i] Machine C public key: $(cat "${C_KEY}.pub")"
    fi
    exit 0
fi

if [[ "$ACTION" == "add-key" ]]; then
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    for k in "${ADD_KEYS_ONLY_ARGS[@]}"; do
        add_authorized_key "$k"
    done
    exit 0
fi

if [[ -z "$B_HOST" ]]; then
    echo "[!] --b-host <GCP_VM_IP> is required." >&2
    print_help >&2
    exit 1
fi

collect_authorized_keys() {
    touch "$AUTH_KEYS"
    chmod 600 "$AUTH_KEYS"

    if [[ "${#AUTH_KEYS_ARGS[@]}" -gt 0 ]]; then
        for k in "${AUTH_KEYS_ARGS[@]}"; do
            add_authorized_key "$k"
        done
    fi

    if [[ -n "$AUTH_KEYS_FILE_ARG" ]]; then
        if [[ ! -f "$AUTH_KEYS_FILE_ARG" ]]; then
            echo "[!] File not found: $AUTH_KEYS_FILE_ARG" >&2
            exit 1
        fi
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ -z "${line// }" ]] && continue
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            add_authorized_key "$line"
        done < "$AUTH_KEYS_FILE_ARG"
    fi

    if [[ "${#AUTH_KEYS_ARGS[@]}" -eq 0 ]] && [[ -z "$AUTH_KEYS_FILE_ARG" ]] && [[ ! -s "$AUTH_KEYS" ]]; then
        if [[ ! -t 0 ]]; then
            echo "[!] No public key supplied and non-interactive shell detected (e.g. Kaggle cell)." >&2
            echo "    Pass Machine A's Key [2] directly via --authorized-key:" >&2
            echo "      bash $0 --b-host ${B_HOST} --remote-port ${REMOTE_PORT} --authorized-key \"ssh-ed25519 AAAA...\"" >&2
            exit 1
        fi
        echo ""
        echo "========================================================================"
        echo " STEP 1: Authorize Machine A Public Key(s) on Machine C"
        echo "========================================================================"
        echo "Paste Machine A's Target Public Key(s) (Key [2] from 'machine_a.sh init'),"
        echo "one per line. Press Enter on an empty line when finished:"
        local added=0
        while IFS= read -r line; do
            line="$(printf '%s' "$line" | tr -d '\r')"
            if [[ -z "${line// }" ]]; then
                if [[ -s "$AUTH_KEYS" ]]; then
                    break
                else
                    echo "[!] At least one valid public key is required. Paste key and press Enter:"
                    continue
                fi
            fi
            if add_authorized_key "$line"; then
                added=$((added + 1))
                echo "[+] Accepted public key #${added}. Paste another or press Enter to continue:"
            else
                echo "[!] Invalid SSH public key format, try again:"
            fi
        done
    fi

    if [[ ! -s "$AUTH_KEYS" ]]; then
        echo "[!] No valid authorized public keys configured." >&2
        exit 1
    fi
    echo "[+] Machine C authorized_keys ready ($(wc -l < "$AUTH_KEYS") key(s))."
}

start_isolated_sshd() {
    if [[ "$(id -u)" -eq 0 ]]; then
        mkdir -p /run/sshd
        chmod 0755 /run/sshd
    fi

    if [[ ! -f "$HOST_KEY" ]]; then
        ssh-keygen -t ed25519 -N "" -f "$HOST_KEY" -q
        chmod 600 "$HOST_KEY"
    fi

    local sftp_line="Subsystem sftp internal-sftp"
    cat > "$SSHD_CFG" <<EOF
Port ${LOCAL_PORT}
ListenAddress 127.0.0.1
HostKey ${HOST_KEY}
PidFile ${SSHD_PID_FILE}
AuthorizedKeysFile ${AUTH_KEYS}
StrictModes no
UsePAM no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PrintMotd no
${sftp_line}
EOF
    chmod 600 "$SSHD_CFG"

    /usr/sbin/sshd -t -f "$SSHD_CFG"
    /usr/sbin/sshd -f "$SSHD_CFG" -E "$SSHD_LOG_FILE"

    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if is_pid_alive "$SSHD_PID_FILE" >/dev/null; then
            echo "[+] Started isolated sshd on 127.0.0.1:${LOCAL_PORT} (PID: $(cat "$SSHD_PID_FILE"))"
            return 0
        fi
        sleep 0.1
    done
    echo "[!] Failed to start isolated sshd. Check ${SSHD_LOG_FILE}" >&2
    exit 1
}

ensure_c_key() {
    if [[ "$REGEN_KEY" == true ]] || [[ ! -f "$C_KEY" ]]; then
        rm -f "$C_KEY" "${C_KEY}.pub"
        local label
        label="machine-c-$(hostname -s 2>/dev/null || hostname || echo kaggle)"
        ssh-keygen -t ed25519 -N "" -C "$label" -f "$C_KEY" -q
        chmod 600 "$C_KEY"
        chmod 644 "${C_KEY}.pub"
    fi
    local pub
    pub="$(cat "${C_KEY}.pub")"

    echo ""
    echo "========================================================================"
    echo " STEP 2: Authorize Machine C on Machine B (GCP VM)"
    echo "========================================================================"
    echo "Machine C public key:"
    echo ""
    echo "  ${pub}"
    echo ""
    echo "Run this on Machine B (GCP VM) to allow the reverse tunnel on port ${REMOTE_PORT}:"
    echo ""
    echo "  sudo bash machine_b.sh add-agent --port ${REMOTE_PORT} --name $(hostname -s 2>/dev/null || echo kaggle) --key \"${pub}\""
    echo ""
    echo "========================================================================"

    if [[ "$WAIT_FOR_ENTER" == true ]] && [[ -t 0 ]]; then
        echo "Press Enter here AFTER you have added this key on Machine B..."
        read -r _ </dev/tty 2>/dev/null || read -r _ || true
    fi
}

start_background_tunnel() {
    touch "$C_KNOWN_HOSTS"
    chmod 600 "$C_KNOWN_HOSTS"

    local supervisor="${STATE_DIR}/tunnel_supervisor.sh"
    cat > "$supervisor" <<EOF
#!/usr/bin/env bash
trap 'exit 0' INT TERM
while true; do
    ssh -N -T \
        -o BatchMode=yes \
        -o ExitOnForwardFailure=yes \
        -o ServerAliveInterval=10 \
        -o ServerAliveCountMax=3 \
        -o TCPKeepAlive=yes \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="${C_KNOWN_HOSTS}" \
        -i "${C_KEY}" \
        -o IdentitiesOnly=yes \
        -p "${B_PORT}" \
        -R "127.0.0.1:${REMOTE_PORT}:127.0.0.1:${LOCAL_PORT}" \
        "${B_USER}@${B_HOST}" || true
    sleep 5
done
EOF
    chmod 700 "$supervisor"

    nohup bash "$supervisor" </dev/null >"$TUNNEL_LOG_FILE" 2>&1 &
    local sup_pid=$!
    echo "$sup_pid" > "$TUNNEL_PID_FILE"
    sleep 0.5

    if ! kill -0 "$sup_pid" 2>/dev/null; then
        echo "[!] Reverse tunnel supervisor exited unexpectedly. Check ${TUNNEL_LOG_FILE}" >&2
        exit 1
    fi

    local c_user
    c_user="$(whoami)"
    echo ""
    echo "[+] Background reverse tunnel supervisor started (PID: ${sup_pid})"
    echo "    Retries every 5s until Machine B authorizes Machine C's key above."
    echo "    Logs: ${TUNNEL_LOG_FILE}"
    echo ""
    echo "========================================================================"
    echo " READY: Once Machine B has Machine C's key, connect from Machine A with:"
    echo "   bash machine_a.sh connect --b-host ${B_HOST} --b-port ${B_PORT} --b-user ${B_USER} --c-port ${REMOTE_PORT} --c-user ${c_user} --trust-new-c-host"
    echo "========================================================================"
}

ensure_openssh
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

stop_services
collect_authorized_keys
start_isolated_sshd
ensure_c_key
start_background_tunnel
install_blocker_cmd

if [[ "$RUN_BLOCKER" == true ]]; then
    echo "[*] Starting blocker.sh to hold this notebook cell open until stopped..."
    exec bash "${SCRIPT_DIR}/blocker.sh"
else
    echo "[i] Notebook cell unblocked! Run '!bash ${SCRIPT_DIR}/blocker.sh' in a final cell when ready to hold the session."
fi
