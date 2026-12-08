#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Machine B (Google Compute Engine / Long-Lived Public Relay VM)
# Creates an unprivileged, forwarding-only SSH user (`sshrelay`) with strict
# OpenSSH Match rules and per-key authorized_keys restrictions:
#   - No interactive shell, no TTY, no command execution, no SFTP/X11/agent
#   - Machine A keys can ONLY open tunnels to 127.0.0.1:<allowed_ports>
#     (blocks SSRF to 169.254.169.254 GCP metadata server and local services!)
#   - Machine C keys can ONLY listen on 127.0.0.1:<assigned_port>
#     (cannot open any outbound/local connections on Machine B!)
# ==============================================================================

RELAY_USER="sshrelay"
PORT_START="2222"
PORT_END="2231"
SSHD_CONFIG="/etc/ssh/sshd_config"
BEGIN_MARKER="# BEGIN kaggle-workaround-ssh"
END_MARKER="# END kaggle-workaround-ssh"

CLIENT_KEY=""
AGENT_KEY=""
AGENT_PORT="2222"
AGENT_NAME="kaggle-1"
PURGE_USER=false
KEY_OUT_MODE="default"
GEN_TMP_DIR=""

cleanup_gen_tmp() {
    if [[ -n "${GEN_TMP_DIR:-}" ]]; then
        rm -rf "$GEN_TMP_DIR"
    fi
}
trap cleanup_gen_tmp EXIT

print_help() {
    cat <<EOF
Usage: sudo $0 <command> [options]

Commands:
  setup          Create hardened '${RELAY_USER}' account, configure sshd, add Machine A key
  add-client     Authorize a Machine A public key (port-forwarding only)
  add-agent      Authorize a Machine C public key (reverse-listen on one port only)
  gen-agent-key  Generate a Machine C keypair, authorize pubkey silently, print private key
  remove-agent   Revoke a Machine C public key by --port or --name
  list-keys      List authorized keys and their roles/ports
  status         Inspect '${RELAY_USER}' account, sshd config, and active relay ports
  uninstall      Remove sshd Match block (and optionally user with --purge-user)

Options:
  --user <name>        Relay username (default: sshrelay)
  --port-start <port>  First allowed tunnel port (default: 2222)
  --port-end <port>    Last allowed tunnel port (default: 2231)
  --key <pubkey>       SSH public key string (for add-client / add-agent / setup)
  --port <port>        Assigned tunnel port for Machine C (default: 2222)
  --name <label>       Friendly label for Machine C key (default: kaggle-1)
  --raw                With 'gen-agent-key', print only the raw PEM private key to stdout
  --base64             With 'gen-agent-key', print only the single-line base64 private key to stdout
  --purge-user         With 'uninstall', also delete '${RELAY_USER}' user and home dir
  -h, --help           Show this help

Examples:
  sudo $0 setup
  sudo $0 add-agent --port 2222 --name kaggle-tpu --key "ssh-ed25519 AAAA..."
  sudo $0 gen-agent-key --port 2222 --name kaggle-tpu
  sudo $0 remove-agent --port 2222
  sudo $0 status
EOF
}

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "[!] Please run as root (use sudo)." >&2
        exit 1
    fi
}

home_dir_for() {
    local user="$1"
    getent passwd "$user" | cut -d: -f6
}

auth_keys_path() {
    local home_dir
    home_dir="$(home_dir_for "$RELAY_USER")"
    echo "${home_dir}/.ssh/authorized_keys"
}

sanitize_and_validate_pubkey() {
    local raw="$1"
    # Strip CR/LF and outer whitespace
    local clean
    clean="$(printf '%s' "$raw" | tr -d '\r\n' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if [[ -z "$clean" ]]; then
        echo "[!] Empty public key." >&2
        return 1
    fi
    # Reject leading authorized_keys options: key must start with a known key type
    if [[ ! "$clean" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+([[:space:]]+.*)?$ ]]; then
        echo "[!] Invalid SSH public key format. Paste ONLY the public key line (starting with ssh-ed25519 / ssh-rsa / ecdsa-...)." >&2
        return 1
    fi
    if ! printf '%s\n' "$clean" | ssh-keygen -l -f - >/dev/null 2>&1; then
        echo "[!] ssh-keygen rejected the public key as malformed." >&2
        return 1
    fi
    printf '%s' "$clean"
}

validate_port() {
    local p="$1"
    if [[ ! "$p" =~ ^[0-9]+$ ]] || (( p < 1024 || p > 65535 )); then
        echo "[!] Invalid port '$p'. Must be between 1024 and 65535." >&2
        exit 1
    fi
}

build_port_list() {
    local prefix="$1"
    local sep="$2"
    local out=""
    local p
    for (( p = PORT_START; p <= PORT_END; p++ )); do
        if [[ -n "$out" ]]; then
            out+="${sep}"
        fi
        out+="${prefix}127.0.0.1:${p}"
        if [[ "$prefix" == 'permitopen="' ]]; then
            out+='"'
        fi
    done
    printf '%s' "$out"
}

ensure_relay_user() {
    local nologin_bin="/usr/sbin/nologin"
    if [[ ! -x "$nologin_bin" ]]; then
        nologin_bin="/sbin/nologin"
    fi
    if [[ ! -x "$nologin_bin" ]]; then
        nologin_bin="/bin/false"
    fi

    if ! id "$RELAY_USER" >/dev/null 2>&1; then
        useradd --system --create-home --home-dir "/home/${RELAY_USER}" --shell "$nologin_bin" "$RELAY_USER"
        echo "[+] Created system user '${RELAY_USER}' (shell: ${nologin_bin})"
    else
        usermod --shell "$nologin_bin" "$RELAY_USER"
        echo "[*] Hardened existing user '${RELAY_USER}' (shell: ${nologin_bin})"
    fi

    # Lock password completely so password auth is impossible even outside sshd
    passwd -l "$RELAY_USER" >/dev/null 2>&1 || true

    local home_dir
    home_dir="$(home_dir_for "$RELAY_USER")"
    mkdir -p "${home_dir}/.ssh"
    touch "${home_dir}/.ssh/authorized_keys"

    # Owned by root:sshrelay and non-writable by sshrelay so the relay user cannot
    # modify its own home dir, .ssh dir, or authorized_keys!
    chown root:"$RELAY_USER" "$home_dir" "${home_dir}/.ssh" "${home_dir}/.ssh/authorized_keys"
    chmod 750 "$home_dir" "${home_dir}/.ssh"
    chmod 640 "${home_dir}/.ssh/authorized_keys"
}

reload_sshd() {
    if ! /usr/sbin/sshd -t; then
        echo "[!] sshd -t validation failed! Restoring backup if available." >&2
        return 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload
    else
        service ssh reload 2>/dev/null || service sshd reload
    fi
    echo "[+] Validated and reloaded sshd."
}

remove_sshd_block() {
    local tmp_file
    tmp_file="$(mktemp)"
    awk -v start="$BEGIN_MARKER" -v stop="$END_MARKER" '
        $0 == start { skip=1; next }
        $0 == stop  { skip=0; next }
        !skip { print }
    ' "$SSHD_CONFIG" > "$tmp_file"
    mv "$tmp_file" "$SSHD_CONFIG"
    chmod 644 "$SSHD_CONFIG"
}

install_sshd_block() {
    local permit_list
    permit_list="$(build_port_list "" " ")"
    local nologin_bin="/usr/sbin/nologin"
    [[ -x "$nologin_bin" ]] || nologin_bin="/bin/false"

    cp -f "$SSHD_CONFIG" "${SSHD_CONFIG}.bak.$(date +%Y%m%d%H%M%S)"
    remove_sshd_block

    cat >> "$SSHD_CONFIG" <<EOF

${BEGIN_MARKER}
Match User ${RELAY_USER}
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitEmptyPasswords no
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PermitUserRC no
    AllowStreamLocalForwarding no
    GatewayPorts no
    DisableForwarding no
    AllowTcpForwarding yes
    PermitOpen ${permit_list}
    PermitListen ${permit_list}
    ForceCommand ${nologin_bin}
    ClientAliveInterval 15
    ClientAliveCountMax 3
${END_MARKER}
EOF

    if ! reload_sshd; then
        echo "[!] Reverting ${SSHD_CONFIG} from backup..." >&2
        local latest_bak
        latest_bak="$(ls -t "${SSHD_CONFIG}.bak."* | head -n 1)"
        cp -f "$latest_bak" "$SSHD_CONFIG"
        exit 1
    fi

    if grep -Eq '^[[:space:]]*AllowUsers\b' "$SSHD_CONFIG" && ! grep -Eq "^[[:space:]]*AllowUsers\b.*\b${RELAY_USER}\b" "$SSHD_CONFIG"; then
        echo ""
        echo "[!] WARNING: Your ${SSHD_CONFIG} contains an 'AllowUsers' directive."
        echo "    Make sure '${RELAY_USER}' is included in AllowUsers, or sshd will deny '${RELAY_USER}'."
    fi

    local eff
    eff="$(/usr/sbin/sshd -T -C "user=${RELAY_USER}" 2>/dev/null || true)"
    if printf '%s\n' "$eff" | grep -qiE '^disableforwarding yes'; then
        echo "[!] WARNING: Effective sshd config still has 'disableforwarding yes' for ${RELAY_USER}!" >&2
    fi
    if printf '%s\n' "$eff" | grep -qiE '^allowtcpforwarding no'; then
        echo "[!] WARNING: Effective sshd config still has 'allowtcpforwarding no' for ${RELAY_USER}!" >&2
    fi
}

add_client_key_line() {
    local pubkey
    pubkey="$(sanitize_and_validate_pubkey "$1")"
    local auth_file
    auth_file="$(auth_keys_path)"
    local permitopen_opts
    permitopen_opts="$(build_port_list 'permitopen="' ',')"
    local entry="restrict,port-forwarding,permitlisten=\"127.0.0.1:1\",${permitopen_opts} ${pubkey} # role:machine-a"

    if grep -Fq "$pubkey" "$auth_file"; then
        local tmp_file
        tmp_file="$(mktemp)"
        grep -Fv "$pubkey" "$auth_file" > "$tmp_file" || true
        mv "$tmp_file" "$auth_file"
    fi
    printf '%s\n' "$entry" >> "$auth_file"
    chown root:"$RELAY_USER" "$auth_file"
    chmod 640 "$auth_file"
    echo "[+] Authorized Machine A key (forward-only to 127.0.0.1:${PORT_START}-${PORT_END})."
}

add_agent_key_line() {
    local pubkey
    pubkey="$(sanitize_and_validate_pubkey "$1")"
    local port="$2"
    local name="$3"
    validate_port "$port"
    if (( port < PORT_START || port > PORT_END )); then
        echo "[!] Port $port is outside configured range ${PORT_START}-${PORT_END}." >&2
        echo "    Pass --port-start/--port-end to expand, or pick a port in ${PORT_START}-${PORT_END}." >&2
        exit 1
    fi

    local safe_name
    safe_name="$(printf '%s' "$name" | tr -cd 'A-Za-z0-9._-')"
    [[ -n "$safe_name" ]] || safe_name="kaggle"

    local auth_file
    auth_file="$(auth_keys_path)"
    # Remove any previous agent key bound to the exact same port so stale Kaggle keys are replaced cleanly
    local tmp_file
    tmp_file="$(mktemp)"
    grep -Ev "# role:machine-c port:${port}\b" "$auth_file" > "$tmp_file" || true
    mv "$tmp_file" "$auth_file"

    local entry="restrict,port-forwarding,permitopen=\"127.0.0.1:1\",permitlisten=\"127.0.0.1:${port}\" ${pubkey} # role:machine-c port:${port} name:${safe_name}"
    printf '%s\n' "$entry" >> "$auth_file"
    chown root:"$RELAY_USER" "$auth_file"
    chmod 640 "$auth_file"
    echo "[+] Authorized Machine C key '${safe_name}' (listen-only on 127.0.0.1:${port}, outbound forwarding blocked)."
}

print_host_info() {
    local ssh_port
    ssh_port="$(grep -E '^[[:space:]]*Port[[:space:]]+' "$SSHD_CONFIG" | awk '{print $2}' | head -n 1 || true)"
    ssh_port="${ssh_port:-22}"
    echo ""
    echo "========================================================================"
    echo " MACHINE B RELAY READY"
    echo "========================================================================"
    echo " Relay User:    ${RELAY_USER}"
    echo " SSH Port:      ${ssh_port}"
    echo " Tunnel Ports:  127.0.0.1:${PORT_START} .. 127.0.0.1:${PORT_END}"
    echo " Host Key Fingerprints (verify on first connect):"
    for f in /etc/ssh/ssh_host_*_key.pub; do
        [[ -f "$f" ]] && ssh-keygen -lf "$f" | sed 's/^/   /'
    done
    echo ""
    echo " Next: On Machine C (Kaggle), run machine_c.sh, copy its public key,"
    echo " and authorize it here with:"
    echo "   sudo $0 add-agent --port 2222 --key \"<MACHINE_C_PUBKEY>\""
    echo "========================================================================"
}

cmd_setup() {
    require_root
    validate_port "$PORT_START"
    validate_port "$PORT_END"
    if (( PORT_START > PORT_END )); then
        echo "[!] --port-start cannot be greater than --port-end." >&2
        exit 1
    fi

    ensure_relay_user
    install_sshd_block

    if [[ -z "$CLIENT_KEY" ]]; then
        echo ""
        echo "Paste Machine A's Relay Public Key (Key [1] from 'machine_a.sh init'):"
        read -r CLIENT_KEY
    fi
    add_client_key_line "$CLIENT_KEY"

    if [[ -n "$AGENT_KEY" ]]; then
        add_agent_key_line "$AGENT_KEY" "$AGENT_PORT" "$AGENT_NAME"
    fi

    print_host_info
}

cmd_add_client() {
    require_root
    if [[ -z "$CLIENT_KEY" ]]; then
        echo "Paste Machine A's Relay Public Key:"
        read -r CLIENT_KEY
    fi
    add_client_key_line "$CLIENT_KEY"
}

cmd_add_agent() {
    require_root
    if [[ -z "$AGENT_KEY" ]]; then
        echo "Paste Machine C's Public Key (printed by machine_c.sh):"
        read -r AGENT_KEY
    fi
    add_agent_key_line "$AGENT_KEY" "$AGENT_PORT" "$AGENT_NAME"
}

cmd_gen_agent_key() {
    require_root
    validate_port "$AGENT_PORT"
    if (( AGENT_PORT < PORT_START || AGENT_PORT > PORT_END )); then
        echo "[!] Port ${AGENT_PORT} is outside configured range ${PORT_START}-${PORT_END}." >&2
        echo "    Pass --port-start/--port-end to expand, or pick a port in ${PORT_START}-${PORT_END}." >&2
        exit 1
    fi
    local auth_file
    auth_file="$(auth_keys_path)"
    if ! id "$RELAY_USER" >/dev/null 2>&1 || [[ ! -f "$auth_file" ]]; then
        echo "[!] Relay user '${RELAY_USER}' is not configured yet. Run 'sudo $0 setup' first." >&2
        exit 1
    fi

    local safe_name
    safe_name="$(printf '%s' "$AGENT_NAME" | tr -cd 'A-Za-z0-9._-')"
    [[ -n "$safe_name" ]] || safe_name="kaggle-1"

    GEN_TMP_DIR="$(mktemp -d)"
    chmod 700 "$GEN_TMP_DIR"

    (
        umask 077
        ssh-keygen -t ed25519 -N "" -C "machine-c-${safe_name}-port-${AGENT_PORT}" -f "${GEN_TMP_DIR}/key" -q
    )

    local pub_key priv_key priv_b64
    pub_key="$(cat "${GEN_TMP_DIR}/key.pub")"
    priv_key="$(cat "${GEN_TMP_DIR}/key")"
    priv_b64="$(base64 < "${GEN_TMP_DIR}/key" | tr -d '\r\n')"

    rm -rf "$GEN_TMP_DIR"
    GEN_TMP_DIR=""

    if [[ "$KEY_OUT_MODE" == "raw" ]] || [[ "$KEY_OUT_MODE" == "base64" ]]; then
        add_agent_key_line "$pub_key" "$AGENT_PORT" "$AGENT_NAME" >&2
    else
        add_agent_key_line "$pub_key" "$AGENT_PORT" "$AGENT_NAME"
    fi

    case "$KEY_OUT_MODE" in
        raw)
            printf '%s\n' "$priv_key"
            ;;
        base64)
            printf '%s\n' "$priv_b64"
            ;;
        *)
            echo ""
            echo "========================================================================"
            echo " MACHINE C PRIVATE KEY (Port ${AGENT_PORT}, Label '${safe_name}')"
            echo " Public key was silently authorized in ${auth_file}."
            echo " Private key was NOT saved on Machine B."
            echo "========================================================================"
            echo ""
            echo "[1] Single-line Base64 (recommended for Kaggle !bash cells):"
            echo "------------------------------------------------------------------------"
            printf '%s\n' "$priv_b64"
            echo "------------------------------------------------------------------------"
            echo ""
            echo "[2] Raw OpenSSH Private Key (PEM):"
            echo "------------------------------------------------------------------------"
            printf '%s\n' "$priv_key"
            echo "------------------------------------------------------------------------"
            echo ""
            echo "[i] Example Machine C command (Kaggle cell):"
            echo "  !bash kaggle-workaround-ssh/machine_c.sh \\"
            echo "      --b-host <MACHINE_B_IP> \\"
            echo "      --remote-port ${AGENT_PORT} \\"
            echo "      --authorized-key \"<MACHINE_A_KEY_2>\" \\"
            echo "      --private-key \"${priv_b64}\""
            echo ""
            ;;
    esac
}

cmd_remove_agent() {
    require_root
    local auth_file
    auth_file="$(auth_keys_path)"
    if [[ ! -f "$auth_file" ]]; then
        echo "[!] No authorized_keys file at $auth_file" >&2
        exit 1
    fi
    local tmp_file
    tmp_file="$(mktemp)"
    grep -Ev "# role:machine-c port:${AGENT_PORT}\b" "$auth_file" > "$tmp_file" || true
    mv "$tmp_file" "$auth_file"
    chown root:"$RELAY_USER" "$auth_file"
    chmod 640 "$auth_file"
    echo "[+] Removed Machine C key for port ${AGENT_PORT}."
}

cmd_list_keys() {
    require_root
    local auth_file
    auth_file="$(auth_keys_path)"
    if [[ ! -f "$auth_file" ]] || [[ ! -s "$auth_file" ]]; then
        echo "[*] No authorized keys configured in ${auth_file}."
        return 0
    fi
    echo "Authorized keys in ${auth_file}:"
    nl -ba "$auth_file" | sed 's/ssh-[^ ]* [^ ]* /<key> /'
}

cmd_status() {
    require_root
    echo "=== User '${RELAY_USER}' ==="
    id "$RELAY_USER" 2>/dev/null || echo "Not created"
    echo ""
    echo "=== sshd Match block ==="
    awk -v start="$BEGIN_MARKER" -v stop="$END_MARKER" '
        $0 == start { show=1 }
        show { print }
        $0 == stop  { show=0 }
    ' "$SSHD_CONFIG"
    echo ""
    echo "=== Effective sshd policy for '${RELAY_USER}' ==="
    /usr/sbin/sshd -T -C "user=${RELAY_USER}" 2>/dev/null | grep -iE '^(disableforwarding|allowtcpforwarding|gatewayports|permitty|forcecommand|permitopen|permitlisten)\b' || true
    echo ""
    echo "=== Active tunnel listeners (127.0.0.1:${PORT_START}-${PORT_END}) ==="
    if command -v ss >/dev/null 2>&1; then
        ss -tlnp | grep -E "127\.0\.0\.1:(22[0-9]{2})" || echo "No active reverse tunnels right now."
    fi
    echo ""
    cmd_list_keys
}

cmd_uninstall() {
    require_root
    if grep -qF "$BEGIN_MARKER" "$SSHD_CONFIG"; then
        cp -f "$SSHD_CONFIG" "${SSHD_CONFIG}.bak.$(date +%Y%m%d%H%M%S)"
        remove_sshd_block
        reload_sshd
        echo "[+] Removed sshd Match block from ${SSHD_CONFIG}."
    fi
    if [[ "$PURGE_USER" == true ]] && id "$RELAY_USER" >/dev/null 2>&1; then
        pkill -u "$RELAY_USER" 2>/dev/null || true
        userdel -r "$RELAY_USER" 2>/dev/null || userdel "$RELAY_USER"
        echo "[+] Deleted user '${RELAY_USER}'."
    fi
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
        --user) RELAY_USER="$2"; shift ;;
        --port-start) PORT_START="$2"; shift ;;
        --port-end) PORT_END="$2"; shift ;;
        --key) CLIENT_KEY="$2"; AGENT_KEY="$2"; shift ;;
        --port) AGENT_PORT="$2"; shift ;;
        --name) AGENT_NAME="$2"; shift ;;
        --raw|--pem) KEY_OUT_MODE="raw" ;;
        --base64|--b64) KEY_OUT_MODE="base64" ;;
        --purge-user) PURGE_USER=true ;;
        -h|--help) print_help; exit 0 ;;
        *) echo "[!] Unknown option: $1" >&2; print_help >&2; exit 1 ;;
    esac
    shift
done

case "$COMMAND" in
    setup) cmd_setup ;;
    add-client) cmd_add_client ;;
    add-agent) cmd_add_agent ;;
    gen-agent-key|gen-agent) cmd_gen_agent_key ;;
    remove-agent) cmd_remove_agent ;;
    list-keys) cmd_list_keys ;;
    status) cmd_status ;;
    uninstall) cmd_uninstall ;;
    *) echo "[!] Unknown command: $COMMAND" >&2; print_help >&2; exit 1 ;;
esac
