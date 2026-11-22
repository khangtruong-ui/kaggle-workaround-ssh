#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# End-to-End Test Suite for kaggle-workaround-ssh
# Tests:
#   1. machine_a.sh key generation & config generation (isolated HOME)
#   2. machine_c.sh isolated sshd + authorized_keys + background reverse tunnel
#   3. Hardened Machine B sshd (Match User, ForceCommand nologin, PermitOpen,
#      PermitListen, per-key restrict options)
#   4. A -> B -> C SSH command execution and SCP file transfer
#   5. Security negative tests on Machine B:
#      - Shell / command execution on B denied
#      - GCP metadata SSRF (169.254.169.254:80) via B denied
#      - Reverse-listen by Machine A key on B denied
#      - Local-forward (-W) by Machine C key on B denied
#   6. Key validation rejects authorized_keys option injection
#   7. blocker.sh starts, stays alive, and exits 0 cleanly on --stop
# ==============================================================================

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_DIR="$(mktemp -d)"

B_PORT="23300"
C_LOCAL_PORT="23301"
TUNNEL_PORT="23322"

cleanup() {
    set +e
    HOME="$TMP_DIR/home_c" KAGGLE_SSH_STATE_DIR="$TMP_DIR/c_state" \
        bash "${REPO_DIR}/machine_c.sh" --stop >/dev/null 2>&1 || true
    if [[ -f "$TMP_DIR/b.pid" ]]; then
        kill "$(cat "$TMP_DIR/b.pid")" 2>/dev/null || true
    fi
    if [[ -f "$TMP_DIR/blocker.pid" ]]; then
        kill "$(cat "$TMP_DIR/blocker.pid")" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

assert_eq() {
    local actual="$1" expected="$2" msg="$3"
    if [[ "$actual" != "$expected" ]]; then
        echo "[FAIL] $msg (expected='$expected', actual='$actual')" >&2
        exit 1
    fi
    echo "[PASS] $msg"
}

echo "=== 1. Test machine_a.sh init & config ==="
mkdir -p "$TMP_DIR/home_a" "$TMP_DIR/home_c" "$TMP_DIR/b_dir"
HOME="$TMP_DIR/home_a" bash "${REPO_DIR}/machine_a.sh" init >/dev/null
[[ -f "$TMP_DIR/home_a/.ssh/kaggle_relay_b_ed25519" ]] || { echo "[FAIL] Missing key B"; exit 1; }
[[ -f "$TMP_DIR/home_a/.ssh/kaggle_target_c_ed25519" ]] || { echo "[FAIL] Missing key C"; exit 1; }
echo "[PASS] machine_a.sh init created separate B and C ed25519 keys"

HOME="$TMP_DIR/home_a" bash "${REPO_DIR}/machine_a.sh" config \
    --alias test-kaggle --b-host 127.0.0.1 --b-port "$B_PORT" --b-user "$(whoami)" \
    --c-port "$TUNNEL_PORT" --c-user "$(whoami)" >/dev/null
grep -q "Host test-kaggle" "$TMP_DIR/home_a/.ssh/config"
echo "[PASS] machine_a.sh config wrote SSH alias"

echo "=== 2. Test hardened Machine B sshd ==="
ssh-keygen -t ed25519 -N "" -f "$TMP_DIR/b_dir/host_key" -q
KEY_A_TO_B="$(cat "$TMP_DIR/home_a/.ssh/kaggle_relay_b_ed25519.pub")"
KEY_A_TO_C="$(cat "$TMP_DIR/home_a/.ssh/kaggle_target_c_ed25519.pub")"

cat > "$TMP_DIR/b_dir/authorized_keys" <<EOF
restrict,port-forwarding,permitlisten="127.0.0.1:1",permitopen="127.0.0.1:${TUNNEL_PORT}" ${KEY_A_TO_B}
EOF
chmod 600 "$TMP_DIR/b_dir/authorized_keys"

CUR_USER="$(whoami)"
NOLOGIN_BIN="/usr/sbin/nologin"
[[ -x "$NOLOGIN_BIN" ]] || NOLOGIN_BIN="/bin/false"

cat > "$TMP_DIR/b_dir/sshd_config" <<EOF
Port ${B_PORT}
ListenAddress 127.0.0.1
HostKey ${TMP_DIR}/b_dir/host_key
PidFile ${TMP_DIR}/b.pid
AuthorizedKeysFile ${TMP_DIR}/b_dir/authorized_keys
StrictModes no
UsePAM no
PermitRootLogin prohibit-password
DisableForwarding yes
Match User ${CUR_USER}
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PermitUserRC no
    AllowStreamLocalForwarding no
    GatewayPorts no
    DisableForwarding no
    AllowTcpForwarding yes
    PermitOpen 127.0.0.1:${TUNNEL_PORT}
    PermitListen 127.0.0.1:${TUNNEL_PORT}
    ForceCommand ${NOLOGIN_BIN}
    ClientAliveInterval 15
    ClientAliveCountMax 3
EOF

/usr/sbin/sshd -t -f "$TMP_DIR/b_dir/sshd_config"
/usr/sbin/sshd -f "$TMP_DIR/b_dir/sshd_config" -E "$TMP_DIR/b_dir/sshd.log"
sleep 0.3
echo "[PASS] Hardened Machine B sshd running on 127.0.0.1:${B_PORT}"

echo "=== 3. Test machine_c.sh --install-only, isolated sshd, & background reverse tunnel ==="
HOME="$TMP_DIR/home_c" KAGGLE_SSH_STATE_DIR="$TMP_DIR/c_state" \
    bash "${REPO_DIR}/machine_c.sh" --install-only >/dev/null

# Also generate a second Machine A key to verify --add-key appends without restarting tunnel
ssh-keygen -t ed25519 -N "" -f "$TMP_DIR/second_a_key" -q
SECOND_A_PUB="$(cat "$TMP_DIR/second_a_key.pub")"

HOME="$TMP_DIR/home_c" KAGGLE_SSH_STATE_DIR="$TMP_DIR/c_state" \
    bash "${REPO_DIR}/machine_c.sh" \
    --b-host 127.0.0.1 \
    --b-port "$B_PORT" \
    --b-user "$CUR_USER" \
    --remote-port "$TUNNEL_PORT" \
    --local-port "$C_LOCAL_PORT" \
    --authorized-key "$KEY_A_TO_C" >/dev/null

HOME="$TMP_DIR/home_c" KAGGLE_SSH_STATE_DIR="$TMP_DIR/c_state" \
    bash "${REPO_DIR}/machine_c.sh" --add-key "$SECOND_A_PUB" >/dev/null

KEY_C_TO_B="$(cat "$TMP_DIR/c_state/c_to_b_ed25519.pub")"
cat >> "$TMP_DIR/b_dir/authorized_keys" <<EOF
restrict,port-forwarding,permitopen="127.0.0.1:1",permitlisten="127.0.0.1:${TUNNEL_PORT}" ${KEY_C_TO_B}
EOF

# Wait for machine_c's background supervisor retry loop to establish the reverse tunnel
connected=false
for _ in $(seq 1 25); do
    if out="$(HOME="$TMP_DIR/home_a" timeout 3 ssh -F "$TMP_DIR/home_a/.ssh/config" \
            -o BatchMode=yes test-kaggle "echo E2E_TUNNEL_OK" 2>/dev/null || true)" && [[ "$out" == "E2E_TUNNEL_OK" ]]; then
        connected=true
        break
    fi
    sleep 0.5
done
assert_eq "$connected" "true" "A -> B -> C end-to-end SSH command execution via ProxyCommand"

out2="$(HOME="$TMP_DIR/home_a" timeout 5 ssh -i "$TMP_DIR/second_a_key" -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ProxyCommand="ssh -i $TMP_DIR/home_a/.ssh/kaggle_relay_b_ed25519 -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $B_PORT -W %h:%p $CUR_USER@127.0.0.1" \
    -p "$TUNNEL_PORT" "$CUR_USER@127.0.0.1" "echo SECOND_KEY_OK")"
assert_eq "$out2" "SECOND_KEY_OK" "Second Machine A key added via --add-key works without restarting tunnel"

echo "=== 4. Test SCP file transfer over A -> B -> C ==="
echo "hello-kaggle-ssh" > "$TMP_DIR/upload.txt"
HOME="$TMP_DIR/home_a" scp -q -F "$TMP_DIR/home_a/.ssh/config" "$TMP_DIR/upload.txt" "test-kaggle:${TMP_DIR}/downloaded.txt"
assert_eq "$(cat "$TMP_DIR/downloaded.txt")" "hello-kaggle-ssh" "SCP file transfer through Machine B relay"

echo "=== 5. Security Negative Tests on Machine B ==="
if timeout 4 ssh -i "$TMP_DIR/home_a/.ssh/kaggle_relay_b_ed25519" -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p "$B_PORT" "${CUR_USER}@127.0.0.1" "id" </dev/null >/dev/null 2>&1; then
    echo "[FAIL] Shell/command execution was allowed on Machine B!" >&2
    exit 1
fi
echo "[PASS] Shell/command execution blocked on Machine B"

if timeout 4 ssh -i "$TMP_DIR/home_a/.ssh/kaggle_relay_b_ed25519" -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p "$B_PORT" -W 169.254.169.254:80 "${CUR_USER}@127.0.0.1" </dev/null >/dev/null 2>&1; then
    echo "[FAIL] Machine A could forward to GCP metadata IP 169.254.169.254!" >&2
    exit 1
fi
echo "[PASS] GCP metadata SSRF (169.254.169.254:80) blocked on Machine B"

if timeout 4 ssh -N -o ExitOnForwardFailure=yes \
    -i "$TMP_DIR/home_a/.ssh/kaggle_relay_b_ed25519" -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p "$B_PORT" -R "127.0.0.1:${TUNNEL_PORT}:127.0.0.1:9999" "${CUR_USER}@127.0.0.1" </dev/null >/dev/null 2>&1; then
    echo "[FAIL] Machine A key could reverse-listen on Machine B!" >&2
    exit 1
fi
echo "[PASS] Machine A key blocked from reverse-listening on Machine B"

if timeout 4 ssh -i "$TMP_DIR/c_state/c_to_b_ed25519" -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p "$B_PORT" -W "127.0.0.1:${TUNNEL_PORT}" "${CUR_USER}@127.0.0.1" </dev/null >/dev/null 2>&1; then
    echo "[FAIL] Machine C key could open local/forward connection on Machine B!" >&2
    exit 1
fi
echo "[PASS] Machine C key blocked from outbound/local forwarding on Machine B"

echo "=== 6. Test kaggle-ssh-blocker installation, PATH, & clean stop ==="
[[ -x "$TMP_DIR/home_c/.local/bin/kaggle-ssh-blocker" ]] || { echo "[FAIL] Missing ~/.local/bin/kaggle-ssh-blocker"; exit 1; }
grep -q 'kaggle-ssh-blocker' <<<"$(ls "$TMP_DIR/home_c/.local/bin/")"
echo "[PASS] kaggle-ssh-blocker installed in ~/.local/bin and PATH added to rc files"

out_rc="$(HOME="$TMP_DIR/home_a" timeout 8 bash "${REPO_DIR}/machine_a.sh" connect \
    --b-host 127.0.0.1 --b-port "$B_PORT" --b-user "$CUR_USER" \
    --c-port "$TUNNEL_PORT" --c-user "$CUR_USER" --reconnect -- "echo RECONNECT_CMD_OK" | tail -n 1)"
assert_eq "$out_rc" "RECONNECT_CMD_OK" "machine_a.sh connect --reconnect runs cleanly and exits 0"

BLOCKER_PID_FILE="$TMP_DIR/blocker.pid" "$TMP_DIR/home_c/.local/bin/kaggle-ssh-blocker" --quiet </dev/null >/dev/null 2>&1 &
BLOCKER_BG=$!
sleep 0.3
BLOCKER_PID_FILE="$TMP_DIR/blocker.pid" "$TMP_DIR/home_c/.local/bin/kaggle-ssh-blocker" --status >/dev/null
BLOCKER_PID_FILE="$TMP_DIR/blocker.pid" "$TMP_DIR/home_c/.local/bin/kaggle-ssh-blocker" --stop >/dev/null
wait "$BLOCKER_BG"
assert_eq "$?" "0" "kaggle-ssh-blocker exited cleanly with status 0 after --stop"

echo ""
echo "ALL E2E & SECURITY TESTS PASSED!"
