# Security Model & Hardening Checklist

This document explains how `kaggle-workaround-ssh` hardens **Machine B** (your long-lived Google Compute Engine VM) and **Machine C** (ephemeral Kaggle/Colab containers).

---

## Threat Model

1. **Public Internet Exposure on Machine B**:
   - Machine B stays online for days or weeks with port `22` reachable.
   - **Mitigation**: `sshrelay` has password auth disabled (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `passwd -l sshrelay`), uses ed25519 keys only, and has `ForceCommand /usr/sbin/nologin` + shell `/usr/sbin/nologin`.

2. **Compromised or Inspected Machine C (Kaggle Container)**:
   - Kaggle notebooks run in shared/ephemeral cloud environments and hold `c_to_b_ed25519`.
   - **Mitigation**:
     - `c_to_b_ed25519` is valid **only** for `sshrelay` on Machine B and is restricted in `authorized_keys` with:
       ```
       restrict,port-forwarding,permitopen="127.0.0.1:1",permitlisten="127.0.0.1:<PORT>"
       ```
     - Machine C **cannot** execute commands, open a TTY, forward X11/SSH-agent, bind `0.0.0.0`, or open any outbound/local connection (`-L` / `-W`) from Machine B (`permitopen="127.0.0.1:1"` intersects with `sshd_config`'s `PermitOpen 127.0.0.1:2222..2231` to the empty set).
     - Machine C **cannot** overwrite `~sshrelay/.ssh/authorized_keys` (owned by `root:sshrelay` mode `0640`).
     - Each Kaggle session generates a fresh keypair (or receives a pre-generated keypair via `machine_b.sh gen-agent-key`) and can be revoked on B with `sudo bash machine_b.sh remove-agent --port <PORT>`.
     - When using `machine_b.sh gen-agent-key`, the keypair is generated in a root-only `0700` temporary directory, the private key is printed to stdout and immediately deleted from Machine B, and re-running `gen-agent-key` for the same port automatically revokes any previous key on that port.

3. **GCP Metadata Server SSRF (`169.254.169.254`)**:
   - On Google Compute Engine, any process able to open arbitrary TCP connections from the VM can query `http://169.254.169.254/computeMetadata/v1/` to steal IAM service-account tokens.
   - **Mitigation**: `PermitOpen` in `sshd_config` and `permitopen` in `authorized_keys` restrict `sshrelay` strictly to `127.0.0.1:2222..2231`. Forwarding to `169.254.169.254` or any non-tunnel IP/port is rejected by `sshd` (`administratively prohibited`).

4. **Machine B Cannot Access Machine C**:
   - Machine B never stores `kaggle_target_c_ed25519` (Machine A's target key).
   - Traffic between Machine A and Machine C is doubly encrypted inside the inner SSH session. Even root on Machine B cannot log into Machine C.

5. **Port Hijacking / Stale Sessions on Machine B**:
   - `GatewayPorts no` ensures reverse-forwarded ports bind **only** to `127.0.0.1` on Machine B, never the public NIC.
   - `ClientAliveInterval 15` and `ClientAliveCountMax 3` tear down dead Kaggle connections within ~45 seconds so the tunnel port is freed automatically when a Kaggle session terminates unexpectedly.

---

## Recommended Operational Checklist for Machine B (GCE)

- **Firewall**: Open only TCP `22` (or your custom SSH port) in the GCP VPC firewall. Do **not** open `2222–2231` in the GCP firewall—they are loopback-only (`127.0.0.1`).
- **Keep OpenSSH patched**: Run `sudo apt-get update && sudo apt-get upgrade -y` periodically (or enable `unattended-upgrades`).
- **Optional brute-force protection**: Install `fail2ban` (`sudo apt-get install -y fail2ban`) to rate-limit internet SSH scanners in logs.
- **Minimal GCE Service Account**: If Machine B is strictly an SSH jump box, disable/minimize attached IAM service account scopes on the GCE instance.
- **Verify Machine B's Host Key Fingerprint**: Compare the fingerprint printed by `machine_b.sh setup` when connecting from Machine A or Machine C for the first time (`~/.ssh/known_hosts` and `~/.kaggle-workaround-ssh/b_known_hosts`).
