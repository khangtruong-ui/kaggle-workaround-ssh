# kaggle-workaround-ssh

Pure **OpenSSH + Bash** alternative to custom TCP relays for securely controlling remote Kaggle / Colab GPU & TPU notebooks (**Machine C**) from your local machine (**Machine A**) via a hardened, long-lived Google Compute Engine relay (**Machine B**).

No custom server binary. No shared plaintext secrets. End-to-end encrypted SSH from Machine A to Machine C, with Machine B locked down to a forwarding-only account that cannot run shells or access internal GCP metadata.

---

## Architecture

```
┌──────────────────────────────────┐
│     Machine A (Local Laptop)     │
│  Key 1: kaggle_relay_b_ed25519   │──┐ (Hop 1: SSH -W via sshrelay)
│  Key 2: kaggle_target_c_ed25519  │──┼───────────────────────────────────┐
└──────────────────────────────────┘  │                                   │
                                      ▼                                   │
═══════════════════════════════════════════════════════════════════════   │
│           Machine B (Google Compute Engine VM - Always On)          │   │
│  User: sshrelay (nologin, read-only home, no TTY, no shell)         │   │
│  Listens ONLY on standard SSH (:22)                                 │   │
│  Reverse tunnel bound ONLY on 127.0.0.1:2222..2231                  │   │
═══════════════════════════════════════════════════════════════════════   │
                                      ▲                                   │
                                      │ (ssh -R 127.0.0.1:2222:...)       │
┌──────────────────────────────────┐  │                                   │
│    Machine C (Kaggle / Colab)    │──┘                                   │
│  Isolated sshd on 127.0.0.1:2222 │◄─── End-to-End Encrypted SSH ────────┘
│  Background reverse tunnel loop  │
│  blocker.sh (holds .ipynb cell)  │
└──────────────────────────────────┘
```

### Why this is secure for a long-lived Google Cloud VM
1. **Zero custom network daemons**: Machine B only runs battle-tested `sshd` on port `22`.
2. **Hardened `sshrelay` account on Machine B**:
   - Shell is `/usr/sbin/nologin`, password is locked, home/authorized_keys are owned by `root:sshrelay` (`0750`/`0640`) so `sshrelay` cannot modify its own keys.
   - `Match User sshrelay` disables TTY, X11, agent forwarding, user-rc, stream-local forwarding, `GatewayPorts`, and sets `ForceCommand /usr/sbin/nologin`.
   - **SSRF / GCP Metadata protection**: `PermitOpen` and per-key `permitopen` restrict forwarding strictly to `127.0.0.1:2222..2231` — blocking access to `169.254.169.254` (GCP metadata token endpoint) and all other local/LAN services.
   - **Least-privilege per-key roles**:
     - Machine A's key can **only** forward to `127.0.0.1:2222..2231` (`permitlisten="127.0.0.1:1"` blocks listening).
     - Machine C's ephemeral key can **only** reverse-listen on its single assigned port `127.0.0.1:<port>` (`permitopen="127.0.0.1:1"` blocks all outbound/local forwards from B).
3. **End-to-End SSH Security**: Machine B **never** possesses Machine A's target key (`kaggle_target_c_ed25519`) and cannot decrypt or log into Machine C.
4. **Public-Key-Only Manual Exchange**: Public keys are generated locally on each machine; private keys never leave the machine where they were created.

See [SECURITY.md](SECURITY.md) for the full threat model and GCP firewall checklist.

---

## Quick Start (Careful Step-by-Step)

### Step 1 — Machine A (Local Server / Laptop): Generate Keys

```bash
git clone https://github.com/khangtruong-ui/kaggle-workaround-ssh.git
cd kaggle-workaround-ssh
bash machine_a.sh init
```

This creates two separate ed25519 keys in `~/.ssh/`:
- `~/.ssh/kaggle_relay_b_ed25519` — **Key [1]** (authenticates ONLY to Machine B's `sshrelay` user)
- `~/.ssh/kaggle_target_c_ed25519` — **Key [2]** (authenticates end-to-end to Machine C)

Keep the terminal open (or run `bash machine_a.sh show-keys` later) so you can copy-paste **Key [1]** and **Key [2]**.

---

### Step 2 — Machine B (Google Compute Engine VM): Create Hardened Relay Account

SSH into your GCE VM using your normal admin user, then run:

```bash
git clone https://github.com/khangtruong-ui/kaggle-workaround-ssh.git
cd kaggle-workaround-ssh
sudo bash machine_b.sh setup
```

When prompted:
- Paste **Key [1]** (`kaggle_relay_b_ed25519.pub`) from Machine A.
- Note down the **Host Key Fingerprints** printed at the end so you can verify Machine B on first connection.

> [!IMPORTANT]
> **Careful check on Machine B:**
> - Never add `sshrelay` to `sudo` or any privileged group.
> - If your `/etc/ssh/sshd_config` uses an `AllowUsers` whitelist globally, make sure `sshrelay` is listed in it (`machine_b.sh` will warn you if it detects `AllowUsers`).
> - In GCP VPC Firewall, keep **only TCP port 22** (or your custom SSH port) open—ideally restricted to your IP or trusted ranges if static, though SSH pubkey-only auth protects it on public IPs too.

---

### Step 3 — Machine C (Kaggle / Colab `.ipynb` Notebook): Split Copy-Paste Cells

Because Kaggle `.ipynb` cells do not accept interactive `stdin` prompts cleanly, pass Machine A's **Key [2]** directly via `--authorized-key`, and split installation, tunnel startup, and cell blocking into separate cells.

#### Cell 1 — Install once per Kaggle session
```python
!rm -rf kaggle-workaround-ssh
!git clone https://github.com/khangtruong-ui/kaggle-workaround-ssh.git
!bash kaggle-workaround-ssh/machine_c.sh --install-only
```

#### Cell 2 — Authorize Key [2] & start background reverse tunnel (safe to re-run)
```python
!bash kaggle-workaround-ssh/machine_c.sh \
    --b-host <YOUR_GCP_VM_IP> \
    --remote-port 2222 \
    --authorized-key "<PASTE_MACHINE_A_KEY_2_HERE>"
```

This cell **returns immediately** (never blocks waiting for input) and prints a ready-to-paste `add-agent` command for Machine B, for example:
```bash
sudo bash machine_b.sh add-agent --port 2222 --name kaggle --key "ssh-ed25519 AAAA..."
```
Copy-paste that command onto **Machine B (GCE)**. Machine C's background tunnel supervisor retries every 5 seconds and connects automatically as soon as Machine B authorizes it!

#### Adding another Machine A public key later (re-runnable without losing existing keys)
Run either of these anytime in a notebook cell:
```python
# Option A: Append a new public key immediately without restarting sshd or the tunnel
!bash kaggle-workaround-ssh/machine_c.sh --add-key "<PASTE_ANOTHER_PUBKEY_HERE>"

# Option B: Re-run Cell 2 with the new --authorized-key (preserves existing keys & Machine C's key)
!bash kaggle-workaround-ssh/machine_c.sh \
    --b-host <YOUR_GCP_VM_IP> \
    --remote-port 2222 \
    --authorized-key "<PASTE_ANOTHER_PUBKEY_HERE>"
```

#### Cell 3 — Keep the Kaggle session alive (Final Cell)
Run your other notebook cells if needed, then run `blocker.sh` in the final cell to hold the `.ipynb` open with ~0% CPU until you stop it from SSH:
```python
!bash kaggle-workaround-ssh/blocker.sh
```
*(Or append `--block` to Cell 2 if you want Cell 2 to block immediately.)*

---

### Unattended / Long Kaggle Queue Workflow (Pre-Generated Key + Agent Commands)

When Kaggle's GPU/TPU queue takes a long time and you want the notebook to auto-connect as soon as the session starts (without having to copy Machine C's public key later):

1. **On Machine B (GCE VM)** — generate a Machine C keypair, silently authorize its public key, and print the private key (never saved on Machine B):
   ```bash
   sudo bash machine_b.sh gen-agent-key --port 2222 --name kaggle-1
   # Or print only single-line base64 / raw PEM for scripts:
   sudo bash machine_b.sh gen-agent-key --port 2222 --name kaggle-1 --base64
   ```

2. **On Machine C (Kaggle `.ipynb` Cell 2)** — pass the pre-generated private key via `--private-key` (accepts single-line base64, raw PEM string, or file path; also supports `--private-key-file` or `KAGGLE_SSH_PRIVATE_KEY`) and add `--block` if the whole notebook is unattended:
   ```python
   !bash kaggle-workaround-ssh/machine_c.sh \
       --b-host <YOUR_GCP_VM_IP> \
       --remote-port 2222 \
       --authorized-key "<PASTE_MACHINE_A_KEY_2_HERE>" \
       --private-key "<PASTE_BASE64_OR_PEM_FROM_MACHINE_B>" \
       --block
   ```

3. **On Machine A (Human or AI Agent)** — wait for Machine C to come online, or run immediate non-interactive commands (clean stdout, exit code preserved, no banners):
   ```bash
   # Wait until Machine C is reachable (echoes MACHINE_C_READY ... and exits 0)
   bash machine_a.sh wait --b-host <YOUR_GCP_VM_IP> --b-port 22 --b-user sshrelay --c-port 2222 --c-user root --trust-new-c-host

   # Run an immediate command (agent-friendly)
   bash machine_a.sh exec --b-host <YOUR_GCP_VM_IP> --b-port 22 --b-user sshrelay --c-port 2222 --c-user root --trust-new-c-host -- "nvidia-smi"

   # Or wait for the queue and run a command immediately once connected
   bash machine_a.sh exec --b-host <YOUR_GCP_VM_IP> --b-port 22 --b-user sshrelay --c-port 2222 --c-user root --trust-new-c-host --wait -c "hostname && nvidia-smi"
   ```

---

### Step 4 — Machine A: Connect to Machine C via Machine B

Recommended (survives Wi-Fi drops, IP changes, and laptop sleep automatically):
```bash
bash machine_a.sh connect --b-host <YOUR_GCP_VM_IP> --c-port 2222 --tmux --reconnect --trust-new-c-host
```

Or plain SSH / save a permanent SSH alias (works with `ssh`, `scp`, `rsync`, and VS Code Remote-SSH):

```bash
bash machine_a.sh connect --b-host <YOUR_GCP_VM_IP> --c-port 2222 --trust-new-c-host

# Or save an alias:
bash machine_a.sh config --alias kaggle1 --b-host <YOUR_GCP_VM_IP> --c-port 2222
ssh kaggle1
```

#### Surviving Random Internet Drops (`--tmux --reconnect`)
> **Why `tmux + --reconnect` instead of `mosh`?**  
> Tools like `mosh` require direct **UDP** ports (`60000–61000`), which OpenSSH TCP forwarding (`-W` / `-R`) cannot tunnel and Kaggle blocks behind NAT. Instead, `--tmux --reconnect` gives you the same drop-proof workflow over the single-port SSH tunnel:
> - **Machine C** runs `tmux` (`machine_c.sh --install-only` installs `tmux` automatically) and keeps its reverse tunnel alive with `ServerAliveInterval=10` + 5s auto-retry.
> - **Machine A** detects dropped connections (`exit 255`) within ~30s and automatically reconnects right back into the exact same `tmux` session.
> - Press **`Ctrl+B` then `D`** to detach cleanly without stopping background jobs (exits `0` without reconnecting).

*(Note: `--trust-new-c-host` or `bash machine_a.sh reset-hostkey --c-port 2222` clears the previous Kaggle session's `[127.0.0.1]:2222` host key from `~/.ssh/kaggle_c_known_hosts` when you launch a new Kaggle notebook, while keeping Machine B's host key strictly verified in `~/.ssh/known_hosts`.)*

### Ending the Kaggle Session Cleanly from Your SSH Shell

Inside your SSH shell on Machine C, stop `blocker.sh` cleanly so the final `.ipynb` cell finishes with exit code `0` and releases the Kaggle session:

```bash
kaggle-ssh-blocker --stop
# or:
bash ~/kaggle-workaround-ssh/blocker.sh --stop
```

`machine_c.sh` installs `kaggle-ssh-blocker` into `/usr/bin/`, `/usr/local/bin/`, and `~/.local/bin/` (and adds `~/.local/bin` + `/usr/local/bin` to `~/.bashrc` and `~/.profile`).

---

## Managing Multiple Concurrent Kaggle Instances

Machine B reserves ports `2222` through `2231` by default (10 concurrent Kaggle/Colab instances; adjustable via `--port-start` / `--port-end` in `machine_b.sh setup`).

- **Kaggle #1**: `--remote-port 2222` on C -> `sudo bash machine_b.sh add-agent --port 2222 --name kaggle1 --key "..."` -> `--c-port 2222` on A.
- **Kaggle #2**: `--remote-port 2223` on C -> `sudo bash machine_b.sh add-agent --port 2223 --name kaggle2 --key "..."` -> `--c-port 2223` on A.

Revoke an old/expired Kaggle key on Machine B anytime:
```bash
sudo bash machine_b.sh remove-agent --port 2222
sudo bash machine_b.sh status
```

---

## CLI Reference

| Script | Key Commands / Flags |
|---|---|
| `machine_a.sh` | `init`, `show-keys`, `connect --b-host <IP> [--c-port 2222] [--tmux] [--reconnect] [--trust-new-c-host]`, `wait --b-host <IP> [--interval 5] [--timeout 0] [--trust-new-c-host]`, `exec --b-host <IP> [--wait] [--no-stdin] [--quiet] [-c "<CMD>" \| -- <CMD...>]`, `config --alias <name> --b-host <IP>`, `reset-hostkey` |
| `machine_b.sh` | `setup`, `add-client`, `add-agent --port <P> --key "<PUB>"`, `gen-agent-key --port <P> [--name <L>] [--base64 \| --raw]`, `remove-agent --port <P>`, `list-keys`, `status`, `uninstall [--purge-user]` |
| `machine_c.sh` | `--install-only`, `--b-host <IP> [--remote-port 2222] --authorized-key "<PUB>" [--private-key "<B64\|PEM\|PATH>"] [--private-key-file <PATH>] [--block]`, `--add-key "<PUB>"`, `--status`, `--stop` |
| `blocker.sh` | *(default: block cell)*, `--stop` / `--unblock`, `--status`, `--quiet` |

---

## Troubleshooting

- **`channel 0: open failed: administratively prohibited: open failed` on Machine A**:
  1. Re-pull and re-run `sudo bash machine_b.sh setup` on Machine B (ensures `DisableForwarding no` is set inside `Match User sshrelay` even if your GCE image sets `DisableForwarding yes` globally or in `/etc/ssh/sshd_config.d/*.conf`).
  2. Run `sudo bash machine_b.sh status` on Machine B and verify:
     - `disableforwarding no` and `allowtcpforwarding yes`
     - `permitopen` includes `127.0.0.1:<your --c-port>` (default `2222..2231`)
     - Machine A's Key [1] (`kaggle_relay_b_ed25519.pub`) is listed as `# role:machine-a` (not `# role:machine-c`). If you accidentally added Key [1] via `add-agent`, re-run `sudo bash machine_b.sh add-client --key "<KEY_1>"`.

---

## Testing

Run the local end-to-end & security test suite (spawns isolated localhost `sshd` instances for Machine B & Machine C and verifies tunneling, SCP, shell blocking, SSRF blocking, and `blocker.sh`):

```bash
bash test_e2e.sh
```

## License

MIT — see [LICENSE](LICENSE).
