<!-- gaara-module
id: hardening-linux
version: 2.0.0
requires: [finding-schema, severity-matrix, safe-operations]
scripts: [harden_check]
-->

# Linux Hardening and Drift Detection

> This module answers "is my server hardened?" with **evidence**, an **explainable score** and **drift since a baseline**. It changes nothing. Every suggested fix is a recommendation that requires approval.

---

## 1. What this module does

`scripts/harden_check.py` performs a **read-only** audit of a Linux host. It collects:

- effective SSH configuration (`sshd -T` when available; otherwise the file);
- local firewall (UFW, nftables, firewalld, iptables);
- kernel and network parameters in `/proc/sys`;
- permissions on sensitive files (`/etc/shadow`, SSH keys, sudoers, `/root`, `/etc/ssl/private`);
- accounts with UID 0;
- TLS protocols in Nginx/Apache;
- Docker containers published, privileged, on host networking and the socket;
- database/admin ports listening on all interfaces;
- update state (`reboot-required`, `unattended-upgrades`);
- optionally, permissions on `.env` and application configuration files.

It does **not**:

- run `sudo`, install packages, restart services or edit configuration;
- run a vulnerability scanner or query CVEs;
- replace a compliance audit, a pentest or a code review.

The result is a **JSON in the finding schema** (`finding-schema.md`) or a Markdown report.

---

## 2. How to run it

```bash
# Human-readable report
./scripts/harden_check.py --format md --output /tmp/posture.md

# Initial inventory (first run is a baseline, not an anomaly)
./scripts/harden_check.py --write-baseline /tmp/gaara-baseline.json

# Compare with the baseline
./scripts/harden_check.py --baseline /tmp/gaara-baseline.json --format md

# Specific application: checks .env/config permissions
./scripts/harden_check.py --app-root /var/www/app --format md

# Offline image/rootfs (does not run host commands)
./scripts/harden_check.py --root /mnt/image --format md
```

For reproducibility in a test:

```bash
./scripts/harden_check.py --now 2026-10-25T12:00:00Z --host legacy-srv
```

Exit codes: `0` no high/critical finding; `1` error or invalid baseline; `2` incorrect usage; `3` a high/critical finding exists.

### 2.1 Flags

| Flag | Effect |
|---|---|
| `--root DIR` | audits an alternative tree; owners are not evaluated and commands are disabled |
| `--app-root DIR` | includes permissions for `.env`, `wp-config.php`, `config.php`, etc. |
| `--ssh-config PATH` | uses another `sshd_config` (relative to the root) |
| `--baseline PATH` | compares the current state with a baseline and reports drift |
| `--write-baseline PATH` | writes the current inventory to a `0600` JSON file |
| `--no-commands` | does not run `sshd`, `ufw`, `nft`, `iptables`, `ss`, `docker` |
| `--redact on/off` | secret redaction; `off` requires `--redact-off-reason` |

`--root` disables host commands on purpose: mixing files from an image with the host's `docker ps` would produce a misleading report.

---

## 3. Score

The score is **relative to the controls assessed**, not an absolute security grade.

1. Each control has a weight.
2. `fail` loses the whole weight; `warn` loses half.
3. `pass` loses nothing; `unknown` and `na` do not enter the assessed weight.
4. `score = round(100 * (assessed_weight - loss) / assessed_weight)`.
5. If less than 40% of the total weight was assessed, the score is `null` (`insufficient`). This prevents "100/100" simply because the script could not read anything.

The report shows:

- **Score:** 0–100 or "not computed";
- **Coverage:** assessed weight / total weight;
- **Verdict:** `stable`, `attention` or `incident`, derived from the findings;
- **Prioritized fixes:** up to five direct actions; context checks appear separately and are not presented as fixes.

Reading bands (heuristic, not certification): 90–100 good; 70–89 reasonable; 40–69 weak; 0–39 critical. The verdict and the findings outweigh the number.

### 3.1 Weights and severities

| Control | Weight | Failure |
|---|---:|---|
| `ssh.permit_root_login` | 10 | high (root key/password) |
| `ssh.password_authentication` | 10 | high |
| `ssh.permit_empty_passwords` | 15 | critical |
| `ssh.max_auth_tries` | 5 | medium (5–6 is a low warning) |
| `ssh.pubkey_authentication` | 5 | medium |
| `ssh.x11_forwarding` | 2 | low warning |
| `firewall.enabled` | 12 | high |
| `kernel.aslr` | 8 | high (0) / medium (1) |
| `net.syncookies` | 4 | medium |
| `net.accept_redirects` | 5 | medium |
| `net.rp_filter` | 3 | low |
| `fs.protected_links` | 5 | medium |
| `kernel.info_leak` | 3 | low warning |
| `perm.shadow` | 15 | critical |
| `perm.passwd` / `perm.group` | 10 / 5 | critical / high |
| `perm.sudoers` | 6 | critical if writable; warning if the mode is loose |
| `perm.root_home` | 4 | medium |
| `perm.sshd_config` | 6 | critical if writable |
| `perm.ssh_host_keys` | 10 | critical |
| `perm.ssl_private` | 6 | high |
| `accounts.uid0` | 15 | critical |
| `secrets.app_files` | 8 | high (only with `--app-root`) |
| `tls.protocols` | 8 | high (TLS 1.0/1.1/SSL) |
| `docker.socket` | 8 | critical if others can write; high if others can read |
| `docker.published_high_risk` | 12 | high |
| `docker.published_app` | 4 | medium warning |
| `docker.privileged` | 8 | high |
| `docker.host_network` | 6 | high |
| `net.listening` | 10 | high |
| `updates.reboot` | 4 | medium warning |
| `updates.unattended` | 2 | low warning |

Non-applicable controls (for example, no SSH installed) are not invented nor penalized; they appear as `unknown`/`na` and in "Not observed".

---

## 4. What each block checks

### 4.1 SSH

- Uses `sshd -T` if the binary is available and accessible; that shows the **effective** configuration, including `Include` and distribution defaults.
- If that is not possible, reads `sshd_config` and `Include` recursively, with the **first value winning** (OpenSSH semantics). `Match` blocks are noted and not evaluated.
- Checks: root login, password, empty password, `MaxAuthTries`, public key and X11.
- With no `sshd` and no file, the block is `unknown`, not "secure".

Careful: `PermitRootLogin prohibit-password` is treated as a **warning**, not a failure; it still allows root by key. `PasswordAuthentication no` does not protect you if the real service is a different SSH or if another administration path exists.

### 4.2 Firewall

- Reads `ENABLED` in `/etc/ufw/ufw.conf` and, when possible, `ufw status`.
- Looks for rules in `nft`, `iptables` and `firewalld`.
- `ufw` configured as enabled but with no effective status is a **pass with medium confidence**, not proof of blocking.
- A cloud firewall/security group is **not visible**; the report always notes that.
- The script never runs `ufw enable`; the recommendation warns about the lockout risk and requires console access.

### 4.3 Kernel and network

- ASLR (`randomize_va_space`) 0 is high; 1 is a warning.
- SYN cookies, ICMP redirects, reverse path filter and hardlink/symlink protections.
- `kptr_restrict`/`dmesg_restrict` are low warnings for information exposure.
- sysctl changes are sensitive; the report shows the command and rollback, but nothing is applied.

### 4.4 Permissions

- `/etc/shadow`: any access by others, group write or unexpected owner/group is critical. Accepted group: `root` or `shadow`.
- `/etc/passwd`, `/etc/group`: group/other write is critical.
- `/etc/sudoers`: write is critical; a mode other than 0440/0400 is a warning. The group must be root on a real host.
- `/root`: group/other access is medium.
- `sshd_config`: group/other write is critical.
- `ssh_host_*_key` keys: read/write by others is critical; the group must be root.
- `/etc/ssl/private`: access by others is high.
- An extra UID 0 is critical; the recommendation is **investigate/escalate**, not automatically removing the account.
- With `--root`, owners and groups are not evaluated (the tree may have been mounted by another user). The report records that limitation.

### 4.5 TLS

- Reads `ssl_protocols` (Nginx) and `SSLProtocol` (Apache) in enabled configurations.
- Flags TLS 1.0/1.1/SSL as high.
- `all -SSLv3 -TLSv1 -TLSv1.1` is recognized as modern; `all` without disabling the old ones is a warning.
- It does not assess ciphers, curves, HSTS, certificate validity or chain. For that, use `openssl s_client`, `certbot certificates` and expiry monitoring. If TLS terminates at a proxy/CDN, the host may have no local configuration and the control is `na`.

### 4.6 Docker and ports

- `docker ps` identifies ports published on `0.0.0.0`/`[::]`.
- Database/admin ports (MySQL, PostgreSQL, Redis, Mongo, Elasticsearch, memcached, RabbitMQ, Docker API, RDP/VNC etc.) are high.
- Other published ports (for example 8080/8081/8501) are a **medium warning**: they may be the intended public access.
- `docker inspect` flags `Privileged=true` and `NetworkMode=host`.
- A Docker socket writable by others is critical; readable by others is high. Belonging to the `docker` group is already equivalent to root — review who is in the group.
- `ss -lntH` covers services outside Docker; `/proc/net/tcp{,6}` is the fallback. Ports already attributed to Docker are deduplicated.

### 4.7 Updates

- `reboot-required` is a medium warning; it restarts nothing.
- `unattended-upgrades` disabled is a low warning.
- The script **does not** query CVEs, download metadata or replace `apt list --upgradable`/`needrestart`. For a CVE emergency, use `emergency-cve.md`.

---

## 5. Baseline and drift

### 5.1 The first run is inventory

Without a baseline, the report shows the current state. There is no "anomaly" — only inventory. Writing is explicit:

```bash
./scripts/harden_check.py --write-baseline /tmp/gaara-baseline.json
```

The file is JSON, mode `0600`, and contains only control values (no secret, no `.env` content). The script refuses to write to a symlink and requires the directory to exist.

### 5.2 The second run detects change

```bash
./scripts/harden_check.py --baseline /tmp/gaara-baseline.json --format md
```

The JSON includes `summary.drift`:

```json
{
  "changed": 1,
  "regressions": 1,
  "improvements": 0,
  "score_before": 92,
  "score_after": 84,
  "score_delta": -8,
  "items": [
    {
      "key": "secrets.app_files",
      "before": "secrets without access by others",
      "after": ".env mode=0644",
      "direction": "regression"
    }
  ]
}
```

Directions: `regression` (pass → fail/warn), `improvement` (fail/warn → pass), `change` (value changed without crossing a band), `not_assessed` (control became unknown/removed).

The baseline should be versioned off the host or in a controlled location. A baseline from another host is accepted, but the report warns; do not treat drift between different hosts as an incident.

### 5.3 What drift does not detect

- A file content change that does not alter the control value (e.g. a firewall rule added outside what the parser reads).
- A new container without a published port.
- A new user without UID 0.
- A change to the application code.
- An ongoing attack.

Drift is **observable configuration regression**, not intrusion detection. Combine it with `log_triage.py` and `ir_triage.sh`.

---

## 6. Fixes: how to recommend

Every change recommendation must include:

1. **Evidence** of the control and the current value.
2. **Impact** in one sentence for a non-specialist.
3. **Copyable command**, when safe.
4. **Risk of the change** (e.g. lockout, legacy client, service without TLS).
5. **Rollback** (backup + reload).
6. **Explicit approval** in the same session.

Examples:

| Finding | Safe fix | Risk | Rollback |
|---|---|---|---|
| SSH root login | `PermitRootLogin no`, test `sshd -t`, reload | losing access if there is no other user/key | restore the backup and reload |
| UFW disabled | confirm the effective firewall, SSH port and recovery console; only then plan rules | lockout or service interruption | depends on the plan and the backup of the previous rules |
| ASLR 0 | `sysctl -w kernel.randomize_va_space=2` (runtime; does not persist after reboot) | low | `sysctl -w kernel.randomize_va_space=<previous-value>` |
| `/etc/shadow` 0644 | `chmod 0640` and `chown root:shadow` | low | restore the backup |
| container with a published DB | confirm need and reach; restrict the service bind/configuration in a planned way | the app stops being accessed | restore the previous configuration/compose file |
| TLS 1.0 | `ssl_protocols TLSv1.2 TLSv1.3` + reload | a legacy client loses access | backup + reload |
| extra UID 0 | lock the account and investigate before removing | may break automation | revert the lock |

Never apply all fixes at once. One change at a time, with evidence preserved and rollback tested.

The auditor must not suggest `ufw enable`/`default deny` or UFW blocks for port findings without confirming the effective firewall, SSH port, service need and recovery path. Those cases are **checks before fixing**, with no change command generated. `sysctl -w` commands emitted by the auditor change runtime values only; they do not edit persistent files. Persistence requires a separate plan, a preserved backup and a rollback that restores exactly the previous file. `unknown`/not-assessed values are pending checks, never fixes nor evidence that a control does not exist.

---

## 7. Declared limitations

- **Heuristic.** Score and weights are not a certification; they are prioritization.
- **Read-only.** It does not fix, install, restart or use sudo.
- **Partial coverage.** Without root permission, `ufw status`, `nft`, `iptables`, `ss` and Docker may remain `unknown`.
- **`--root`** does not evaluate owners/groups and disables commands; it is for an image/rootfs, not a replacement for auditing the live host.
- **External firewall** (security group, proxy, CDN) is not seen.
- **TLS** covers protocols in Nginx/Apache; it does not cover the certificate, ciphers, HSTS or termination at a proxy.
- **Docker** covers published ports, privilege and host networking; it does not scan the image or analyze dependency vulnerabilities.
- **Updates** cover local state, not CVEs or changelogs.
- **Application** is only looked at with `--app-root`, and only for permissions on common secret files; content is not read.
- **Drift** is observable configuration, not behavior or intrusion.

For CVEs, EOL and PHP code, use `emergency-cve.md`, `legacy-stacks.md` and `php_audit.py`.
