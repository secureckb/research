# redteam — authorized recon tooling

Lightweight, **read-only** security reconnaissance for hosts you own or are
explicitly authorized to test. This is an *initial* triage tool: it enumerates
what's running and flags obvious misconfigurations. It does not exploit
anything, modify the system, or run denial-of-service traffic.

## What `pentest.py` does

1. **Host information** — OS, kernel, hostname/IP, privilege level.
2. **Running processes & applications** — full process list (top consumers
   highlighted), with sensitive services (telnet, FTP, VNC, exposed
   databases, etc.) flagged automatically.
3. **Listening network services** — local open ports via `ss`/`netstat`, with a
   pure-Python `/proc/net` fallback when neither tool is installed. Risky ports
   and services bound to all interfaces are flagged.
4. **Simple vulnerability checks** (Linux) — world-writable sensitive files,
   weak `sshd_config` (root login, password auth, empty passwords, protocol 1),
   empty-password accounts, passwordless `sudo`, unusual SUID binaries, pending
   security updates, and the running kernel version for CVE cross-reference.
5. **Optional remote scan** — a light, threaded TCP connect scan of an
   authorized remote target with basic banner grabbing.

Standard library only — no `pip install` required (Python 3.8+).

## Authorization

The script will not run until you affirm authorization, either interactively
or with `--i-am-authorized` for automation. **Scanning systems you don't own
or lack written permission to test may be illegal.**

## Usage

```bash
# Local host: processes, listeners, simple vuln checks
sudo python3 redteam/pentest.py

# Non-interactive (automation/CI)
python3 redteam/pentest.py --i-am-authorized

# Light TCP connect scan of an authorized remote target
python3 redteam/pentest.py --remote 10.0.0.5 --ports 1-1024 --i-am-authorized

# Write a machine-readable JSON report
python3 redteam/pentest.py --i-am-authorized --json report.json
```

Run `python3 redteam/pentest.py --help` for all options.

## Exit codes

- `0` — completed, no high/critical findings
- `1` — completed, at least one high or critical finding (useful to gate CI)
- `2` — authorization not confirmed

## Scope & limitations

This is deliberately a *first pass*. It favors breadth and safety over depth:
findings are starting points for manual review, not a complete assessment.
Absence of findings is not proof of security. Local config checks are
Linux-focused; process and port enumeration also work on Windows.
