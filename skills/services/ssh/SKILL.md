---
name: svc-ssh
description: SSH version CVEs and post-auth tricks — regreSSHion, user enum, agent hijack. Use when SSH is open. Triggers - port 22, OpenSSH banner, regreSSHion CVE-2024-6387, CVE-2018-15473, CVE-2025-26465/66.
---

# SSH — Version CVEs & Tricks

## CVE-2024-6387 (regreSSHion)
OpenSSH 8.5–9.7 on glibc-based Linux. Race condition → unauthenticated RCE.
Public PoCs exist but are slow/unreliable — confirm version, note as high-value finding.

## CVE-2025-26465 / CVE-2025-26466 (OpenSSH 9.8p1 — February 2025)
**CVE-2025-26465**: Pre-authentication async-signal safety issue in privilege separation child. Affects 9.5p1–9.8p1 (introduced 2024-07-15). Patch: upgrade to 9.8p1 or later.
**CVE-2025-26466**: Pre-authentication race in `ssh1`-compatibility code (unused by default but compiled in). Affects 9.5p1–9.8p1. Patch: upgrade or disable `Protocol 1`.
*Action*: `ssh -V` on target; if 9.5p1–9.8p1, flag both CVEs and recommend immediate upgrade. No reliable public RCE PoC yet, but exploitability research ongoing.

## CVE-2018-15473 (user enumeration)
OpenSSH <7.7. Timing-based username enumeration.
`ssh-audit TARGET` or Metasploit `auxiliary/scanner/ssh/ssh_enumusers`.
User list → password spray / AS-REP roast.

## SSH agent forwarding hijack
If another user has agent forwarding enabled:
`find /tmp -name "agent.*"` → `SSH_AUTH_SOCK=/tmp/agent.XXXX ssh other-target`

## Post-auth pivot intel
- `~/.ssh/config` — other hosts, jump hosts, proxy configs
- `~/.ssh/known_hosts` — every host this user connected to
- `~/.ssh/authorized_keys` — who else has access (persistence opportunity)

## Auth method check
`ssh -o PreferredAuthentications=none TARGET` reveals accepted methods.
If only `publickey` → password brute is impossible, don't waste time on hydra.
