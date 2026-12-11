<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Harden-Check: 48 settings, each tied to the attack it stops" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Harden-Check/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Harden-Check/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Harden-Check

Harden-Check checks a Linux machine's security settings and says, in plain words, which ones leave a door open and how to close it. It runs 48 checks across SSH, kernel settings, accounts and sign-in, file permissions, services, the firewall, updates and logging, and maps every failed check to the MITRE ATT&CK technique it makes easier. The checks are inspired by the CIS Benchmarks for Linux; this is not an official CIS assessment. Python 3.10+ with no other packages.

It is the **host settings** layer of a defence-in-depth set: each tool covers one layer on its own and writes the same alert format (`defence-alert/1`), so a hub can join them.

## How it works

- **SSH settings are worked out the way sshd does it.** Keywords are not case-sensitive, the *first* value given wins (not the last), `Include` pulls in files where it stands, `Match` blocks only apply to some connections, times like `1m30s` are converted, cipher lists can add (`+`), remove (`-`) or put first (`^`), and anything not set falls back to OpenSSH's built-in default. Each answer says which file and line it came from.
- **Kernel settings are worked out the way `sysctl --system` does it**: files in `/usr/lib/sysctl.d`, `/run/sysctl.d` and `/etc/sysctl.d` in name order (a file in `/etc` replaces one of the same name), then `/etc/sysctl.conf`, later values winning. On a live machine it reads `/proc/sys` instead, because that is what is really in force.
- **It reads files only**, under any root folder, so a copy of another machine's `/etc` can be checked too.

| Area | Checks (examples) |
|---|---|
| SSH (14) | root sign-in, passwords, empty passwords, guess limit, idle timeout, X11, tunnels, weak ciphers/MACs/key exchange, risky `Match` blocks |
| Kernel (15) | ASLR, ptrace, kernel pointers, setuid dumps, symlink and hardlink protection, routing, redirects, source routing, spoofing filter, SYN cookies, core dumps |
| Accounts (8) | empty passwords, extra user id 0, password expiry, umask, PAM `nullok`, lockout after wrong passwords, passwordless sudo, sudo `use_pty` |
| Files (7) | `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `sshd_config`, `/etc/crontab` and SSH host keys, `/tmp` mount options |
| Services, firewall, updates, logging (5, or 6 with an FTP server) | telnet, rsh, tftp, FTP and other old services, anonymous FTP, a host firewall, automatic security updates, auditd, logs kept across restarts |

## Try it

```bash
sudo python -m hardencheck                       # this machine
sudo python -m hardencheck --format html > report.html
sudo python -m hardencheck --format alerts       # one defence-alert/1 JSON line per failed check
python -m hardencheck /mnt/copy-of-server --no-live
python -m hardencheck simulate practice --mistakes 3 && python -m hardencheck practice --no-live
python -m hardencheck evaluate heldout
sudo python -m hardencheck evaluate-sshd heldout   # needs the openssh-server package
python -m hardencheck hard
python -m unittest discover -s tests
```

## Results

**The SSH reader agrees with OpenSSH itself.** `evaluate_sshd.py` writes random but valid `sshd_config` files (mixed case, `=` or spaces or tabs, repeated keywords, comments, `Include` files, `Match` blocks, times, cipher list edits) and compares the 19 settings it checks with what `sshd -T` (OpenSSH 9.6 on Ubuntu 24.04) prints for the same file.

| Random configs | Settings that match `sshd -T` |
|---|---|
| Dev, 200 | 3,800 of 3,800 (after fixing `QUIET`, which sshd calls `SILENT`) |
| Held-out, 1,000 | **19,000 of 19,000** |

**Practice machines.** `simulate.py` builds a hardened `/etc` that passes every check, plants 0 to 4 of 41 mistakes (each with the checks it should fail), and adds 1 to 5 of 12 harmless twists that must not fail: a risky SSH line after the safe one (sshd keeps the first), a commented-out risky line, a kernel setting overridden by a later file, a vendor file replaced by one in `/etc`, a commented sudo rule, a locked account, an xinetd service marked `disable = yes`.

| Held-out, 500 machines | Result |
|---|---|
| Planted mistakes found | **1,047 of 1,050** |
| Machines with a wrong fail | **0 of 500** |

The 3 misses were the 3 machines where two planted mistakes rewrote the same file (`/etc/login.defs`) and the second undid the first, a fault in the simulator, not the checks.

**A real machine.** On this project's Ubuntu 24.04 cloud computer, after installing Ubuntu's own `openssh-server` package, 24 of 48 checks passed and 23 failed (0 high, 8 medium, 15 low; [report](reports/ubuntu-24.04-cloud-machine.md)). Stock Ubuntu allows password sign-in over SSH, X11 forwarding and tunnels, has `nullok` in PAM and no lockout after wrong passwords, never expires passwords, and has no firewall or automatic updates switched on in this image. The sandbox's own passwordless sudo rule was found too.

600 practice machines with randomly damaged config files ran with 0 errors after fixing 10 crashes on garbled numbers and paths.

## Honest limits

`python -m hardencheck hard`:

| Case | Weakness? | Harden-Check said | Right? |
|---|---|---|---|
| Match block turns tunnels back on for everyone in 0.0.0.0/0 | yes | pass | no |
| sshd started with -o PasswordAuthentication=yes in a systemd override | yes | pass | no |
| nullok hidden in a PAM file pulled in with @include | yes | pass | no |
| sudo without a password, but only for /bin/bash | yes | pass | no |
| Firewall run by the cloud provider, none on the machine (harmless) | no | fail | no |
| sudo without a password for one restart command (harmless) | no | pass | yes |
| Risky SSH line after the safe one (sshd keeps the first; harmless) | no | pass | yes |

- It reads settings; it does not test them. A setting can be right on disk and overruled elsewhere (command-line options, systemd overrides, a reload that never happened).
- PAM `@include` lines are not followed, and only `common-auth`, `system-auth` and `password-auth` are read.
- Kernel defaults differ between distributions and kernel builds. Checking a copy of `/etc` uses the upstream kernel defaults for anything not set; checking `/` uses the live values.
- Passwordless sudo is only flagged for `ALL`. A rule for one command that gives a shell (such as `/bin/bash` or `vim`) is just as bad and is missed.
- A firewall run outside the machine (a cloud security group, the router) counts as no firewall.

**A pass means the setting is what the check looks for, not that the machine is safe.**

## Safety

Harden-Check only reads files and `/proc/sys`. It never changes a setting; each failed check says what to change, for you to decide. It never prints password hashes from `/etc/shadow`, only the names of accounts with an empty password field.
