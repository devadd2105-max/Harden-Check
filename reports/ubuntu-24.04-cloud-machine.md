# Harden-Check report

**51%** of checks passed (24 pass, 23 fail).

| Result | Severity | Area | Check | Now | ATT&CK |
|---|---|---|---|---|---|
| fail | medium | Accounts | Sign-in modules do not accept empty passwords | pam_unix.so has nullok | T1078.003 |
| fail | medium | Accounts | Accounts lock after repeated wrong passwords | no pam_faillock or pam_tally2 line | T1110.001 |
| fail | medium | Accounts | Nobody can act as root without typing a password | claude ALL=(ALL) NOPASSWD: ALL | T1548.003 |
| fail | medium | Firewall | A host firewall is set up and switched on | no enabled ufw, nftables, iptables or firewalld configuration found | T1133 |
| fail | medium | Kernel | Symlink tricks in shared folders are blocked | fs.protected_symlinks = 0 (live value in /proc/sys) | T1068 |
| fail | medium | SSH | Password sign-in is off (keys only) | passwordauthentication yes (built-in default); kbdinteractiveauthentication no (/etc/ssh/sshd_config:71); usepam yes (/etc/ssh/sshd_config:94) | T1110 |
| fail | medium | SSH | No weak ciphers, MACs or key exchange | weak: umac-64-etm@openssh.com, umac-64@openssh.com | T1557 |
| fail | medium | Updates | Security updates install automatically | no unattended-upgrades or dnf-automatic setting found | T1190 |
| fail | low | Accounts | Passwords expire within a year | PASS_MAX_DAYS 99999 (/etc/login.defs) | T1078 |
| fail | low | Accounts | New files are not readable by everyone (umask 027) | UMASK 022 (/etc/login.defs) | T1005 |
| fail | low | Kernel | Kernel addresses are hidden from users | kernel.kptr_restrict = 0 (live value in /proc/sys) | T1068 |
| fail | low | Kernel | ICMP redirects are ignored | net.ipv4.conf.all.accept_redirects = 1 (live value in /proc/sys) | T1557 |
| fail | low | Kernel | The machine sends no ICMP redirects | net.ipv4.conf.all.send_redirects = 1 (live value in /proc/sys) | T1557 |
| fail | low | Kernel | Packets with spoofed source addresses are dropped | net.ipv4.conf.all.rp_filter = 0 (live value in /proc/sys) | T1557 |
| fail | low | Kernel | Impossible packets are logged | net.ipv4.conf.all.log_martians = 0 (live value in /proc/sys) | T1562.006 |
| fail | low | Kernel | Programs cannot leave memory dumps on disk | no `* hard core 0` limit and coredump storage not set to none | T1003 |
| fail | low | Logging | The audit system records security events | auditd not installed | T1562.012 |
| fail | low | SSH | Root sign-in is not allowed even with a key | permitrootlogin without-password (built-in default) | T1021.004 |
| fail | low | SSH | At most 4 password guesses per connection | maxauthtries 6 (built-in default) | T1110.001 |
| fail | low | SSH | Unfinished sign-ins time out within 60 seconds | logingracetime 120 (built-in default) | T1110 |
| fail | low | SSH | Idle sessions are closed | clientaliveinterval 0 (built-in default) | T1563.001 |
| fail | low | SSH | X11 forwarding is off | x11forwarding yes (/etc/ssh/sshd_config:99) | T1021.004 |
| fail | low | SSH | TCP forwarding (tunnels) is off | allowtcpforwarding yes (built-in default) | T1572 |
| pass | high | Accounts | No account has an empty password | every account has a password hash or is locked | T1078.003 |
| pass | high | Accounts | Only root has user id 0 | only root | T1136.001 |
| pass | high | Files | Password hashes are not readable by everyone | /etc/shadow is -rw-r----- | T1003.008 |
| pass | high | Files | Group password file is not readable by everyone | /etc/gshadow is -rw-r----- | T1003.008 |
| pass | high | Files | Account list cannot be changed by others | /etc/passwd is -rw-r--r-- | T1136.001 |
| pass | high | Files | SSH server settings cannot be changed by others | /etc/ssh/sshd_config is -rw-r--r-- | T1556 |
| pass | high | Files | SSH host private keys are readable by root only | 3 keys, all private | T1552.004 |
| pass | high | Kernel | Memory layout is randomised (ASLR) | kernel.randomize_va_space = 2 (live value in /proc/sys) | T1203 |
| pass | high | SSH | Root cannot sign in over SSH | permitrootlogin without-password (built-in default) | T1021.004 |
| pass | high | SSH | Accounts with no password cannot sign in | permitemptypasswords no (built-in default) | T1078.003 |
| pass | medium | Kernel | Programs cannot read other programs' memory with ptrace | kernel.yama.ptrace_scope = 1 (/etc/sysctl.d/10-ptrace.conf:22) | T1055.008 |
| pass | medium | Kernel | Setuid programs do not write memory dumps | fs.suid_dumpable = 0 (live value in /proc/sys) | T1003 |
| pass | medium | Kernel | Hardlink tricks in shared folders are blocked | fs.protected_hardlinks = 1 (live value in /proc/sys) | T1068 |
| pass | medium | Kernel | The machine does not route traffic for others | net.ipv4.ip_forward = 0 (live value in /proc/sys) | T1090 |
| pass | medium | Kernel | Source-routed packets are dropped | net.ipv4.conf.all.accept_source_route = 0 (live value in /proc/sys) | T1090 |
| pass | medium | SSH | Host-based and .rhosts trust are off | hostbasedauthentication no (built-in default); ignorerhosts yes (built-in default) | T1078 |
| pass | medium | SSH | Users cannot pass settings that change how the server runs their session | permituserenvironment no (built-in default) | T1574 |
| pass | medium | SSH | No Match block turns a risky setting back on | none | T1021.004 |
| pass | medium | Services | No old plain-text or rarely needed network services are switched on | none of telnet, rsh, tftp, vsftpd, xinetd, NIS, rpcbind, avahi, cups, snmpd | T1021 |
| pass | low | Accounts | sudo runs commands in their own terminal (use_pty) | Defaults use_pty | T1548.003 |
| unknown | low | Files | /tmp does not allow programs or device files | /tmp is not a separate mount in /etc/fstab | T1105 |
| pass | low | Kernel | Kernel log is readable by admins only | kernel.dmesg_restrict = 1 (live value in /proc/sys) | T1082 |
| pass | low | Kernel | SYN-flood protection is on | net.ipv4.tcp_syncookies = 1 (live value in /proc/sys) | T1499.002 |
| pass | low | Logging | Logs survive a restart | rsyslog or a persistent journal | T1070.002 |
| pass | low | SSH | Sign-ins are logged | loglevel INFO (built-in default) | T1562.006 |
