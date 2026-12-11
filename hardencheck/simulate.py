"""Practice machines: a folder holding a hardened /etc that passes every check, then mistakes put in at random (each
with the checks it should fail) and harmless twists that must not cause a fail (a risky line that is commented out,
overridden later, or overruled because sshd takes the first value)."""
import os
import random

KEYS = ("ed25519", "ecdsa", "rsa")


def w(root, rel, text, mode=0o644):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)
    os.chmod(p, mode)


def add(root, rel, text):
    with open(os.path.join(root, rel), "a") as fh:
        fh.write(text)


def prepend(root, rel, text):
    p = os.path.join(root, rel)
    with open(p) as fh:
        old = fh.read()
    with open(p, "w") as fh:
        fh.write(text + old)


def drop(root, rel, needle):
    p = os.path.join(root, rel)
    with open(p) as fh:
        lines = fh.read().splitlines()
    with open(p, "w") as fh:
        fh.write("\n".join(l for l in lines if needle.lower() not in l.lower()) + "\n")


def after_good(root, key, line):
    """Put a risky line right after the line that sets the same key, so sshd keeps the earlier, safe value."""
    for rel in ["etc/ssh/sshd_config.d/10-local.conf", "etc/ssh/sshd_config"]:
        p = os.path.join(root, rel)
        with open(p) as fh:
            lines = fh.read().splitlines()
        for i, l in enumerate(lines):
            if l.strip().lower().startswith(key.lower()):
                lines.insert(i + 1, line)
                with open(p, "w") as fh:
                    fh.write("\n".join(lines) + "\n")
                return


SSH_GOOD = ["PermitRootLogin no", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM yes",
            "PermitEmptyPasswords no", "MaxAuthTries 4", "LoginGraceTime 60", "ClientAliveInterval 300",
            "ClientAliveCountMax 3", "X11Forwarding no", "HostbasedAuthentication no", "IgnoreRhosts yes",
            "PermitUserEnvironment no", "AllowTcpForwarding no", "LogLevel VERBOSE",
            "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
            "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
            "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org"]
SYSCTL_GOOD = {"kernel.randomize_va_space": "2", "kernel.yama.ptrace_scope": "1", "kernel.kptr_restrict": "2",
               "kernel.dmesg_restrict": "1", "fs.suid_dumpable": "0", "fs.protected_symlinks": "1", "fs.protected_hardlinks": "1",
               "net.ipv4.ip_forward": "0", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.send_redirects": "0",
               "net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.all.rp_filter": "1", "net.ipv4.tcp_syncookies": "1",
               "net.ipv4.conf.all.log_martians": "1"}


def build(root, rng):
    ssh = SSH_GOOD[:]
    rng.shuffle(ssh)
    cut = rng.randint(0, len(ssh))
    styled = [rng.choice([l, l.lower(), l.replace(" ", " = ", 1), l.replace(" ", "\t", 1)]) for l in ssh]
    w(root, "etc/ssh/sshd_config", "# hardened\nInclude /etc/ssh/sshd_config.d/*.conf\n" + "\n".join(styled[cut:]) + "\nSubsystem sftp internal-sftp\n", 0o600)
    w(root, "etc/ssh/sshd_config.d/10-local.conf", "\n".join(styled[:cut]) + "\n", 0o600)
    for k in KEYS:
        w(root, f"etc/ssh/ssh_host_{k}_key", "not a real key\n", 0o600)
    items = list(SYSCTL_GOOD.items())
    rng.shuffle(items)
    half = rng.randint(0, len(items))
    w(root, "usr/lib/sysctl.d/50-default.conf", "".join(f"{k} = {v}\n" for k, v in items[:half]))
    w(root, "etc/sysctl.d/60-hardening.conf", "".join(rng.choice([f"{k} = {v}\n", f"{k}={v}\n", f"{k.replace('.', '/')} = {v}\n"]) for k, v in items[half:]))
    w(root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n")
    w(root, "etc/shadow", "root:!:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nalice:$y$j9T$fake$fakehash:19000:0:365:7:::\n", 0o640)
    w(root, "etc/gshadow", "root:*::\n", 0o640)
    w(root, "etc/login.defs", "PASS_MAX_DAYS\t365\nPASS_MIN_DAYS\t1\nUMASK\t\t027\n")
    w(root, "etc/pam.d/common-auth", "auth required pam_faillock.so preauth deny=5\nauth [success=1 default=ignore] pam_unix.so try_first_pass\n"
      "auth [default=die] pam_faillock.so authfail\n")
    w(root, "etc/sudoers", "Defaults env_reset\nDefaults use_pty\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440)
    w(root, "etc/sudoers.d/README", "# files in this folder are read by sudo\n", 0o440)
    w(root, "etc/crontab", "17 * * * * root run-parts /etc/cron.hourly\n", 0o600)
    w(root, "etc/systemd/system/multi-user.target.wants/ssh.service", "[Service]\n")
    w(root, "etc/systemd/system/multi-user.target.wants/ufw.service", "[Service]\n")
    w(root, "etc/ufw/ufw.conf", "# set to yes to start on boot\nENABLED=yes\nLOGLEVEL=low\n")
    w(root, "etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    w(root, "etc/audit/auditd.conf", "log_file = /var/log/audit/audit.log\n")
    w(root, "etc/audit/rules.d/hardening.rules", "-w /etc/passwd -p wa -k identity\n-w /etc/sudoers -p wa -k scope\n")
    w(root, "etc/rsyslog.conf", "module(load=\"imuxsock\")\n")
    w(root, "etc/security/limits.conf", "# limits\n*               hard    core            0\n")
    w(root, "etc/fstab", "UUID=abc / ext4 defaults 0 1\ntmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n")


def ssh_first(root, line):
    """Put a line where sshd reads it first (start of the first included file)."""
    prepend(root, "etc/ssh/sshd_config.d/10-local.conf", line + "\n")


MISTAKES = {
    "root-login": (lambda r, g: ssh_first(r, "PermitRootLogin yes"), {"ssh-root-login", "ssh-root-keys-only"}),
    "root-keys": (lambda r, g: ssh_first(r, "PermitRootLogin prohibit-password"), {"ssh-root-keys-only"}),
    "passwords": (lambda r, g: ssh_first(r, "PasswordAuthentication yes"), {"ssh-passwords"}),
    "password-default": (lambda r, g: [drop(r, f, "passwordauthentication")
                                       for f in ["etc/ssh/sshd_config", "etc/ssh/sshd_config.d/10-local.conf"]], {"ssh-passwords"}),
    "empty-pw-ssh": (lambda r, g: ssh_first(r, "PermitEmptyPasswords yes"), {"ssh-empty-passwords"}),
    "auth-tries": (lambda r, g: ssh_first(r, "MaxAuthTries 10"), {"ssh-max-auth-tries"}),
    "grace": (lambda r, g: ssh_first(r, "LoginGraceTime 2m"), {"ssh-login-grace"}),
    "idle": (lambda r, g: ssh_first(r, "ClientAliveInterval 0"), {"ssh-idle-timeout"}),
    "x11": (lambda r, g: ssh_first(r, "X11Forwarding yes"), {"ssh-x11"}),
    "hostbased": (lambda r, g: ssh_first(r, "HostbasedAuthentication yes"), {"ssh-hostbased"}),
    "user-env": (lambda r, g: ssh_first(r, "PermitUserEnvironment yes"), {"ssh-user-env"}),
    "tunnels": (lambda r, g: ssh_first(r, "AllowTcpForwarding yes"), {"ssh-tunnels"}),
    "quiet-log": (lambda r, g: ssh_first(r, "LogLevel QUIET"), {"ssh-log-level"}),
    "cbc": (lambda r, g: ssh_first(r, "Ciphers aes256-ctr,aes128-cbc"), {"ssh-crypto"}),
    "match-root": (lambda r, g: add(r, "etc/ssh/sshd_config", "Match Address 10.0.0.0/8\n    PermitRootLogin yes\n"), {"ssh-match-blocks"}),
    "aslr": (lambda r, g: w(r, "etc/sysctl.d/99-local.conf", "kernel.randomize_va_space = 0\n"), {"kernel-aslr"}),
    "ptrace": (lambda r, g: add(r, "etc/sysctl.d/60-hardening.conf", "kernel.yama.ptrace_scope = 0\n"), {"kernel-ptrace"}),
    "forward": (lambda r, g: w(r, "etc/sysctl.conf", "net.ipv4.ip_forward=1\n"), {"net-forward"}),
    "redirects": (lambda r, g: w(r, "etc/sysctl.d/99-z.conf", "net/ipv4/conf/all/accept_redirects = 1\n"), {"net-redirects"}),
    "suid-dump": (lambda r, g: w(r, "etc/sysctl.d/90-apport.conf", "fs.suid_dumpable = 2\n"), {"kernel-suid-dump"}),
    "empty-pw": (lambda r, g: add(r, "etc/shadow", "guest::19000:0:99999:7:::\n"), {"acct-empty-password"}),
    "uid0": (lambda r, g: add(r, "etc/passwd", "toor:x:0:0::/root:/bin/bash\n"), {"acct-uid0"}),
    "max-days": (lambda r, g: w(r, "etc/login.defs", "PASS_MAX_DAYS\t99999\nUMASK\t\t027\n"), {"acct-pass-max-days"}),
    "umask": (lambda r, g: w(r, "etc/login.defs", "PASS_MAX_DAYS\t365\nUMASK\t\t022\n"), {"acct-umask"}),
    "nullok": (lambda r, g: add(r, "etc/pam.d/common-auth", "auth sufficient pam_unix.so nullok\n"), {"pam-nullok"}),
    "no-lockout": (lambda r, g: drop(r, "etc/pam.d/common-auth", "pam_faillock"), {"pam-lockout"}),
    "nopasswd": (lambda r, g: w(r, "etc/sudoers.d/90-cloud-init", "ubuntu ALL=(ALL) NOPASSWD:ALL\n", 0o440), {"sudo-nopasswd"}),
    "no-pty": (lambda r, g: drop(r, "etc/sudoers", "use_pty"), {"sudo-use-pty"}),
    "shadow-perm": (lambda r, g: os.chmod(os.path.join(r, "etc/shadow"), 0o644), {"perm-shadow"}),
    "passwd-perm": (lambda r, g: os.chmod(os.path.join(r, "etc/passwd"), 0o666), {"perm-passwd"}),
    "sshd-perm": (lambda r, g: os.chmod(os.path.join(r, "etc/ssh/sshd_config"), 0o666), {"perm-sshd-config"}),
    "cron-perm": (lambda r, g: os.chmod(os.path.join(r, "etc/crontab"), 0o644), {"perm-crontab"}),
    "hostkey-perm": (lambda r, g: os.chmod(os.path.join(r, "etc/ssh/ssh_host_rsa_key"), 0o644), {"perm-host-keys"}),
    "telnet": (lambda r, g: w(r, "etc/systemd/system/sockets.target.wants/telnet.socket", "[Socket]\n"), {"svc-legacy"}),
    "xinetd": (lambda r, g: w(r, "etc/xinetd.d/tftp", "service tftp\n{\n  disable = no\n}\n"), {"svc-legacy"}),
    "ftp-anon": (lambda r, g: w(r, "etc/vsftpd.conf", "listen=YES\nanonymous_enable=YES\n"), {"svc-ftp-anon"}),
    "no-firewall": (lambda r, g: w(r, "etc/ufw/ufw.conf", "ENABLED=no\n"), {"fw-present"}),
    "no-updates": (lambda r, g: os.remove(os.path.join(r, "etc/apt/apt.conf.d/20auto-upgrades")), {"updates-auto"}),
    "no-audit-rules": (lambda r, g: os.remove(os.path.join(r, "etc/audit/rules.d/hardening.rules")), {"log-auditd"}),
    "no-core-limit": (lambda r, g: w(r, "etc/security/limits.conf", "#*  hard  core  0\n"), {"core-dumps"}),
    "tmp-exec": (lambda r, g: w(r, "etc/fstab", "tmpfs /tmp tmpfs defaults,nodev,nosuid 0 0\n"), {"mount-tmp"}),
}

HARMLESS = {
    "late-risky-ssh": lambda r, g: (after_good(r, "PermitRootLogin", "PermitRootLogin yes"),
                                    after_good(r, "PasswordAuthentication", "PasswordAuthentication yes")),  # first value wins
    "commented-ssh": lambda r, g: ssh_first(r, "#PermitRootLogin yes\n# PasswordAuthentication yes"),
    "match-x11": lambda r, g: add(r, "etc/ssh/sshd_config", "Match User designer\n    X11Forwarding yes\n"),
    "sysctl-overridden": lambda r, g: w(r, "etc/sysctl.d/10-early.conf", "kernel.randomize_va_space = 0\nnet.ipv4.ip_forward = 1\n"),
    "vendor-replaced": lambda r, g: (w(r, "usr/lib/sysctl.d/99-vendor.conf", "kernel.kptr_restrict = 0\n"),
                                     w(r, "etc/sysctl.d/99-vendor.conf", "kernel.kptr_restrict = 2\n")),
    "commented-sudo": lambda r, g: w(r, "etc/sudoers.d/old", "# bob ALL=(ALL) NOPASSWD: ALL\n", 0o440),
    "locked-account": lambda r, g: add(r, "etc/shadow", "backup:!*:19000:0:99999:7:::\n"),
    "nullok-comment": lambda r, g: add(r, "etc/pam.d/common-auth", "# do not add nullok to pam_unix.so\n"),
    "xinetd-off": lambda r, g: w(r, "etc/xinetd.d/telnet", "service telnet\n{\n  disable = yes\n}\n"),
    "inetd-commented": lambda r, g: w(r, "etc/inetd.conf", "#telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n"),
    "ufw-comment": lambda r, g: prepend(r, "etc/ufw/ufw.conf", "# ENABLED=no would switch it off\n"),
    "uid0-comment": lambda r, g: add(r, "etc/passwd", "#toor:x:0:0::/root:/bin/bash\n"),
}
