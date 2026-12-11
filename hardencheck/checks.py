"""The checks. Each one reads files under a root folder (so a copy of /etc can be checked on another machine) and
returns a Result. Inspired by the CIS Benchmarks for Linux; not an official CIS assessment."""
import glob
import os
import re
import stat
from dataclasses import dataclass

from . import sshconf, sysctl


@dataclass
class Result:
    id: str
    area: str
    title: str
    status: str          # pass | fail | unknown | n/a
    severity: str        # high | medium | low (how bad a fail is)
    evidence: str
    fix: str
    technique: str = ""  # the MITRE ATT&CK technique a fail leaves easier


def read(root, rel):
    try:
        with open(os.path.join(root, rel), errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def mode(root, rel):
    try:
        return os.stat(os.path.join(root, rel)).st_mode
    except OSError:
        return None


def num(v, base=10, bad=10**9):
    try:
        return int(v, base)
    except (TypeError, ValueError):
        return bad


def ok(cond):
    return "pass" if cond else "fail"


# ---------------- SSH ----------------

def ssh_checks(root):
    if read(root, "etc/ssh/sshd_config") is None:
        return [Result("ssh-present", "SSH", "SSH server settings", "n/a", "low", "No /etc/ssh/sshd_config, so no SSH server to check.", "")]
    s, src, matches, problems = sshconf.parse(root)

    def at(k):
        return f"{k} {s[k]} ({src[k]})"

    weak_c = [c for c in s["ciphers"].split(",") if re.search(r"cbc|arcfour|3des|blowfish|cast128", c)]
    weak_m = [m for m in s["macs"].split(",") if re.search(r"md5|ripemd|umac-64|hmac-sha1-96", m)]
    weak_k = [k for k in s["kexalgorithms"].split(",") if re.search(r"group1-sha1|group14-sha1|group-exchange-sha1|gss-.*sha1", k)]
    out = [
        Result("ssh-root-login", "SSH", "Root cannot sign in over SSH",
               "fail" if s["permitrootlogin"] == "yes" else "pass", "high", at("permitrootlogin"),
               "Set `PermitRootLogin no` and sign in as yourself, then use sudo.", "T1021.004"),
        Result("ssh-root-keys-only", "SSH", "Root sign-in is not allowed even with a key",
               ok(s["permitrootlogin"] in ("no", "forced-commands-only")), "low", at("permitrootlogin"),
               "Set `PermitRootLogin no`.", "T1021.004"),
        Result("ssh-passwords", "SSH", "Password sign-in is off (keys only)",
               ok(s["passwordauthentication"] == "no" and not (s["kbdinteractiveauthentication"] == "yes" and s["usepam"] == "yes")),
               "medium", f"{at('passwordauthentication')}; {at('kbdinteractiveauthentication')}; {at('usepam')}",
               "Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` once everyone has a key.", "T1110"),
        Result("ssh-empty-passwords", "SSH", "Accounts with no password cannot sign in", ok(s["permitemptypasswords"] == "no"),
               "high", at("permitemptypasswords"), "Set `PermitEmptyPasswords no`.", "T1078.003"),
        Result("ssh-max-auth-tries", "SSH", "At most 4 password guesses per connection", ok(num(s["maxauthtries"]) <= 4),
               "low", at("maxauthtries"), "Set `MaxAuthTries 4`.", "T1110.001"),
        Result("ssh-login-grace", "SSH", "Unfinished sign-ins time out within 60 seconds",
               ok(0 < num(s["logingracetime"]) <= 60), "low", at("logingracetime"),
               "Set `LoginGraceTime 60`.", "T1110"),
        Result("ssh-idle-timeout", "SSH", "Idle sessions are closed",
               ok(0 < num(s["clientaliveinterval"]) <= 900), "low", at("clientaliveinterval"),
               "Set `ClientAliveInterval 300` and `ClientAliveCountMax 3`.", "T1563.001"),
        Result("ssh-x11", "SSH", "X11 forwarding is off", ok(s["x11forwarding"] == "no"), "low", at("x11forwarding"),
               "Set `X11Forwarding no` unless you run graphical programs over SSH.", "T1021.004"),
        Result("ssh-hostbased", "SSH", "Host-based and .rhosts trust are off",
               ok(s["hostbasedauthentication"] == "no" and s["ignorerhosts"] == "yes"), "medium",
               f"{at('hostbasedauthentication')}; {at('ignorerhosts')}", "Set `HostbasedAuthentication no` and `IgnoreRhosts yes`.", "T1078"),
        Result("ssh-user-env", "SSH", "Users cannot pass settings that change how the server runs their session",
               ok(s["permituserenvironment"] == "no"), "medium", at("permituserenvironment"), "Set `PermitUserEnvironment no`.", "T1574"),
        Result("ssh-tunnels", "SSH", "TCP forwarding (tunnels) is off", ok(s["allowtcpforwarding"] == "no"), "low",
               at("allowtcpforwarding"), "Set `AllowTcpForwarding no` unless people need tunnels.", "T1572"),
        Result("ssh-log-level", "SSH", "Sign-ins are logged", ok(s["loglevel"] in ("INFO", "VERBOSE")), "low", at("loglevel"),
               "Set `LogLevel VERBOSE` so the key used for each sign-in is logged.", "T1562.006"),
        Result("ssh-crypto", "SSH", "No weak ciphers, MACs or key exchange",
               ok(not (weak_c or weak_m or weak_k)), "medium",
               "weak: " + ", ".join(weak_c + weak_m + weak_k) if (weak_c or weak_m or weak_k) else "only modern algorithms enabled",
               "Remove them from `Ciphers`, `MACs` and `KexAlgorithms`, for example `Ciphers -*cbc`.", "T1557"),
    ]
    risky = [f"Match {c}: {k} {v} ({w})" for c, d in matches for k, (v, w) in d.items()
             if (k, v) in {("permitrootlogin", "yes"), ("passwordauthentication", "yes"), ("permitemptypasswords", "yes")}]
    out.append(Result("ssh-match-blocks", "SSH", "No Match block turns a risky setting back on", ok(not risky), "medium",
                      "; ".join(risky) or "none", "Check that each Match block only loosens settings for the people who need it.", "T1021.004"))
    return out


# ---------------- kernel ----------------

KERNEL = [
    ("kernel-aslr", "kernel.randomize_va_space", lambda v: v == "2", "high", "Memory layout is randomised (ASLR)", "T1203"),
    ("kernel-ptrace", "kernel.yama.ptrace_scope", lambda v: num(v, bad=-1) >= 1, "medium",
     "Programs cannot read other programs' memory with ptrace", "T1055.008"),
    ("kernel-kptr", "kernel.kptr_restrict", lambda v: v in ("1", "2"), "low", "Kernel addresses are hidden from users", "T1068"),
    ("kernel-dmesg", "kernel.dmesg_restrict", lambda v: v == "1", "low", "Kernel log is readable by admins only", "T1082"),
    ("kernel-suid-dump", "fs.suid_dumpable", lambda v: v == "0", "medium", "Setuid programs do not write memory dumps", "T1003"),
    ("kernel-symlinks", "fs.protected_symlinks", lambda v: v == "1", "medium", "Symlink tricks in shared folders are blocked", "T1068"),
    ("kernel-hardlinks", "fs.protected_hardlinks", lambda v: v == "1", "medium", "Hardlink tricks in shared folders are blocked", "T1068"),
    ("net-forward", "net.ipv4.ip_forward", lambda v: v == "0", "medium", "The machine does not route traffic for others", "T1090"),
    ("net-redirects", "net.ipv4.conf.all.accept_redirects", lambda v: v == "0", "low", "ICMP redirects are ignored", "T1557"),
    ("net-send-redirects", "net.ipv4.conf.all.send_redirects", lambda v: v == "0", "low", "The machine sends no ICMP redirects", "T1557"),
    ("net-source-route", "net.ipv4.conf.all.accept_source_route", lambda v: v == "0", "medium", "Source-routed packets are dropped", "T1090"),
    ("net-rp-filter", "net.ipv4.conf.all.rp_filter", lambda v: v in ("1", "2"), "low", "Packets with spoofed source addresses are dropped", "T1557"),
    ("net-syncookies", "net.ipv4.tcp_syncookies", lambda v: v == "1", "low", "SYN-flood protection is on", "T1499.002"),
    ("net-martians", "net.ipv4.conf.all.log_martians", lambda v: v == "1", "low", "Impossible packets are logged", "T1562.006"),
]


def kernel_checks(root, use_live):
    eff = sysctl.effective(root, use_live)
    return [Result(cid, "Kernel", title, ok(test(eff[key][0])), sev, f"{key} = {eff[key][0]} ({eff[key][1]})",
                   f"Add `{key} = <safe value>` to a file in /etc/sysctl.d/ and run `sysctl --system`.", tid)
            for cid, key, test, sev, title, tid in KERNEL]


# ---------------- accounts and sign-in ----------------

def account_checks(root):
    out = []
    shadow, passwd = read(root, "etc/shadow"), read(root, "etc/passwd") or ""
    if shadow is None:
        out.append(Result("acct-empty-password", "Accounts", "No account has an empty password", "unknown", "high",
                          "Could not read /etc/shadow (run as root).", "", "T1078.003"))
    else:
        empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
        out.append(Result("acct-empty-password", "Accounts", "No account has an empty password", ok(not empty), "high",
                          ", ".join(empty) or "every account has a password hash or is locked",
                          "Lock them with `passwd -l NAME` or set a password.", "T1078.003"))
    uid0 = [l.split(":")[0] for l in passwd.splitlines() if not l.startswith("#") and l.count(":") >= 6 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
    out.append(Result("acct-uid0", "Accounts", "Only root has user id 0", ok(not uid0), "high", ", ".join(uid0) or "only root",
                      "Give the other account its own user id, or remove it.", "T1136.001"))
    defs = read(root, "etc/login.defs") or ""
    m = re.search(r"(?m)^\s*PASS_MAX_DAYS\s+(\d+)", defs)
    out.append(Result("acct-pass-max-days", "Accounts", "Passwords expire within a year",
                      "unknown" if not m else ok(num(m.group(1)) <= 365), "low",
                      f"PASS_MAX_DAYS {m.group(1)} (/etc/login.defs)" if m else "PASS_MAX_DAYS not set",
                      "Set `PASS_MAX_DAYS 365` in /etc/login.defs (new passwords only).", "T1078"))
    m = re.search(r"(?m)^\s*UMASK\s+(\d+)", defs)
    out.append(Result("acct-umask", "Accounts", "New files are not readable by everyone (umask 027)",
                      "unknown" if not m else ok(num(m.group(1), 8, 0) & 0o007 == 0o007), "low",
                      f"UMASK {m.group(1)} (/etc/login.defs)" if m else "UMASK not set", "Set `UMASK 027` in /etc/login.defs.", "T1005"))
    pam = "".join(read(root, f) or "" for f in ["etc/pam.d/common-auth", "etc/pam.d/system-auth", "etc/pam.d/password-auth"])
    if pam:
        nullok = bool(re.search(r"(?m)^[^#\n]*pam_unix\.so[^\n]*\bnullok\b", pam))
        out.append(Result("pam-nullok", "Accounts", "Sign-in modules do not accept empty passwords", ok(not nullok), "medium",
                          "pam_unix.so has nullok" if nullok else "no nullok", "Remove `nullok` from the pam_unix.so line.", "T1078.003"))
        lock = bool(re.search(r"(?m)^[^#\n]*pam_(faillock|tally2)\.so", pam))
        out.append(Result("pam-lockout", "Accounts", "Accounts lock after repeated wrong passwords", ok(lock), "medium",
                          "pam_faillock or pam_tally2 in use" if lock else "no pam_faillock or pam_tally2 line",
                          "Add pam_faillock (deny=5 unlock_time=900) to the auth stack.", "T1110.001"))
    sudo = "\n".join(read(root, f) or "" for f in ["etc/sudoers"] + sorted(os.path.relpath(p, root) for p in glob.glob(os.path.join(root, "etc/sudoers.d/*"))))
    nopw = re.findall(r"(?m)^\s*([^#\s][^\n]*NOPASSWD:\s*ALL)", sudo)
    out.append(Result("sudo-nopasswd", "Accounts", "Nobody can act as root without typing a password", ok(not nopw), "medium",
                      "; ".join(nopw)[:200] or "no NOPASSWD: ALL rule", "Remove NOPASSWD unless it is a locked-down service account.", "T1548.003"))
    pty = bool(re.search(r"(?m)^\s*Defaults\s+[^\n]*\buse_pty\b", sudo))
    out.append(Result("sudo-use-pty", "Accounts", "sudo runs commands in their own terminal (use_pty)", ok(pty), "low",
                      "Defaults use_pty" if pty else "use_pty not set", "Add `Defaults use_pty` with visudo.", "T1548.003"))
    return out


# ---------------- file permissions ----------------

def perm_checks(root):
    out = []

    def check(cid, rel, bad_bits, sev, title, fix, tid):
        m = mode(root, rel)
        if m is None:
            return
        out.append(Result(cid, "Files", title, ok(not m & bad_bits), sev, f"/{rel} is {stat.filemode(m)}", fix, tid))

    check("perm-shadow", "etc/shadow", 0o004, "high", "Password hashes are not readable by everyone", "chmod 640 /etc/shadow", "T1003.008")
    check("perm-gshadow", "etc/gshadow", 0o004, "high", "Group password file is not readable by everyone", "chmod 640 /etc/gshadow", "T1003.008")
    check("perm-passwd", "etc/passwd", 0o022, "high", "Account list cannot be changed by others", "chmod 644 /etc/passwd", "T1136.001")
    check("perm-sshd-config", "etc/ssh/sshd_config", 0o022, "high", "SSH server settings cannot be changed by others",
          "chmod 600 /etc/ssh/sshd_config", "T1556")
    check("perm-crontab", "etc/crontab", 0o077, "low", "The system crontab is private to root", "chmod 600 /etc/crontab", "T1053.003")
    keys = sorted(glob.glob(os.path.join(root, "etc/ssh/ssh_host_*_key")))
    loose = [os.path.basename(k) for k in keys if os.stat(k).st_mode & 0o077]
    if keys:
        out.append(Result("perm-host-keys", "Files", "SSH host private keys are readable by root only", ok(not loose), "high",
                          ", ".join(loose) + " readable by others" if loose else f"{len(keys)} keys, all private",
                          "chmod 600 /etc/ssh/ssh_host_*_key", "T1552.004"))
    return out


# ---------------- services, firewall, updates, logging ----------------

RISKY = {"telnet": "T1040", "rsh": "T1021", "rlogin": "T1021", "rexec": "T1021", "tftp": "T1105", "vsftpd": "T1040",
         "xinetd": "T1021", "talk": "T1040", "nis": "T1040", "ypbind": "T1040", "rpcbind": "T1210", "avahi-daemon": "T1046",
         "cups": "T1210", "snmpd": "T1602.001"}


def service_checks(root):
    enabled = set()
    for p in glob.glob(os.path.join(root, "etc/systemd/system/*.wants/*")):
        enabled.add(re.sub(r"(@.*)?\.(service|socket)$", "", os.path.basename(p)))
    inetd = read(root, "etc/inetd.conf") or ""
    enabled |= {l.split()[0] for l in inetd.splitlines() if l.strip() and not l.lstrip().startswith("#")}
    for f in glob.glob(os.path.join(root, "etc/xinetd.d/*")):
        t = read(root, os.path.relpath(f, root)) or ""
        if not re.search(r"(?m)^\s*disable\s*=\s*yes", t):
            enabled.add(os.path.basename(f))
    found = sorted(n for n in enabled if any(n == r or n.startswith(r + "-") or n.startswith(r + "d") for r in RISKY))
    out = [Result("svc-legacy", "Services", "No old plain-text or rarely needed network services are switched on", ok(not found),
                  "medium", ", ".join(found) or "none of telnet, rsh, tftp, vsftpd, xinetd, NIS, rpcbind, avahi, cups, snmpd",
                  "Switch off what you do not use with `systemctl disable --now NAME`.", RISKY.get(found[0].split("-")[0], "T1021") if found else "T1021")]
    vs = read(root, "etc/vsftpd.conf") or ""
    if vs:
        anon = bool(re.search(r"(?m)^\s*anonymous_enable\s*=\s*YES", vs, re.I))
        out.append(Result("svc-ftp-anon", "Services", "FTP does not allow anonymous sign-in", ok(not anon), "high",
                          "anonymous_enable=YES" if anon else "anonymous off", "Set `anonymous_enable=NO`.", "T1078.001"))
    ufw = read(root, "etc/ufw/ufw.conf") or ""
    nft = read(root, "etc/nftables.conf") or ""
    ipt = any(os.path.exists(os.path.join(root, p)) for p in ["etc/iptables/rules.v4", "etc/sysconfig/iptables"])
    fwd = os.path.isdir(os.path.join(root, "etc/firewalld/zones")) and "firewalld" in enabled
    evidence = []
    if re.search(r"(?m)^\s*ENABLED\s*=\s*yes", ufw):
        evidence.append("ufw enabled")
    if re.search(r"(?m)^\s*[^#\n]*\bhook\s+input\b", nft) and "nftables" in enabled:
        evidence.append("nftables input rules, service enabled")
    if ipt:
        evidence.append("saved iptables rules")
    if fwd:
        evidence.append("firewalld enabled")
    out.append(Result("fw-present", "Firewall", "A host firewall is set up and switched on", ok(bool(evidence)), "medium",
                      ", ".join(evidence) or "no enabled ufw, nftables, iptables or firewalld configuration found",
                      "Switch one on (for example `ufw default deny incoming && ufw allow OpenSSH && ufw enable`), then check its rules with Firewall-Lint.", "T1133"))
    auto = read(root, "etc/apt/apt.conf.d/20auto-upgrades") or ""
    dnf = read(root, "etc/dnf/automatic.conf") or ""
    has_auto = bool(re.search(r'Unattended-Upgrade\s+"1"', auto) or re.search(r"(?m)^\s*apply_updates\s*=\s*yes", dnf))
    out.append(Result("updates-auto", "Updates", "Security updates install automatically", ok(has_auto), "medium",
                      "unattended-upgrades or dnf-automatic is on" if has_auto else "no unattended-upgrades or dnf-automatic setting found",
                      "Install and turn on unattended-upgrades (Debian/Ubuntu) or dnf-automatic (Fedora/RHEL).", "T1190"))
    audit = os.path.exists(os.path.join(root, "etc/audit/auditd.conf"))
    rules = sum(len([l for l in (read(root, os.path.relpath(f, root)) or "").splitlines() if l.startswith("-")])
                for f in glob.glob(os.path.join(root, "etc/audit/rules.d/*.rules")))
    out.append(Result("log-auditd", "Logging", "The audit system records security events", ok(audit and rules > 0), "low",
                      f"auditd installed, {rules} rules" if audit else "auditd not installed",
                      "Install auditd and add rules for sign-ins, sudo and changes to /etc.", "T1562.012"))
    rs = read(root, "etc/rsyslog.conf") or ""
    jd = read(root, "etc/systemd/journald.conf") or ""
    persist = bool(rs) or bool(re.search(r"(?m)^\s*Storage\s*=\s*persistent", jd)) or os.path.isdir(os.path.join(root, "var/log/journal"))
    out.append(Result("log-persistent", "Logging", "Logs survive a restart", ok(persist), "low",
                      "rsyslog or a persistent journal" if persist else "no rsyslog and the journal is not kept on disk",
                      "Set `Storage=persistent` in /etc/systemd/journald.conf or install rsyslog.", "T1070.002"))
    lim = "\n".join(read(root, os.path.relpath(f, root)) or "" for f in [os.path.join(root, "etc/security/limits.conf")] + glob.glob(os.path.join(root, "etc/security/limits.d/*.conf")))
    cd = read(root, "etc/systemd/coredump.conf") or ""
    nocore = bool(re.search(r"(?m)^\s*\*\s+hard\s+core\s+0", lim) or re.search(r"(?m)^\s*Storage\s*=\s*none", cd))
    out.append(Result("core-dumps", "Kernel", "Programs cannot leave memory dumps on disk", ok(nocore), "low",
                      "core dumps limited to 0" if nocore else "no `* hard core 0` limit and coredump storage not set to none",
                      "Add `* hard core 0` to /etc/security/limits.conf.", "T1003"))
    fstab = read(root, "etc/fstab") or ""
    tmp = [l for l in fstab.splitlines() if not l.lstrip().startswith("#") and len(l.split()) >= 4 and l.split()[1] == "/tmp"]
    if tmp:
        opts = tmp[0].split()[3].split(",")
        miss = [o for o in ("nodev", "nosuid", "noexec") if o not in opts]
        out.append(Result("mount-tmp", "Files", "/tmp does not allow programs or device files", ok(not miss), "low",
                          f"/tmp mounted with {tmp[0].split()[3]}", f"Add {','.join(miss)} to the /tmp line in /etc/fstab.", "T1105"))
    else:
        out.append(Result("mount-tmp", "Files", "/tmp does not allow programs or device files", "unknown", "low",
                          "/tmp is not a separate mount in /etc/fstab", "Make /tmp its own mount with nodev,nosuid,noexec.", "T1105"))
    return out


def run_all(root="/", use_live=None):
    if use_live is None:
        use_live = os.path.abspath(root) == "/"
    return ssh_checks(root) + kernel_checks(root, use_live) + account_checks(root) + perm_checks(root) + service_checks(root)
