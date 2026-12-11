"""Cases built to show where Harden-Check stops working."""
import random
import tempfile

from . import checks, simulate


def case(fn, cid):
    rng = random.Random(5)
    with tempfile.TemporaryDirectory() as root:
        simulate.build(root, rng)
        fn(root)
        return {r.id: r.status for r in checks.run_all(root, use_live=False)}[cid]


CASES = [
    ("Match block turns tunnels back on for everyone in 0.0.0.0/0", "ssh-match-blocks",
     lambda r: simulate.add(r, "etc/ssh/sshd_config", "Match Address 0.0.0.0/0\n    AllowTcpForwarding yes\n"), True),
    ("sshd started with -o PasswordAuthentication=yes in a systemd override", "ssh-passwords",
     lambda r: simulate.w(r, "etc/systemd/system/ssh.service.d/override.conf",
                          "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D -o PasswordAuthentication=yes\n"), True),
    ("nullok hidden in a PAM file pulled in with @include", "pam-nullok",
     lambda r: (simulate.add(r, "etc/pam.d/common-auth", "@include common-auth-local\n"),
                simulate.w(r, "etc/pam.d/common-auth-local", "auth sufficient pam_unix.so nullok\n")), True),
    ("sudo without a password, but only for /bin/bash", "sudo-nopasswd",
     lambda r: simulate.w(r, "etc/sudoers.d/dev", "dev ALL=(root) NOPASSWD: /bin/bash\n", 0o440), True),
    ("Firewall run by the cloud provider, none on the machine (harmless)", "fw-present",
     lambda r: simulate.w(r, "etc/ufw/ufw.conf", "ENABLED=no\n"), False),
    ("sudo without a password for one restart command (harmless)", "sudo-nopasswd",
     lambda r: simulate.w(r, "etc/sudoers.d/app", "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n", 0o440), False),
    ("Risky SSH line after the safe one (sshd keeps the first; harmless)", "ssh-root-login",
     lambda r: simulate.after_good(r, "PermitRootLogin", "PermitRootLogin yes"), False),
]


def run():
    return [(what, bad, case(fn, cid), (case(fn, cid) == "fail") == bad) for what, cid, fn, bad in CASES]


def render():
    out = ["| Case | Weakness? | Harden-Check said | Right? |", "|---|---|---|---|"]
    for what, bad, status, okay in run():
        out.append(f"| {what} | {'yes' if bad else 'no'} | {status} | {'yes' if okay else 'no'} |")
    return "\n".join(out)


if __name__ == "__main__":
    print(render())
