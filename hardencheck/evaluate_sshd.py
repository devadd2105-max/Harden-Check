"""Check sshconf.py against OpenSSH itself: write random but valid sshd_config files (mixed case, '=' or spaces,
repeats, comments, Include files, Match blocks, times like 1m30s, cipher lists with +, - and ^) and compare the
settings sshconf works out with what `sshd -T -f FILE` prints. Needs root and the openssh-server package.
Seeds 1-200 were used while writing the parser; 1001-2000 are held out."""
import json
import os
import random
import subprocess
import sys
import tempfile

from . import sshconf

KEYS = {
    "PermitRootLogin": ["yes", "no", "prohibit-password", "without-password", "forced-commands-only"],
    "PasswordAuthentication": ["yes", "no"], "PermitEmptyPasswords": ["yes", "no"],
    "KbdInteractiveAuthentication": ["yes", "no"], "ChallengeResponseAuthentication": ["yes", "no"],
    "UsePAM": ["yes", "no"], "X11Forwarding": ["yes", "no"], "MaxAuthTries": ["2", "3", "4", "6", "10"],
    "LoginGraceTime": ["30", "60", "2m", "1m30s", "120", "0"], "ClientAliveInterval": ["0", "15", "300", "5m"],
    "ClientAliveCountMax": ["0", "3"], "HostbasedAuthentication": ["yes", "no"], "IgnoreRhosts": ["yes", "no"],
    "PermitUserEnvironment": ["yes", "no"], "AllowTcpForwarding": ["yes", "no", "local", "remote"],
    "LogLevel": ["INFO", "VERBOSE", "QUIET", "DEBUG"], "MaxSessions": ["2", "10"],
    "Ciphers": ["aes256-gcm@openssh.com,aes128-ctr", "+aes128-cbc", "-*cbc", "^aes256-ctr", "+3des-cbc", "-chacha20*"],
    "MACs": ["hmac-sha2-512-etm@openssh.com", "-hmac-sha1*", "+hmac-md5", "-umac-64*"],
    "KexAlgorithms": ["curve25519-sha256", "+diffie-hellman-group1-sha1", "-ecdh-*", "^diffie-hellman-group14-sha1"],
}
CHECK = [k.lower() for k in KEYS if k != "ChallengeResponseAuthentication"]


def style(rng, k, v):
    k = rng.choice([k, k.lower(), k.upper()])
    sep = rng.choice([" ", "\t", " = ", "=", "  "])
    return f"{rng.choice(['', ' ', '\t'])}{k}{sep}{v}"


def make(rng, d):
    inc = os.path.join(d, "inc.conf")
    lines_inc = [style(rng, k, rng.choice(KEYS[k])) for k in rng.sample(list(KEYS), rng.randint(0, 5))]
    with open(inc, "w") as fh:
        fh.write("\n".join(lines_inc) + "\n")
    lines = ["# random test config"]
    for _ in range(rng.randint(3, 25)):
        r = rng.random()
        if r < 0.08:
            lines.append(f"Include {inc}")
        elif r < 0.15:
            lines.append(rng.choice(["# a comment", "", "   "]))
        else:
            k = rng.choice(list(KEYS))
            lines.append(style(rng, k, rng.choice(KEYS[k])))
    if rng.random() < 0.4:
        lines.append(rng.choice(["Match User backup", "Match Address 10.0.0.0/8", "Match Group admins"]))
        for k in rng.sample(["PermitRootLogin", "PasswordAuthentication", "X11Forwarding", "AllowTcpForwarding"], 2):
            lines.append("    " + style(rng, k, rng.choice(KEYS[k])))
    p = os.path.join(d, "sshd_config")
    with open(p, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return p


def sshd_t(path):
    r = subprocess.run(["sshd", "-T", "-f", path], capture_output=True, text=True)
    if r.returncode:
        return None
    return {k: v for k, _, v in (l.partition(" ") for l in r.stdout.splitlines())}


def run(seeds):
    agree = disagree = invalid = 0
    wrong = []
    for s in seeds:
        rng = random.Random(s)
        with tempfile.TemporaryDirectory() as d:
            p = make(rng, d)
            truth = sshd_t(p)
            if truth is None:
                invalid += 1
                continue
            mine, _, _, _ = sshconf.parse("/", p.lstrip("/"))
        for k in CHECK:
            if mine[k] == truth.get(k):
                agree += 1
            else:
                disagree += 1
                if len(wrong) < 10 and k not in {w['key'] for w in wrong}:
                    wrong.append({"seed": s, "key": k, "mine": mine[k], "sshd": truth.get(k)})
    return {"configs": len(seeds) - invalid, "rejected_by_sshd": invalid, "settings_agree": agree, "settings_differ": disagree, "examples": wrong}


if __name__ == "__main__":
    seeds = range(1, 201) if (sys.argv[1:] or ["dev"])[0] == "dev" else range(1001, 2001)
    print(json.dumps(run(seeds), indent=1))
