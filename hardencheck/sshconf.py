"""Work out the SSH server settings that really apply, the way OpenSSH's sshd does:
keywords are case-insensitive, the FIRST value given wins, Include pulls in files where it stands (relative paths are
under /etc/ssh, globs in sorted order), and settings after a Match line only apply to some connections.
Checked against `sshd -T` from OpenSSH 9.6 (see evaluate_sshd.py)."""
import fnmatch
import glob
import os
import shlex

DEFAULTS = {  # OpenSSH 9.x built-in defaults, as `sshd -T` prints them
    "permitrootlogin": "without-password", "passwordauthentication": "yes", "permitemptypasswords": "no",
    "kbdinteractiveauthentication": "yes", "usepam": "no", "x11forwarding": "no", "maxauthtries": "6",
    "logingracetime": "120", "clientaliveinterval": "0", "clientalivecountmax": "3", "hostbasedauthentication": "no",
    "ignorerhosts": "yes", "permituserenvironment": "no", "allowtcpforwarding": "yes", "loglevel": "INFO",
    "maxsessions": "10", "pubkeyauthentication": "yes", "allowagentforwarding": "yes", "gatewayports": "no",
    "ciphers": "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "macs": "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
            "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "kexalgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
                     "ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,"
                     "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256",
}
ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}
LISTS = {"ciphers", "macs", "kexalgorithms"}
TIME_KEYS = {"logingracetime", "clientaliveinterval"}
LOWER = {"permitrootlogin", "passwordauthentication", "permitemptypasswords", "kbdinteractiveauthentication", "usepam",
         "x11forwarding", "hostbasedauthentication", "ignorerhosts", "permituserenvironment", "allowtcpforwarding",
         "pubkeyauthentication", "allowagentforwarding", "gatewayports"}


def seconds(v):
    total, num = 0, ""
    for ch in v.lower():
        if ch.isdigit():
            num += ch
        elif ch in "smhdw" and num:
            total += int(num) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[ch]
            num = ""
        else:
            return v
    return str(total + (int(num) if num else 0))


def apply_list(default, spec):
    items = default.split(",")
    if spec.startswith("+"):
        return ",".join(items + [x for x in spec[1:].split(",") if x not in items])
    if spec.startswith("-"):
        pats = spec[1:].split(",")
        return ",".join(x for x in items if not any(fnmatch.fnmatchcase(x, p) for p in pats))
    if spec.startswith("^"):
        new = spec[1:].split(",")
        return ",".join(new + [x for x in items if x not in new])
    return spec


def normalise(key, val):
    if key in LOWER:
        val = val.lower()
    if key == "permitrootlogin" and val == "prohibit-password":
        val = "without-password"
    if key in TIME_KEYS:
        val = seconds(val)
    if key in LISTS:
        val = apply_list(DEFAULTS[key], val.lower())
    if key == "loglevel":
        val = val.upper()
        val = {"QUIET": "SILENT"}.get(val, val)
    return val


def split(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None, []
    if "=" in line.split(None, 1)[0]:
        k, _, rest = line.partition("=")
    else:
        parts = line.split(None, 1)
        k, rest = parts[0], parts[1] if len(parts) > 1 else ""
        rest = rest.lstrip()
        if rest.startswith("="):
            rest = rest[1:]
    try:
        args = shlex.split(rest, comments=False)
    except ValueError:
        args = rest.split()
    return k.strip().lower(), args


def parse(root="/", path="etc/ssh/sshd_config"):
    """Returns (settings, sources, match_blocks, problems).
    settings: key -> effective global value; sources: key -> 'file:line' (or 'built-in default');
    match_blocks: [(criteria, {key: (value, 'file:line')})]."""
    settings, sources, matches, problems = {}, {}, [], []
    state = {"match": None}

    def read(rel, depth=0):
        full = os.path.join(root, rel.lstrip("/"))
        if depth > 16:
            problems.append(f"Include loop at {rel}")
            return
        try:
            with open(full, errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            if depth == 0:
                problems.append(f"cannot read {rel}")
            return
        for no, raw in enumerate(lines, 1):
            k, args = split(raw)
            if not k:
                continue
            k = ALIASES.get(k, k)
            where = f"/{rel.lstrip('/')}:{no}"
            if k == "include":
                for a in args:
                    a = a if a.startswith("/") else "etc/ssh/" + a
                    try:
                        found = sorted(glob.glob(os.path.join(root, a.lstrip("/"))))
                    except ValueError:
                        problems.append(f"bad Include path at {where}")
                        found = []
                    for inc in found:
                        read(os.path.relpath(inc, root), depth + 1)
                continue
            if k == "match":
                crit = " ".join(args)
                state["match"] = None if crit.lower() == "all" else {"criteria": crit, "settings": {}}
                if state["match"] is not None:
                    matches.append(state["match"])
                continue
            if not args:
                continue
            val = normalise(k, args[0] if k not in LISTS else ",".join(args))
            if state["match"] is not None:
                state["match"]["settings"].setdefault(k, (val, where))
            elif k not in settings:
                settings[k], sources[k] = val, where

    read(path)
    for k, v in DEFAULTS.items():
        if k not in settings:
            settings[k], sources[k] = v, "built-in default"
    return settings, sources, [(m["criteria"], m["settings"]) for m in matches], problems
