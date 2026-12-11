"""Work out kernel settings the way `sysctl --system` does: files named *.conf in /usr/lib/sysctl.d, /lib/sysctl.d,
/run/sysctl.d and /etc/sysctl.d (a file in /etc replaces one of the same name in the others), read in name order,
then /etc/sysctl.conf last; a later value wins. On a live machine the values in /proc/sys are the truth."""
import glob
import os

DIRS = ["etc/sysctl.d", "run/sysctl.d", "usr/local/lib/sysctl.d", "usr/lib/sysctl.d", "lib/sysctl.d"]
# Linux kernel defaults when nothing sets a value
KERNEL_DEFAULTS = {
    "net.ipv4.ip_forward": "0", "net.ipv4.conf.all.accept_redirects": "1", "net.ipv4.conf.default.accept_redirects": "1",
    "net.ipv4.conf.all.send_redirects": "1", "net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.all.rp_filter": "0",
    "net.ipv4.conf.all.log_martians": "0", "net.ipv4.tcp_syncookies": "1", "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv6.conf.all.accept_redirects": "1", "kernel.randomize_va_space": "2", "kernel.kptr_restrict": "0",
    "kernel.dmesg_restrict": "0", "kernel.yama.ptrace_scope": "1", "fs.suid_dumpable": "0", "fs.protected_symlinks": "0",
    "fs.protected_hardlinks": "0",
}


def norm(key):
    return key.strip().replace("/", ".")


def parse(root="/"):
    by_name = {}
    for d in reversed(DIRS):          # lowest priority first, so /etc wins on a name clash
        for f in glob.glob(os.path.join(root, d, "*.conf")):
            by_name[os.path.basename(f)] = f
    files = [by_name[n] for n in sorted(by_name)]
    main = os.path.join(root, "etc/sysctl.conf")
    if os.path.isfile(main):
        files.append(main)
    values, sources = {}, {}
    for f in files:
        try:
            with open(f, errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for no, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = norm(k.lstrip("-"))
            values[k] = " ".join(v.split())
            sources[k] = f"/{os.path.relpath(f, root)}:{no}"
    return values, sources


def live(key):
    try:
        with open("/proc/sys/" + key.replace(".", "/")) as fh:
            return " ".join(fh.read().split())
    except OSError:
        return None


def effective(root="/", use_live=False):
    values, sources = parse(root)
    out = {}
    for k, default in KERNEL_DEFAULTS.items():
        if use_live and live(k) is not None:
            out[k] = (live(k), "live value in /proc/sys")
        elif k in values:
            out[k] = (values[k], sources[k])
        else:
            out[k] = (default, "kernel default")
    return out
