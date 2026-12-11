"""harden-check: check a Linux machine's security settings (SSH, kernel, accounts, file permissions, services,
firewall, updates, logging). Inspired by the CIS Benchmarks; not an official CIS assessment.

  sudo python3 -m hardencheck [ROOT] [--format text|md|json|html|alerts] [--no-live]
  python3 -m hardencheck simulate FOLDER [--mistakes N]
  python3 -m hardencheck evaluate dev|heldout
  sudo python3 -m hardencheck evaluate-sshd dev|heldout     # compares the SSH reader with `sshd -T`
  python3 -m hardencheck hard
"""
import argparse
import json
import os
import random
import socket
import sys

from . import checks, evaluate, evaluate_sshd, hard_cases, report, simulate


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("simulate", "evaluate", "evaluate-sshd", "hard"):
        cmd, rest = argv[0], argv[1:]
        if cmd == "hard":
            print(hard_cases.render())
        elif cmd == "evaluate":
            print(json.dumps(evaluate.run(range(1, 101) if rest[:1] != ["heldout"] else range(1001, 1501)), indent=1))
        elif cmd == "evaluate-sshd":
            print(json.dumps(evaluate_sshd.run(range(1, 201) if rest[:1] != ["heldout"] else range(1001, 2001)), indent=1))
        else:
            ap = argparse.ArgumentParser(prog="harden-check simulate")
            ap.add_argument("folder")
            ap.add_argument("--mistakes", type=int, default=3)
            ap.add_argument("--seed", type=int, default=7)
            a = ap.parse_args(rest)
            rng = random.Random(a.seed)
            simulate.build(a.folder, rng)
            names = rng.sample(sorted(simulate.MISTAKES), a.mistakes)
            for n in names:
                simulate.MISTAKES[n][0](a.folder, rng)
            print(f"practice machine in {a.folder} with {a.mistakes} planted mistakes (answers: {', '.join(names)})")
        return 0
    ap = argparse.ArgumentParser(prog="harden-check", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", default="/")
    ap.add_argument("--format", default="text", choices=list(report.FORMATS))
    ap.add_argument("--no-live", action="store_true", help="read kernel settings from files even when checking /")
    ap.add_argument("--fail-on", default="none", choices=["high", "medium", "low", "none"])
    a = ap.parse_args(argv)
    rs = checks.run_all(a.root, use_live=False if a.no_live else None)
    host = socket.gethostname() if os.path.abspath(a.root) == "/" else os.path.basename(os.path.abspath(a.root))
    sys.stdout.write(report.FORMATS[a.format](rs, host))
    lvl = {"high": 0, "medium": 1, "low": 2}
    if a.fail_on != "none" and any(r.status == "fail" and lvl[r.severity] <= lvl[a.fail_on] for r in rs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
