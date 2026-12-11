import json
import os
import random
import tempfile
import unittest

from hardencheck import checks, report, simulate, sshconf, sysctl
from hardencheck.__main__ import main


def machine(*mistakes, seed=3):
    d = tempfile.TemporaryDirectory()
    rng = random.Random(seed)
    simulate.build(d.name, rng)
    for m in mistakes:
        simulate.MISTAKES[m][0](d.name, rng)
    return d


def status(root):
    return {r.id: r.status for r in checks.run_all(root, use_live=False)}


class Hardened(unittest.TestCase):
    def test_hardened_machine_passes_everything(self):
        with machine() as root:
            self.assertEqual({k: v for k, v in status(root).items() if v != "pass"}, {})

    def test_each_mistake_fails_its_checks(self):
        for name, (_, ids) in simulate.MISTAKES.items():
            with machine(name) as root:
                st = status(root)
            self.assertTrue(all(st[i] == "fail" for i in ids), name)
            self.assertEqual({k for k, v in st.items() if v == "fail"}, ids, name)

    def test_harmless_twists_stay_clean(self):
        for name, fn in simulate.HARMLESS.items():
            with machine() as root:
                fn(root, random.Random(1))
                st = status(root)
            self.assertEqual({k for k, v in st.items() if v == "fail"}, set(), name)


class Parsers(unittest.TestCase):
    def test_sshd_first_value_wins_and_include(self):
        with tempfile.TemporaryDirectory() as root:
            simulate.w(root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")
            simulate.w(root, "etc/ssh/sshd_config.d/a.conf", "permitrootlogin=no\nLoginGraceTime 1m30s\n")
            s, src, _, _ = sshconf.parse(root)
        self.assertEqual((s["permitrootlogin"], s["logingracetime"]), ("no", "90"))
        self.assertTrue(src["permitrootlogin"].startswith("/etc/ssh/sshd_config.d/a.conf"))

    def test_cipher_list_edits(self):
        self.assertNotIn("aes128-ctr", sshconf.apply_list(sshconf.DEFAULTS["ciphers"], "-aes*-ctr"))
        self.assertTrue(sshconf.apply_list(sshconf.DEFAULTS["ciphers"], "^aes128-cbc").startswith("aes128-cbc,"))

    def test_sysctl_order(self):
        with tempfile.TemporaryDirectory() as root:
            simulate.w(root, "usr/lib/sysctl.d/50-x.conf", "net.ipv4.ip_forward = 1\n")
            simulate.w(root, "etc/sysctl.d/50-x.conf", "net.ipv4.ip_forward = 0\n")
            simulate.w(root, "etc/sysctl.d/99-z.conf", "kernel/kptr_restrict = 1\n")
            simulate.w(root, "etc/sysctl.conf", "kernel.kptr_restrict = 2\n")
            v, _ = sysctl.parse(root)
        self.assertEqual((v["net.ipv4.ip_forward"], v["kernel.kptr_restrict"]), ("0", "2"))


class Cli(unittest.TestCase):
    def test_alerts_and_exit_code(self):
        with machine("root-login") as root:
            self.assertEqual(main([root, "--no-live", "--format", "json", "--fail-on", "high"]), 1)
            rs = checks.run_all(root, use_live=False)
        a = json.loads(report.as_alerts(rs, "pc").splitlines()[0])
        self.assertEqual((a["layer"], a["technique"], a["severity"]), ("host-config", "T1021.004", "high"))


if __name__ == "__main__":
    unittest.main()
