import json
import os
import tempfile
import unittest

from ioc2rule import core
from ioc2rule.cli import main as cli_main

SAMPLE = """
# comment
6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8  # inline
afbaa946f34da2a41218d288461eea42cb8991f3172b2a3811981061ebf3ef2d
2027mz.oss-cn-hangzhou.aliyuncs.com
xi12gd.oss-cn-beijing.aliyuncs.com
8.218.106.149
https://2027mz.oss-cn-hangzhou.aliyuncs.com/gp.dat
domain|ss-cn-hangzhou.aliyuncs.com
not-an-ioc@@@
"""


class ParseTest(unittest.TestCase):
    def test_counts(self):
        iocs = core.parse_ioc_list(SAMPLE)
        c = iocs.counts()
        self.assertEqual(c["sha256"], 2)
        self.assertEqual(c["domains"], 3)
        self.assertEqual(c["ipv4"], 1)
        self.assertEqual(c["urls"], 1)
        self.assertEqual(c["unknown"], 1)

    def test_dedupe(self):
        iocs = core.parse_ioc_list("Example.COM\nexample.com\ndomain|example.com\n")
        self.assertEqual(iocs.domains, ["example.com"])

    def test_classify(self):
        self.assertEqual(core.classify("1.2.3.4"), "ipv4")
        self.assertEqual(core.classify("a" * 32), "md5")
        self.assertEqual(core.classify("a" * 40), "sha1")
        self.assertEqual(core.classify("a" * 64), "sha256")
        self.assertEqual(core.classify("http://x.example/a"), "url")
        self.assertIsNone(core.classify("hello world"))


class GeneratorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iocs = core.parse_ioc_list(SAMPLE)

    def test_yara(self):
        out = core.gen_yara(self.iocs, name="t")
        self.assertIn("rule ioc2rule_domains", out)
        self.assertIn("rule ioc2rule_sha256", out)
        self.assertIn("hash.sha256(0, filesize)", out)
        try:
            import yara
        except ImportError:
            return
        yara.compile(source=out)

    def test_suricata(self):
        out = core.gen_suricata(self.iocs, sid_base=9100000, name="t")
        sids = []
        for line in out.splitlines():
            if line.startswith("alert "):
                part = line.split("sid:", 1)[1].split(";", 1)[0]
                sids.append(int(part))
        self.assertTrue(sids)
        self.assertEqual(len(sids), len(set(sids)))
        self.assertEqual(min(sids), 9100000)
        # deterministic
        self.assertEqual(out, core.gen_suricata(self.iocs, sid_base=9100000, name="t"))

    def test_sigma(self):
        out = core.gen_sigma(self.iocs, name="t")
        try:
            import yaml
        except ImportError:
            return
        docs = list(yaml.safe_load_all(out))
        self.assertTrue(docs)
        for d in docs:
            self.assertIn("detection", d)
            self.assertIn("logsource", d)
            self.assertEqual(d["title"].startswith("ioc2rule"), True)

    def test_splunk(self):
        out = core.gen_splunk(self.iocs, name="t")
        self.assertIn("index=*", out)
        self.assertIn("8.218.106.149", out)

    def test_kql(self):
        out = core.gen_kql(self.iocs, name="t")
        self.assertIn("DeviceNetworkEvents", out)
        self.assertIn("DeviceFileEvents", out)


class CliTest(unittest.TestCase):
    def test_convert(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "iocs.txt")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write(SAMPLE)
            out = os.path.join(td, "out")
            rc = cli_main(["convert", src, "--out", out, "--name", "t"])
            self.assertEqual(rc, 0)
            files = sorted(os.listdir(out))
            self.assertIn("ioc2rule_t_yara.yar", files)
            self.assertIn("ioc2rule_t_stats.json", files)
            with open(os.path.join(out, "ioc2rule_t_stats.json"), encoding="utf-8") as fh:
                st = json.load(fh)
            self.assertEqual(st["domains"], 3)

    def test_check_does_not_fail_on_clean(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "iocs.txt")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("example.com\n8.8.8.8\n")
            self.assertEqual(cli_main(["check", src]), 0)


if __name__ == "__main__":
    unittest.main()
