import json
import subprocess
import sys
import unittest
import cra_openvex_mcp as m


class Tests(unittest.TestCase):
    def bom(self, raw):
        return m.generate_cyclonedx_sbom(raw)

    def test_npm(self):
        items = self.bom('{"dependencies":{"@demo/a":"1.0.0","b":"^2"}}')["components"]
        self.assertEqual(items[0]["purl"], "pkg:npm/%40demo/a@1.0.0")
        self.assertNotIn("version", items[1])

    def test_requirements(self):
        self.assertEqual(self.bom("# test\nFoo_bar[cli]==2.1")["components"][0]["purl"], "pkg:pypi/foo-bar@2.1")

    def test_toml(self):
        self.assertEqual(self.bom('[project]\ndependencies = ["demo==1"]'), self.bom("demo==1"))

    def test_vex(self):
        args = ("demo", "CVE-2026-1234")
        for status in ("affected", "invalid", "not_affected"):
            with self.assertRaises(ValueError):
                m.generate_openvex_statement(*args, status, "bad")
        with self.assertRaises(ValueError):
            m.generate_openvex_statement(*args, "affected")
        self.assertEqual(m.generate_openvex_statement(*args, "not_affected", m.JUST[0])["statements"][0]["justification"], m.JUST[0])

    def test_clocks(self):
        args = ("demo", "CVE-2026-1234", "2026-12-31T23:00:00Z")
        self.assertIsNone(m.build_cra_art14_dossier(*args)["deadlines_utc"]["final_report"])
        self.assertEqual(m.build_cra_art14_dossier(*args, measure_available_utc="2027-01-05T12:00:00+02:00")["deadlines_utc"],
                         dict(early_warning="2027-01-01T23:00:00Z", notification="2027-01-03T23:00:00Z", final_report="2027-01-19T10:00:00Z"))
        self.assertFalse(m.build_cra_art14_dossier(*args, False)["deadlines_utc"])

    def test_diff(self):
        change = m.diff_sbom_components(self.bom("a==1\nb"), self.bom("a==2\nc"))
        self.assertEqual(change["changed"][0]["new"], ["2"])
        self.assertTrue(change["removed"][0].endswith("/b"))
        self.assertTrue(change["added"][0].endswith("/c"))

    def test_stdio(self):
        requests = [dict(jsonrpc="2.0", method=method, **({"id": i} if i != 1 else {}))
                    for i, method in enumerate(["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"])]
        requests[-1]["params"] = dict(name="generate_cyclonedx_sbom", arguments={"manifest_path_or_text": "demo==1"})
        data = "\n".join(map(json.dumps, requests))
        replies = [json.loads(x)["result"] for x in subprocess.check_output([sys.executable, m.__file__], input=data, text=True).splitlines()]
        self.assertEqual(replies[0]["serverInfo"]["version"], "1.0.0")
        self.assertEqual(replies[1], {})
        self.assertEqual(len(replies[2]["tools"]), 4)
        self.assertEqual(json.loads(replies[3]["content"][0]["text"]), self.bom("demo==1"))
