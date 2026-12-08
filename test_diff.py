import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from sbom_diff import InvalidInput, compare, manifest, policy

ROOT = Path(__file__).resolve().parent


def component(purl, version, *licenses):
    return {"purl": purl, "version": version,
            "licenses": [{"license": {"id": i}} for i in licenses]}


def bom(*items):
    return manifest({"bomFormat": "CycloneDX", "specVersion": "1.6",
                     "components": list(items)})


class GateTest(unittest.TestCase):
    def run_cli(self, base, candidate, rules):
        return subprocess.run(
            [sys.executable, "sbom_diff.py", str(base), str(candidate), "--policy", str(rules)],
            cwd=ROOT, capture_output=True, text=True,
        )

    def test_fixture_blocked_and_sorted(self):
        res = self.run_cli("baseline.json", "candidate.json", "policy.json")
        self.assertEqual(res.returncode, 1, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["status"], "blocked")
        self.assertEqual([r["kind"] for r in payload["changes"]], ["added", "changed", "removed"])
        self.assertEqual(payload["violations"], [
            {"package": "pkg:pypi/example-export", "license": "AGPL-3.0-only"}
        ])

    def test_unchanged_baseline_passes_cli(self):
        res = self.run_cli("baseline.json", "baseline.json", "policy.json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["changes"], [])

    def test_unknown_licenses_fail_closed_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "bad.json"
            file.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                       "components": [component("pkg:pypi/a@1", "1")]}))
            res = self.run_cli("baseline.json", file, "policy.json")
        self.assertEqual(res.returncode, 2)
        self.assertIn("explicit license IDs required", res.stderr)
        self.assertEqual(res.stdout, "")

    def test_upgrade_with_preexisting_deny_is_not_new(self):
        base = bom(component("pkg:pypi/a@1", "1", "MIT", "AGPL-3.0-only"))
        candidate = bom(component("pkg:pypi/a@2", "2", "MIT", "AGPL-3.0-only"))
        self.assertEqual(compare(base, candidate, {"AGPL-3.0-only"})["status"], "pass")

    def test_changed_license_blocks(self):
        base = bom(component("pkg:npm/%40demo/a@1", "1", "MIT"))
        candidate = bom(component("pkg:npm/%40demo/a@1", "1", "AGPL-3.0-only"))
        self.assertEqual(compare(base, candidate, {"AGPL-3.0-only"})["status"], "blocked")

    def test_duplicate_and_mismatched_versions_rejected(self):
        a = component("pkg:pypi/a@1", "1", "MIT")
        for items in ((a, a), (component("pkg:pypi/a@2", "1", "MIT"),)):
            with self.subTest(items=items), self.assertRaises(InvalidInput):
                bom(*items)

    def test_policy_not_silently_disabled(self):
        for value in ({}, {"deniedLicenses": []}, {"denyLicenses": "MIT"}):
            with self.subTest(value=value), self.assertRaises(InvalidInput):
                policy(value)


if __name__ == "__main__":
    unittest.main()
