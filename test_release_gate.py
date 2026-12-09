from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent
BASE = (ROOT/"baseline.json").read_bytes()


def run(candidate,pin=None):
    return subprocess.run([sys.executable,"release_gate.py","baseline.json","-","--policy","policy.json",
                           "--expected-baseline-sha256",pin if pin is not None else sha256(BASE).hexdigest()],
                          cwd=ROOT, input=candidate, capture_output=True, timeout=5)


class ReleaseGateTests(unittest.TestCase):
    def test_pin_and_approved_candidate(self):
        result = run(BASE)
        self.assertEqual(result.returncode,0,result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["input_sha256"]["candidate"],sha256(BASE).hexdigest())
        self.assertEqual(data["changes"],[])

    def test_actual_ci_pipe_blocks_new_deny_listed_license(self):
        result = run((ROOT/"candidate.json").read_bytes())
        self.assertEqual(result.returncode,1,result.stderr)
        self.assertGreater(len(json.loads(result.stdout)["violations"]),0)

    def test_independent_baseline_mismatch(self):
        result = run(BASE,"0"*64)
        self.assertEqual(result.returncode,2,result.stderr)
        self.assertIn(b"do not match", result.stderr)
        self.assertEqual(result.stdout,b"")

    def test_malformed_and_limited(self):
        for raw in (b'{"components":[],"components":[]}', b" "*(8*1024*1024+1)):
            result = run(raw)
            self.assertEqual(result.returncode,2,result.stderr)
